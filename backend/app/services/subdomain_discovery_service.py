"""Passive Subdomain Discovery & DNS Verification Service (crt.sh + Google DoH).

Strictly passive: NEVER sends packets to the discovered subdomains.
Clearly distinguishes historical Certificate Transparency records from currently verified
live DNS records (`verified_current` vs `historical_or_unresolved`).
"""

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import validate_passive_domain
from app.models.models import SubdomainDiscoveryRun
from app.services.passive_intel_service import _query_doh_record

logger = get_logger(__name__)

SUBDOMAIN_DISCLAIMER = (
    "Passive Subdomain Discovery: Subdomains are extracted strictly from public Certificate "
    "Transparency logs (crt.sh) and verified against third-party DNS-over-HTTPS (Google DoH). "
    "No active port scans or HTTP requests are sent to any discovered subdomain. Entries marked "
    "'Historical / Unresolved' appeared in past CT certificates but have no active public DNS record."
)


def _resolve_subdomain_fixture_path() -> Optional[Path]:
    candidates = [
        Path(__file__).resolve().parents[3] / "demo" / "fixtures" / "passive_subdomains_sample.json",
        Path("/app/demo/fixtures/passive_subdomains_sample.json"),
        Path("demo/fixtures/passive_subdomains_sample.json"),
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


def _load_subdomain_fixture(domain: str) -> Optional[Dict[str, Any]]:
    path = _resolve_subdomain_fixture_path()
    if not path:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data.get(domain)
    except Exception:
        return None


def _is_in_domain_scope(candidate: str, root_domain: str) -> bool:
    clean = candidate.lstrip("*.").rstrip(".").lower()
    return clean == root_domain or clean.endswith(f".{root_domain}")


def extract_unique_subdomains(
    root_domain: str,
    ct_entries: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Aggregate and deduplicate subdomains from crt.sh JSON entries."""
    agg: Dict[str, Dict[str, Any]] = {}

    for entry in ct_entries:
        issuer = str(entry.get("issuer_name") or "Unknown CA").strip()
        not_before = str(entry.get("not_before") or "")[:19] or None
        not_after = str(entry.get("not_after") or "")[:19] or None
        cn = str(entry.get("common_name") or "").strip().lower()
        name_val = str(entry.get("name_value") or cn)

        raw_names = [n.strip().lower().rstrip(".") for n in name_val.splitlines() if n.strip()]
        if cn:
            raw_names.append(cn.rstrip("."))

        # Deduplicate names within a single certificate entry before incrementing cert_count
        for sub in set(raw_names):
            if not sub or " " in sub or not _is_in_domain_scope(sub, root_domain):
                continue

            is_wildcard = sub.startswith("*.")
            record = agg.get(sub)
            if not record:
                agg[sub] = {
                    "subdomain": sub,
                    "is_wildcard": is_wildcard,
                    "issuers": {issuer},
                    "first_seen": not_before,
                    "last_seen": not_after,
                    "cert_count": 1,
                }
            else:
                record["cert_count"] += 1
                record["issuers"].add(issuer)
                if not_before and (not record["first_seen"] or not_before < record["first_seen"]):
                    record["first_seen"] = not_before
                if not_after and (not record["last_seen"] or not_after > record["last_seen"]):
                    record["last_seen"] = not_after

    out: List[Dict[str, Any]] = []
    for item in agg.values():
        out.append(
            {
                "subdomain": item["subdomain"],
                "is_wildcard": item["is_wildcard"],
                "issuers": sorted(item["issuers"])[:5],
                "first_seen": item["first_seen"],
                "last_seen": item["last_seen"],
                "cert_count": item["cert_count"],
            }
        )

    # Sort apex/verified-candidates cleanly: shorter depth first, then alphabetically
    out.sort(key=lambda x: (x["is_wildcard"], x["subdomain"].count("."), x["subdomain"]))
    return out


async def _verify_subdomain_dns(
    client: httpx.AsyncClient,
    doh_url: str,
    subdomain: str,
) -> Tuple[List[str], List[str], List[str]]:
    """Query public DoH for A, AAAA, and CNAME records without contacting the subdomain."""
    a_recs, aaaa_recs, cname_recs = await asyncio.gather(
        _query_doh_record(client, doh_url, subdomain, "A"),
        _query_doh_record(client, doh_url, subdomain, "AAAA"),
        _query_doh_record(client, doh_url, subdomain, "CNAME"),
    )
    return (
        sorted({r["value"] for r in a_recs}),
        sorted({r["value"] for r in aaaa_recs}),
        sorted({r["value"] for r in cname_recs}),
    )


def build_domain_tree(root_domain: str, entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Construct a hierarchical domain tree distinguishing verified vs historical nodes."""
    root_node: Dict[str, Any] = {
        "name": root_domain,
        "full_domain": root_domain,
        "status": "root",
        "dns_summary": "",
        "children": [],
    }
    node_map: Dict[str, Dict[str, Any]] = {root_domain: root_node}

    root_entry = next((e for e in entries if e["subdomain"] == root_domain), None)
    if root_entry:
        root_node["status"] = root_entry["status"]
        ips = root_entry["dns_a"] + root_entry["dns_aaaa"]
        root_node["dns_summary"] = ", ".join(ips[:2]) if ips else ""

    root_parts = root_domain.split(".")
    for entry in entries:
        sub = entry["subdomain"]
        if sub == root_domain:
            continue
        parts = sub.split(".")
        if len(parts) <= len(root_parts):
            continue

        rel_labels = parts[: len(parts) - len(root_parts)]
        parent_domain = root_domain

        # Walk from immediate child of root_domain out to the leaf label
        for idx in range(len(rel_labels) - 1, -1, -1):
            label = rel_labels[idx]
            curr_domain = f"{label}.{parent_domain}"
            is_leaf = idx == 0
            if curr_domain not in node_map:
                new_node: Dict[str, Any] = {
                    "name": label,
                    "full_domain": curr_domain,
                    "status": entry["status"] if is_leaf else "branch",
                    "dns_summary": "",
                    "children": [],
                }
                if is_leaf:
                    vals = entry["dns_a"] + entry["dns_cname"] + entry["dns_aaaa"]
                    new_node["dns_summary"] = ", ".join(vals[:2])
                node_map[curr_domain] = new_node
                node_map[parent_domain]["children"].append(new_node)
            elif is_leaf:
                node_map[curr_domain]["status"] = entry["status"]
                vals = entry["dns_a"] + entry["dns_cname"] + entry["dns_aaaa"]
                node_map[curr_domain]["dns_summary"] = ", ".join(vals[:2])
            parent_domain = curr_domain

    def _sort_tree(node: Dict[str, Any]) -> None:
        order = {"verified_current": 0, "branch": 1, "historical_or_unresolved": 2}
        node["children"].sort(key=lambda c: (order.get(c["status"], 3), c["name"]))
        for child in node["children"]:
            _sort_tree(child)

    _sort_tree(root_node)
    return root_node


async def discover_subdomains_passively(
    db: Session,
    raw_domain: str,
    ct_transport: Optional[httpx.AsyncBaseTransport] = None,
    dns_transport: Optional[httpx.AsyncBaseTransport] = None,
) -> SubdomainDiscoveryRun:
    """Discover subdomains via crt.sh, deduplicate, verify live DNS via DoH, and build tree."""
    settings = get_settings()
    root_domain = validate_passive_domain(raw_domain)

    ct_entries: List[Dict[str, Any]] = []
    fixture_dns: Optional[Dict[str, Dict[str, List[str]]]] = None
    provenance = "passive_live"

    if settings.passive_enable_live_apis or ct_transport is not None:
        ct_kwargs: Dict[str, Any] = {"timeout": settings.passive_request_timeout_seconds}
        if ct_transport is not None:
            ct_kwargs["transport"] = ct_transport
        try:
            async with httpx.AsyncClient(**ct_kwargs) as client:
                resp = await client.get(
                    settings.passive_ct_url,
                    params={"q": f"%.{root_domain}", "output": "json"},
                    headers={"User-Agent": "VulnScope-Passive-Discovery/1.0"},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, list):
                        ct_entries = data[:200]
        except Exception as exc:
            logger.debug("crt.sh subdomain query failed for %s: %s", root_domain, exc)

    if not ct_entries:
        fixture = _load_subdomain_fixture(root_domain)
        if fixture:
            ct_entries = fixture.get("ct_entries", [])
            fixture_dns = fixture.get("dns_records", {})
            provenance = "demo_fixture"
        else:
            provenance = "passive_partial_or_offline"

    deduped = extract_unique_subdomains(root_domain, ct_entries)[: settings.subdomain_max_verify]

    verified_entries: List[Dict[str, Any]] = []
    if fixture_dns is not None:
        for item in deduped:
            sub = item["subdomain"]
            dns_info = fixture_dns.get(sub, {})
            a_list = dns_info.get("A", [])
            aaaa_list = dns_info.get("AAAA", [])
            cname_list = dns_info.get("CNAME", [])
            is_live = (not item["is_wildcard"]) and bool(a_list or aaaa_list or cname_list)
            verified_entries.append(
                {
                    **item,
                    "status": "verified_current" if is_live else "historical_or_unresolved",
                    "dns_a": a_list,
                    "dns_aaaa": aaaa_list,
                    "dns_cname": cname_list,
                }
            )
    elif deduped and (settings.passive_enable_live_apis or dns_transport is not None):
        dns_kwargs: Dict[str, Any] = {"timeout": settings.passive_request_timeout_seconds}
        if dns_transport is not None:
            dns_kwargs["transport"] = dns_transport

        async with httpx.AsyncClient(**dns_kwargs) as dns_client:
            sem = asyncio.Semaphore(6)

            async def _check(item: Dict[str, Any]) -> Dict[str, Any]:
                if item["is_wildcard"]:
                    return {
                        **item,
                        "status": "historical_or_unresolved",
                        "dns_a": [],
                        "dns_aaaa": [],
                        "dns_cname": [],
                    }
                async with sem:
                    a_list, aaaa_list, cname_list = await _verify_subdomain_dns(
                        dns_client, settings.passive_dns_doh_url, item["subdomain"]
                    )
                is_live = bool(a_list or aaaa_list or cname_list)
                return {
                    **item,
                    "status": "verified_current" if is_live else "historical_or_unresolved",
                    "dns_a": a_list,
                    "dns_aaaa": aaaa_list,
                    "dns_cname": cname_list,
                }

            verified_entries = list(await asyncio.gather(*[_check(item) for item in deduped]))
    else:
        for item in deduped:
            verified_entries.append(
                {
                    **item,
                    "status": "historical_or_unresolved",
                    "dns_a": [],
                    "dns_aaaa": [],
                    "dns_cname": [],
                }
            )

    verified_count = sum(1 for e in verified_entries if e["status"] == "verified_current")
    historical_count = len(verified_entries) - verified_count
    tree = build_domain_tree(root_domain, verified_entries)

    run = SubdomainDiscoveryRun(
        root_domain=root_domain,
        provenance=provenance,
        total_ct_entries=len(ct_entries),
        unique_subdomains=len(verified_entries),
        verified_count=verified_count,
        historical_count=historical_count,
        subdomains=verified_entries,
        domain_tree=tree,
        created_at=datetime.now(timezone.utc),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run
