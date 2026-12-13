"""Passive Website Analysis Service (Public DNS, Certificate Transparency & OSINT).

Strictly passive: NEVER initiates TCP, UDP, or HTTP connections to the target domain.
Queries only third-party public intelligence providers (Google DoH, crt.sh, NIST NVD).
"""

import asyncio
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import validate_passive_domain
from app.models.models import PassiveDomainAnalysis
from app.services.nvd_service import search_cves

logger = get_logger(__name__)

DNS_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CAA")

PASSIVE_DISCLAIMER = (
    "Passive Reconnaissance Only: No packets, port probes, or HTTP requests were sent to the "
    "target domain. Findings below are informational observations derived solely from public DNS, "
    "Certificate Transparency logs, and public CVE feeds—they are NOT confirmed vulnerabilities."
)


def _resolve_passive_fixture_path() -> Optional[Path]:
    candidates = [
        Path(__file__).resolve().parents[3] / "demo" / "fixtures" / "passive_sample.json",
        Path("/app/demo/fixtures/passive_sample.json"),
        Path("demo/fixtures/passive_sample.json"),
    ]
    for path in candidates:
        if path.exists():
            return path
    return None


def _load_passive_fixture(domain: str) -> Optional[Dict[str, Any]]:
    path = _resolve_passive_fixture_path()
    if not path:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data.get(domain)
    except Exception:
        return None


async def _query_doh_record(
    client: httpx.AsyncClient,
    doh_url: str,
    qname: str,
    rtype: str,
) -> List[Dict[str, Any]]:
    """Query a single DNS record type via public DNS-over-HTTPS JSON API."""
    try:
        resp = await client.get(
            doh_url,
            params={"name": qname, "type": rtype},
            headers={"Accept": "application/dns-json"},
        )
        if resp.status_code != 200:
            return []
        payload = resp.json()
        answers = payload.get("Answer", []) or []
        records: List[Dict[str, Any]] = []
        for ans in answers:
            val = str(ans.get("data", "")).strip()
            if val:
                records.append(
                    {
                        "record_type": rtype,
                        "name": str(ans.get("name", qname)).rstrip("."),
                        "value": val,
                        "ttl": ans.get("TTL"),
                    }
                )
        return records
    except Exception as exc:
        logger.debug("DoH query failed for %s (%s): %s", qname, rtype, exc)
        return []


async def _fetch_public_dns(
    domain: str,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Tuple[Dict[str, List[Dict[str, Any]]], bool]:
    """Retrieve A, AAAA, MX, NS, TXT, CAA, and _dmarc TXT via public DNS-over-HTTPS."""
    settings = get_settings()
    if not settings.passive_enable_live_apis and transport is None:
        return {}, False

    client_kwargs: Dict[str, Any] = {"timeout": settings.passive_request_timeout_seconds}
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        tasks = [
            _query_doh_record(client, settings.passive_dns_doh_url, domain, rtype)
            for rtype in DNS_RECORD_TYPES
        ]
        tasks.append(
            _query_doh_record(client, settings.passive_dns_doh_url, f"_dmarc.{domain}", "TXT")
        )
        results = await asyncio.gather(*tasks)

    dns_map: Dict[str, List[Dict[str, Any]]] = {}
    for idx, rtype in enumerate(DNS_RECORD_TYPES):
        dns_map[rtype] = results[idx]
    dns_map["DMARC"] = results[-1]

    has_any = any(bool(v) for v in dns_map.values())
    return dns_map, has_any


async def _fetch_certificate_transparency(
    domain: str,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Query public Certificate Transparency logs via crt.sh JSON endpoint."""
    settings = get_settings()
    if not settings.passive_enable_live_apis and transport is None:
        return [], False

    client_kwargs: Dict[str, Any] = {"timeout": settings.passive_request_timeout_seconds}
    if transport is not None:
        client_kwargs["transport"] = transport

    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.get(
                settings.passive_ct_url,
                params={"q": domain, "output": "json"},
                headers={"User-Agent": "VulnScope-Passive-OSINT/1.0"},
            )
            if resp.status_code != 200:
                return [], False
            raw_list = resp.json()
            if not isinstance(raw_list, list):
                return [], False
            return raw_list[:80], True
    except Exception as exc:
        logger.debug("CT log query failed for %s: %s", domain, exc)
        return [], False


def _summarize_ct_entries(domain: str, raw_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate public Certificate Transparency entries into readable security metadata."""
    issuers: Counter[str] = Counter()
    observed_names: set[str] = set()
    recent_certs: List[Dict[str, Any]] = []
    seen_keys: set[tuple] = set()
    wildcard_count = 0

    for entry in raw_entries:
        cn = str(entry.get("common_name") or "").strip()
        issuer = str(entry.get("issuer_name") or "Unknown CA").strip()
        not_before = entry.get("not_before")
        not_after = entry.get("not_after")
        name_val = str(entry.get("name_value") or cn)

        san_list = [n.strip().lower() for n in name_val.splitlines() if n.strip()]
        for san in san_list:
            observed_names.add(san)

        is_wildcard = cn.startswith("*.") or any(s.startswith("*.") for s in san_list)
        if is_wildcard:
            wildcard_count += 1

        issuers[issuer] += 1
        dedup_key = (cn, issuer, not_before, not_after)
        if dedup_key not in seen_keys and len(recent_certs) < 12:
            seen_keys.add(dedup_key)
            recent_certs.append(
                {
                    "common_name": cn or domain,
                    "issuer_name": issuer,
                    "not_before": not_before,
                    "not_after": not_after,
                    "san_count": len(san_list),
                    "is_wildcard": is_wildcard,
                }
            )

    return {
        "total_ct_records_sampled": len(raw_entries),
        "distinct_issuers": [{"issuer": k, "count": v} for k, v in issuers.most_common(6)],
        "observed_subdomains_sample": sorted(observed_names)[:20],
        "observed_subdomains_count": len(observed_names),
        "wildcard_certs_observed": wildcard_count,
        "recent_certificates": recent_certs,
    }


def _generate_passive_observations(
    domain: str,
    dns_records: Dict[str, List[Dict[str, Any]]],
    ct_summary: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Derive informational passive security observations and recommendations."""
    observations: List[Dict[str, Any]] = []

    # 1. SPF Email Authentication Check
    txt_values = [r["value"].strip('"').lower() for r in dns_records.get("TXT", [])]
    spf_records = [v for v in txt_values if v.startswith("v=spf1")]
    if not spf_records:
        observations.append(
            {
                "observation_id": "PASSIVE-DNS-SPF",
                "title": "No SPF (Sender Policy Framework) Record Observed",
                "category": "Email & DNS Hygiene",
                "classification": "Passive Observation (Not a Confirmed Vulnerability)",
                "severity": "Low",
                "summary": (
                    f"No TXT record starting with `v=spf1` was returned via public DNS for '{domain}'. "
                    "If the domain does not send email, an explicit null SPF (`v=spf1 -all`) still prevents spoofing."
                ),
                "evidence": f"TXT records checked: {len(txt_values)} record(s), 0 SPF policies.",
                "recommendation": "Publish an explicit SPF TXT record authorizing mail senders (or `v=spf1 -all` if unused for email).",
            }
        )
    else:
        strict_spf = any("-all" in s for s in spf_records)
        observations.append(
            {
                "observation_id": "PASSIVE-DNS-SPF",
                "title": "SPF Policy Present in Public DNS",
                "category": "Email & DNS Hygiene",
                "classification": "Passive Observation (Informational)",
                "severity": "Informational",
                "summary": (
                    f"Observed SPF policy for '{domain}'. "
                    + (
                        "Uses strict fail qualifier (`-all`)."
                        if strict_spf
                        else "Uses softfail/neutral qualifier (`~all`/`?all`); consider tightening to `-all` once senders are verified."
                    )
                ),
                "evidence": "; ".join(spf_records),
                "recommendation": "Periodically audit authorized IP/include ranges in SPF to stay under the 10-DNS-lookup limit.",
            }
        )

    # 2. DMARC Policy Check
    dmarc_values = [r["value"].strip('"').lower() for r in dns_records.get("DMARC", [])]
    dmarc_records = [v for v in dmarc_values if "v=dmarc1" in v]
    if not dmarc_records:
        observations.append(
            {
                "observation_id": "PASSIVE-DNS-DMARC",
                "title": "No DMARC Policy Observed at _dmarc Subdomain",
                "category": "Email & DNS Hygiene",
                "classification": "Passive Observation (Not a Confirmed Vulnerability)",
                "severity": "Low",
                "summary": (
                    f"Public DNS lookup for `_dmarc.{domain}` returned no DMARC TXT record. "
                    "Without DMARC, receiving mail servers lack policy guidance against domain spoofing."
                ),
                "evidence": f"_dmarc.{domain} TXT records: none observed.",
                "recommendation": "Deploy `_dmarc` starting with `p=none` aggregate reporting (`rua=`), progressing to `p=quarantine` or `p=reject`.",
            }
        )
    else:
        has_enforce = any("p=reject" in d or "p=quarantine" in d for d in dmarc_records)
        observations.append(
            {
                "observation_id": "PASSIVE-DNS-DMARC",
                "title": "DMARC Policy Observed in Public DNS",
                "category": "Email & DNS Hygiene",
                "classification": "Passive Observation (Informational)",
                "severity": "Informational",
                "summary": (
                    f"DMARC record found at `_dmarc.{domain}` "
                    + ("with enforcement (`quarantine`/`reject`)." if has_enforce else "in monitoring mode (`p=none`).")
                ),
                "evidence": "; ".join(dmarc_records),
                "recommendation": (
                    "Continue monitoring DMARC aggregate reports."
                    if has_enforce
                    else "Transition DMARC policy from `p=none` to `p=quarantine` or `p=reject` after validating legitimate mail flows."
                ),
            }
        )

    # 3. CAA (Certification Authority Authorization) Check
    caa_records = dns_records.get("CAA", [])
    if not caa_records:
        observations.append(
            {
                "observation_id": "PASSIVE-DNS-CAA",
                "title": "No CAA (Certification Authority Authorization) Record Observed",
                "category": "Certificate Governance",
                "classification": "Passive Observation (Not a Confirmed Vulnerability)",
                "severity": "Low",
                "summary": (
                    f"No DNS CAA record was observed for '{domain}'. CAA records restrict which Certificate "
                    "Authorities are permitted to issue TLS certificates for the domain."
                ),
                "evidence": f"CAA query for {domain}: 0 records.",
                "recommendation": "Publish DNS CAA `issue` / `issuewild` records listing only approved Certificate Authorities.",
            }
        )
    else:
        observations.append(
            {
                "observation_id": "PASSIVE-DNS-CAA",
                "title": "CAA Certificate Issuance Policy Configured",
                "category": "Certificate Governance",
                "classification": "Passive Observation (Informational)",
                "severity": "Informational",
                "summary": f"Observed {len(caa_records)} CAA record(s) restricting authorized CAs for '{domain}'.",
                "evidence": "; ".join(r["value"] for r in caa_records),
                "recommendation": "Keep CAA records aligned with active TLS certificate renewal providers.",
            }
        )

    # 4. IPv6 & DNS Redundancy
    ns_count = len(dns_records.get("NS", []))
    aaaa_count = len(dns_records.get("AAAA", []))
    observations.append(
        {
            "observation_id": "PASSIVE-DNS-INFRA",
            "title": "Public DNS Infrastructure & IPv6 Summary",
            "category": "DNS Architecture",
            "classification": "Passive Observation (Informational)",
            "severity": "Informational",
            "summary": (
                f"Observed {len(dns_records.get('A', []))} IPv4 (A) record(s), {aaaa_count} IPv6 (AAAA) record(s), "
                f"and {ns_count} authoritative nameserver(s)."
            ),
            "evidence": f"NS count={ns_count}, AAAA count={aaaa_count}, MX count={len(dns_records.get('MX', []))}",
            "recommendation": (
                "DNS redundancy looks healthy."
                if ns_count >= 2
                else "Ensure at least two geographically diverse authoritative nameservers are configured."
            ),
        }
    )

    # 5. Certificate Transparency Observations
    ct_total = ct_summary.get("total_ct_records_sampled", 0)
    wildcards = ct_summary.get("wildcard_certs_observed", 0)
    if ct_total > 0:
        observations.append(
            {
                "observation_id": "PASSIVE-CT-LOG",
                "title": "Certificate Transparency (CT) Public Issuance Footprint",
                "category": "Certificate Transparency",
                "classification": "Passive Observation (Informational)",
                "severity": "Informational",
                "summary": (
                    f"Sampled {ct_total} public CT log entries across "
                    f"{len(ct_summary.get('distinct_issuers', []))} distinct CA(s); "
                    f"observed {ct_summary.get('observed_subdomains_count', 0)} SAN/subdomain name(s) "
                    f"and {wildcards} wildcard certificate entry(ies)."
                ),
                "evidence": (
                    "Top Issuers: "
                    + ", ".join(
                        f"{i['issuer']} ({i['count']})"
                        for i in ct_summary.get("distinct_issuers", [])[:3]
                    )
                ),
                "recommendation": (
                    "Monitor CT logs continuously for unexpected certificate issuance and scope wildcard "
                    "certificates carefully to minimize shared key blast radius."
                ),
            }
        )
    else:
        observations.append(
            {
                "observation_id": "PASSIVE-CT-LOG",
                "title": "Certificate Transparency Log Data Unavailable or Empty",
                "category": "Certificate Transparency",
                "classification": "Passive Observation (Informational)",
                "severity": "Informational",
                "summary": "No Certificate Transparency entries were retrieved from crt.sh during this passive lookup.",
                "evidence": "CT log query returned 0 sampled records.",
                "recommendation": "Retry later if public CT log aggregators are temporarily rate-limited.",
            }
        )

    return observations


async def analyze_public_domain_passively(
    db: Session,
    raw_domain: str,
    dns_transport: Optional[httpx.AsyncBaseTransport] = None,
    ct_transport: Optional[httpx.AsyncBaseTransport] = None,
) -> PassiveDomainAnalysis:
    """Perform strictly passive public OSINT analysis for a public domain name."""
    domain = validate_passive_domain(raw_domain)

    dns_records, dns_ok = await _fetch_public_dns(domain, transport=dns_transport)
    ct_entries, ct_ok = await _fetch_certificate_transparency(domain, transport=ct_transport)

    provenance = "passive_live"
    if not dns_ok and not ct_ok:
        fixture = _load_passive_fixture(domain)
        if fixture:
            dns_records = fixture.get("dns_records", {})
            ct_entries = fixture.get("ct_entries", [])
            provenance = "demo_fixture"
        else:
            provenance = "passive_partial_or_offline"
            dns_records = {k: [] for k in (*DNS_RECORD_TYPES, "DMARC")}
    elif not dns_ok or not ct_ok:
        provenance = "passive_partial"

    ct_summary = _summarize_ct_entries(domain, ct_entries)
    observations = _generate_passive_observations(domain, dns_records, ct_summary)

    # Contextual public CVE intelligence (e.g., TLS / DNS / transport ecosystem advisories)
    # Explicitly labeled as contextual intelligence — NEVER attributed as confirmed on the domain.
    cve_res = await search_cves(db, "openssl")
    raw_items = cve_res.get("items", [])[:3]
    vuln_context: List[Dict[str, Any]] = []
    for item in raw_items:
        if isinstance(item, dict):
            cached_val = item.get("cached_at")
            vuln_context.append(
                {
                    "cve_id": item.get("cve_id"),
                    "description": item.get("description"),
                    "published_date": item.get("published_date"),
                    "last_modified_date": item.get("last_modified_date"),
                    "cvss_score": item.get("cvss_score"),
                    "cvss_version": item.get("cvss_version"),
                    "severity": item.get("severity", "Informational"),
                    "references": list(item.get("references") or []),
                    "source": item.get("source", "local_cache"),
                    "cached_at": cached_val.isoformat() if hasattr(cached_val, "isoformat") else cached_val,
                }
            )
        else:
            cached_val = getattr(item, "cached_at", None)
            vuln_context.append(
                {
                    "cve_id": item.cve_id,
                    "description": item.description,
                    "published_date": item.published_date,
                    "last_modified_date": item.last_modified_date,
                    "cvss_score": item.cvss_score,
                    "cvss_version": item.cvss_version,
                    "severity": item.severity,
                    "references": list(item.references or []),
                    "source": item.source,
                    "cached_at": cached_val.isoformat() if hasattr(cached_val, "isoformat") else cached_val,
                }
            )

    record = PassiveDomainAnalysis(
        domain=domain,
        provenance=provenance,
        dns_records=dns_records,
        certificate_summary=ct_summary,
        observations=observations,
        vulnerability_context=vuln_context,
        analyzed_at=datetime.now(timezone.utc),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    logger.info(
        "Completed passive domain analysis",
        extra={"extra_data": {"domain": domain, "provenance": provenance}},
    )
    return record
