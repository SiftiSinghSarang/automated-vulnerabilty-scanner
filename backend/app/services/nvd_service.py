"""NIST National Vulnerability Database (NVD) API v2.0 Integration with Caching & Rate Limiting (Module D)."""

import asyncio
import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.models.models import VulnerabilityIntel
from app.risk.engine import severity_from_cvss

logger = get_logger(__name__)

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_last_nvd_call_ts: float = 0.0
_nvd_lock = asyncio.Lock()


def _resolve_fixture_path() -> Optional[Path]:
    """Locate demonstration NVD fixture file across local dev and Docker layouts."""
    candidates = [
        Path(__file__).resolve().parents[3] / "demo" / "fixtures" / "nvd_sample.json",
        Path("/app/demo/fixtures/nvd_sample.json"),
        Path("demo/fixtures/nvd_sample.json"),
    ]
    for path in candidates:
        if path.exists():
            return path
    return None


def _parse_nvd_cve_item(item: Dict[str, Any], source: str) -> Dict[str, Any]:
    """Normalize an NVD 2.0 `vulnerabilities[*]` object into VulnScope schema."""
    cve = item.get("cve", {})
    cve_id = str(cve.get("id", "")).upper()

    descriptions = cve.get("descriptions", [])
    en_desc = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
        descriptions[0].get("value", "No description available.") if descriptions else "No description available.",
    )

    metrics = cve.get("metrics", {})
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    severity = "Informational"

    for metric_key, ver_label in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        metric_list = metrics.get(metric_key, [])
        if metric_list:
            cvss_data = metric_list[0].get("cvssData", {})
            raw_score = cvss_data.get("baseScore")
            if raw_score is not None:
                cvss_score = float(raw_score)
                cvss_version = str(cvss_data.get("version", ver_label))
                raw_sev = str(
                    cvss_data.get("baseSeverity")
                    or metric_list[0].get("baseSeverity")
                    or ""
                ).title()
                severity = raw_sev if raw_sev in {"Critical", "High", "Medium", "Low"} else severity_from_cvss(cvss_score)
                break

    refs = [r.get("url") for r in cve.get("references", []) if r.get("url")][:8]

    return {
        "cve_id": cve_id,
        "description": en_desc,
        "published_date": cve.get("published"),
        "last_modified_date": cve.get("lastModified"),
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "severity": severity,
        "references": refs,
        "source": source,
    }


def _upsert_cache(db: Session, records: List[Dict[str, Any]]) -> None:
    """Persist fetched CVE records in SQLite cache."""
    now = datetime.now(timezone.utc)
    for rec in records:
        existing = (
            db.query(VulnerabilityIntel)
            .filter(VulnerabilityIntel.cve_id == rec["cve_id"])
            .first()
        )
        if existing:
            existing.description = rec["description"]
            existing.published_date = rec["published_date"]
            existing.last_modified_date = rec["last_modified_date"]
            existing.cvss_score = rec["cvss_score"]
            existing.cvss_version = rec["cvss_version"]
            existing.severity = rec["severity"]
            existing.references = rec["references"]
            existing.source = rec["source"]
            existing.cached_at = now
        else:
            db.add(
                VulnerabilityIntel(
                    cve_id=rec["cve_id"],
                    description=rec["description"],
                    published_date=rec["published_date"],
                    last_modified_date=rec["last_modified_date"],
                    cvss_score=rec["cvss_score"],
                    cvss_version=rec["cvss_version"],
                    severity=rec["severity"],
                    references=rec["references"],
                    source=rec["source"],
                    cached_at=now,
                )
            )
    db.commit()


def _load_fixture_matches(query: str) -> List[Dict[str, Any]]:
    """Search bundled demonstration NVD fixtures for offline or fallback display."""
    path = _resolve_fixture_path()
    if not path:
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []

    q_lower = query.strip().lower()
    matches: List[Dict[str, Any]] = []
    for item in payload.get("vulnerabilities", []):
        parsed = _parse_nvd_cve_item(item, source="demo_fixture")
        if not q_lower or q_lower in parsed["cve_id"].lower() or q_lower in parsed["description"].lower():
            matches.append(parsed)
    return matches


def _query_local_cache(db: Session, query: str, ttl_hours: int) -> List[VulnerabilityIntel]:
    """Return non-expired cached CVE entries matching a CVE ID or keyword."""
    cutoff = datetime.now(timezone.utc) - timedelta(hours=ttl_hours)
    q_clean = query.strip()

    stmt = db.query(VulnerabilityIntel).filter(VulnerabilityIntel.cached_at >= cutoff)
    if q_clean:
        like_pat = f"%{q_clean}%"
        stmt = stmt.filter(
            or_(
                VulnerabilityIntel.cve_id.ilike(like_pat),
                VulnerabilityIntel.description.ilike(like_pat),
            )
        )
    return stmt.order_by(VulnerabilityIntel.cvss_score.desc().nullslast()).limit(25).all()


async def _fetch_from_nvd_api(query: str) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Query NIST NVD API v2.0 with conservative rate limiting and error handling."""
    global _last_nvd_call_ts
    settings = get_settings()

    if not settings.nvd_enable_live_api:
        return [], "Live NVD API queries are disabled in configuration."

    params: Dict[str, str] = {"resultsPerPage": "15"}
    if CVE_PATTERN.match(query):
        params["cveId"] = query.upper()
    else:
        params["keywordSearch"] = query

    headers = {"User-Agent": "VulnScope-Cybersecurity-Research/1.0"}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key

    # NVD rate limit: 5 requests / 30s without API key (~6.2s spacing) or 50 / 30s with key
    min_interval = 0.7 if settings.nvd_api_key else 6.2
    async with _nvd_lock:
        elapsed = time.monotonic() - _last_nvd_call_ts
        if _last_nvd_call_ts > 0 and elapsed < min_interval:
            await asyncio.sleep(min_interval - elapsed)

        try:
            async with httpx.AsyncClient(timeout=settings.nvd_request_timeout_seconds) as client:
                resp = await client.get(settings.nvd_api_base_url, params=params, headers=headers)
            _last_nvd_call_ts = time.monotonic()

            if resp.status_code == 403 or resp.status_code == 429:
                return [], f"NVD API rate limit or access threshold reached (HTTP {resp.status_code})."
            resp.raise_for_status()
            data = resp.json()
            items = [
                _parse_nvd_cve_item(entry, source="nvd_live")
                for entry in data.get("vulnerabilities", [])
            ]
            return items, None
        except httpx.TimeoutException:
            return [], "NIST NVD API request timed out."
        except httpx.HTTPError as exc:
            return [], f"NIST NVD API unavailable: {exc}"
        except ValueError as exc:
            return [], f"Invalid JSON received from NVD API: {exc}"


async def search_cves(db: Session, query: str, force_refresh: bool = False) -> Dict[str, Any]:
    """Search CVEs across local cache, live NIST NVD API, and demonstration fixtures.

    Explicitly marks the provenance (`nvd_live`, `local_cache`, or `demo_fixture`) so users
    never confuse fixture data with live advisory data.
    """
    settings = get_settings()
    clean_query = (query or "").strip()[:120]

    # Empty query returns cached + fixture highlights
    if not clean_query:
        cached = _query_local_cache(db, "", settings.nvd_cache_ttl_hours)
        if cached:
            return {
                "query": "",
                "total_results": len(cached),
                "source_summary": "local_cache",
                "notice": "Displaying locally cached vulnerability intelligence. Enter a CVE ID or keyword to query NIST NVD.",
                "items": cached,
            }
        fixtures = _load_fixture_matches("")
        return {
            "query": "",
            "total_results": len(fixtures),
            "source_summary": "demo_fixture",
            "notice": "Displaying bundled demonstration CVE fixtures (no live NVD query executed yet).",
            "items": fixtures,
        }

    # 1. Check fresh local cache unless refresh requested
    if not force_refresh:
        cached = _query_local_cache(db, clean_query, settings.nvd_cache_ttl_hours)
        if cached:
            # Mark returned items transparently as local_cache while keeping origin clarity
            items_out = []
            for row in cached:
                items_out.append(
                    {
                        "cve_id": row.cve_id,
                        "description": row.description,
                        "published_date": row.published_date,
                        "last_modified_date": row.last_modified_date,
                        "cvss_score": row.cvss_score,
                        "cvss_version": row.cvss_version,
                        "severity": row.severity,
                        "references": row.references or [],
                        "source": "local_cache",
                        "cached_at": row.cached_at,
                    }
                )
            return {
                "query": clean_query,
                "total_results": len(items_out),
                "source_summary": "local_cache",
                "notice": f"Retrieved {len(items_out)} CVE record(s) from local SQLite cache (TTL {settings.nvd_cache_ttl_hours}h).",
                "items": items_out,
            }

    # 2. Query live NIST NVD API
    live_items, err = await _fetch_from_nvd_api(clean_query)
    if live_items:
        _upsert_cache(db, live_items)
        return {
            "query": clean_query,
            "total_results": len(live_items),
            "source_summary": "nvd_live",
            "notice": (
                f"Retrieved {len(live_items)} live record(s) from NIST NVD API v2.0 and cached locally. "
                "Note: CVE applicability requires confirming exact software version and configuration."
            ),
            "items": live_items,
        }

    # 3. Fallback to demonstration fixtures if offline or NVD returned an error
    fixtures = _load_fixture_matches(clean_query)
    if fixtures:
        return {
            "query": clean_query,
            "total_results": len(fixtures),
            "source_summary": "demo_fixture",
            "notice": (
                f"NIST NVD live lookup fallback ({err or 'no live match'}); "
                "displaying offline demonstration fixtures for educational reference."
            ),
            "items": fixtures,
        }

    return {
        "query": clean_query,
        "total_results": 0,
        "source_summary": "nvd_live" if err is None else "unavailable",
        "notice": err or f"No CVE records matched '{clean_query}'.",
        "items": [],
    }


CVE_BANNER_DISCLAIMER = (
    "Banner & Keyword Match Only — Potential Vulnerability Requiring Verification: "
    "Software version strings exposed over the network do not account for OS vendor "
    "security backports (e.g., Debian/Ubuntu/Alpine patches), non-default build flags, "
    "or mitigating firewall/runtime configurations. Never classify a candidate CVE as confirmed "
    "without checking actual package revisions on the target host."
)

SOFTWARE_PRODUCT_ALIASES: Dict[str, str] = {
    "basehttpserver": "werkzeug",
    "basehttp": "werkzeug",
    "simplehttp": "python",
    "httpd": "apache",
    "apache httpd": "apache",
    "openssh": "openssh",
    "ssh": "openssh",
    "openssl": "openssl",
    "xz": "xz",
    "liblzma": "xz",
}


def normalize_software_query(product: str, version: str = "") -> Tuple[str, Optional[str]]:
    """Sanitize a software banner and extract its canonical search keyword + major.minor token."""
    clean_prod = re.sub(r"[^\w.\-+ ]+", " ", (product or "")).strip()[:80]
    clean_ver = re.sub(r"[^\w.\-+]+", "", (version or "")).strip()[:40]

    lowered = clean_prod.lower()
    canonical = next(
        (alias for key, alias in SOFTWARE_PRODUCT_ALIASES.items() if key in lowered),
        clean_prod,
    )
    ver_match = re.search(r"(\d+\.\d+)", clean_ver)
    major_minor = ver_match.group(1) if ver_match else None
    return canonical, major_minor


async def match_software_version_cves(
    db: Session,
    product: str,
    version: str = "",
) -> Dict[str, Any]:
    """Conservatively match a detected software product/version against CVE intelligence.

    Always labels results as potential advisories with explicit confidence tiers (`Medium` when
    version token also matches advisory text, `Low` when product-only) and backport disclaimers.
    """
    canonical, major_minor = normalize_software_query(product, version)
    clean_product = (product or "").strip()[:80]
    clean_version = (version or "").strip()[:40]

    if not canonical:
        return {
            "product": clean_product,
            "version": clean_version,
            "normalized_query": "",
            "source_summary": "none",
            "disclaimer": CVE_BANNER_DISCLAIMER,
            "total_matches": 0,
            "matches": [],
        }

    query_terms = [f"{canonical} {major_minor}"] if major_minor else []
    query_terms.append(canonical)

    merged_by_cve: Dict[str, Any] = {}
    primary_source = "demo_fixture"
    for term in query_terms:
        search_res = await search_cves(db=db, query=term, force_refresh=False)
        items = search_res.get("items", [])
        if items and primary_source == "demo_fixture":
            primary_source = search_res.get("source_summary", "demo_fixture")
        for it in items:
            cid = it.cve_id if hasattr(it, "cve_id") else it["cve_id"]
            if cid not in merged_by_cve:
                merged_by_cve[cid] = it

    # Include bundled demonstration fixtures for canonical product/version matching
    for fx in _load_fixture_matches(canonical):
        if fx["cve_id"] not in merged_by_cve:
            merged_by_cve[fx["cve_id"]] = fx

    items = list(merged_by_cve.values())

    matched: List[Dict[str, Any]] = []
    for item in items:
        cve_id = item.cve_id if hasattr(item, "cve_id") else item["cve_id"]
        desc = item.description if hasattr(item, "description") else item["description"]
        severity = item.severity if hasattr(item, "severity") else item["severity"]
        cvss_score = item.cvss_score if hasattr(item, "cvss_score") else item.get("cvss_score")
        cvss_version = item.cvss_version if hasattr(item, "cvss_version") else item.get("cvss_version")
        pub_date = item.published_date if hasattr(item, "published_date") else item.get("published_date")
        refs = item.references if hasattr(item, "references") else (item.get("references") or [])
        source = item.source if hasattr(item, "source") else item.get("source", "demo_fixture")

        desc_lower = (desc or "").lower()
        exact_ver_hit = bool(clean_version and clean_version.lower() in desc_lower)
        minor_ver_hit = bool(major_minor and major_minor in desc_lower)

        if exact_ver_hit or minor_ver_hit:
            confidence = "Medium"
            reason = (
                f"Product keyword '{canonical}' and version indicator '{clean_version or major_minor}' "
                "matched advisory text; verify distribution security backports."
            )
        else:
            confidence = "Low"
            reason = (
                f"Product keyword '{canonical}' matched advisory text without confirmed version range match "
                f"for '{clean_version or 'unspecified'}'; treat as informational context only."
            )

        matched.append(
            {
                "cve_id": cve_id,
                "severity": severity,
                "cvss_score": cvss_score,
                "cvss_version": cvss_version,
                "confidence": confidence,
                "match_reason": reason,
                "verification_status": "Potential Vulnerability — Verify Patch Level",
                "description": desc,
                "published_date": pub_date,
                "references": refs,
                "source": source,
            }
        )

    # Sort Medium confidence first, then highest CVSS descending
    matched.sort(
        key=lambda m: (0 if m["confidence"] == "Medium" else 1, -(m["cvss_score"] or 0.0)),
    )

    return {
        "product": clean_product,
        "version": clean_version,
        "normalized_query": canonical,
        "source_summary": primary_source,
        "disclaimer": CVE_BANNER_DISCLAIMER,
        "total_matches": len(matched),
        "matches": matched[:10],
    }
