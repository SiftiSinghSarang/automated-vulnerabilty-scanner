"""Web Security Configuration Assessment Module (Module B)."""

from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin

import httpx

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import ScopeValidationError, ValidatedTarget, validate_authorized_target
from app.risk.engine import RawFinding

logger = get_logger(__name__)

MAX_REDIRECTS = 3


def _analyze_set_cookie_headers(cookie_headers: List[str], is_https: bool) -> List[RawFinding]:
    """Inspect Set-Cookie headers for missing Secure, HttpOnly, and SameSite flags."""
    findings: List[RawFinding] = []
    for raw_cookie in cookie_headers:
        lower = raw_cookie.lower()
        cookie_name = raw_cookie.split("=", 1)[0].strip() or "unnamed_cookie"
        missing_flags: List[str] = []

        if "httponly" not in lower:
            missing_flags.append("HttpOnly")
        if "samesite" not in lower:
            missing_flags.append("SameSite")
        if is_https and "secure" not in lower:
            missing_flags.append("Secure")
        elif not is_https and "secure" not in lower:
            missing_flags.append("Secure (requires HTTPS)")

        if missing_flags:
            severity = "Medium" if ("HttpOnly" in missing_flags or "SameSite" in missing_flags) else "Low"
            findings.append(
                RawFinding(
                    title=f"Insecure Cookie Attributes on '{cookie_name}'",
                    category="Session & Cookie Security",
                    module="web",
                    severity=severity,
                    confidence="Confirmed",
                    finding_classification="Confirmed Configuration Finding",
                    description=(
                        f"Cookie '{cookie_name}' was issued without protective security attributes: "
                        f"{', '.join(missing_flags)}."
                    ),
                    evidence=f"Set-Cookie: {raw_cookie}",
                    impact=(
                        "Missing HttpOnly allows client-side scripts (XSS) to read session cookies; "
                        "missing SameSite weakens CSRF defenses; missing Secure permits transmission over plaintext HTTP."
                    ),
                    remediation=(
                        "Set `HttpOnly; Secure; SameSite=Lax` (or `SameSite=Strict` for high-sensitivity sessions) "
                        "on all session and authentication cookies served over HTTPS."
                    ),
                    references=[
                        "https://owasp.org/www-community/controls/SecureCookieAttribute",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
                    ],
                )
            )
    return findings


async def run_web_assessment(
    validated_target: ValidatedTarget,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Tuple[List[RawFinding], Dict]:
    """Inspect HTTP response headers, cookie security attributes, and transport configuration.

    Implements safe manual redirect handling so every redirect hop is re-validated against
    the authorized laboratory scope before requesting.
    """
    settings = get_settings()
    current_target = validated_target
    visited_urls: List[str] = []
    response: httpx.Response | None = None

    client_kwargs: Dict = {
        "timeout": settings.web_request_timeout_seconds,
        "follow_redirects": False,
    }
    if transport is not None:
        client_kwargs["transport"] = transport
    else:
        # Local lab self-signed certs are evaluated separately by TLS module C
        client_kwargs["verify"] = False

    async with httpx.AsyncClient(**client_kwargs) as client:
        for _ in range(MAX_REDIRECTS + 1):
            visited_urls.append(current_target.normalized_url)
            response = await client.get(
                current_target.normalized_url,
                headers={"User-Agent": "VulnScope-Lab-Auditor/1.0"},
            )
            if response.is_redirect and "location" in response.headers:
                next_url = urljoin(current_target.normalized_url, response.headers["location"])
                try:
                    current_target = validate_authorized_target(
                        next_url,
                        authorization_confirmed=True,
                        settings=settings,
                    )
                except ScopeValidationError as exc:
                    raise ScopeValidationError(
                        f"Blocked unsafe redirect target '{next_url}': {exc}"
                    ) from exc
                continue
            break

    assert response is not None
    headers = {k.lower(): v for k, v in response.headers.items()}
    is_https = current_target.scheme == "https"
    content_type = headers.get("content-type", "")
    is_html_response = "text/html" in content_type.lower() or not content_type

    findings: List[RawFinding] = []

    # 1. HTTP vs HTTPS transport check
    if not is_https:
        findings.append(
            RawFinding(
                title="Web Application Served Over Unencrypted HTTP",
                category="Transport Security",
                module="web",
                severity="High",
                confidence="Confirmed",
                finding_classification="Confirmed Configuration Finding",
                description=(
                    f"Target {current_target.normalized_url} responded over plaintext HTTP "
                    f"(HTTP {response.status_code}) without transport encryption."
                ),
                evidence=f"Request URL: {current_target.normalized_url}; Response Status: {response.status_code}",
                impact=(
                    "Traffic transmitted over HTTP is vulnerable to passive eavesdropping and "
                    "active man-in-the-middle tampering on shared networks."
                ),
                remediation=(
                    "Serve the application exclusively over HTTPS (TLS 1.2+) and redirect HTTP "
                    "requests to HTTPS. For local development, use self-signed or mkcert laboratory certificates."
                ),
                references=[
                    "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                ],
            )
        )

    # 2. Content-Security-Policy (CSP)
    if "content-security-policy" not in headers:
        findings.append(
            RawFinding(
                title="Missing Content-Security-Policy (CSP) Header",
                category="HTTP Security Headers",
                module="web",
                severity="Medium" if is_html_response else "Low",
                confidence="Confirmed",
                finding_classification="Confirmed Configuration Finding",
                description=(
                    "The HTTP response does not include a Content-Security-Policy header. "
                    + (
                        "Because this endpoint serves HTML content, CSP is highly relevant to mitigate XSS."
                        if is_html_response
                        else "Note: For pure JSON APIs, CSP is less critical than for HTML pages, though a restrictive policy (`default-src 'none'`) adds defense-in-depth."
                    )
                ),
                evidence=f"Content-Type: '{content_type or 'unspecified'}'; Content-Security-Policy header absent.",
                impact=(
                    "Without CSP, browsers allow inline scripts and arbitrary external resource loads "
                    "if a cross-site scripting (XSS) flaw exists."
                ),
                remediation=(
                    "Configure a restrictive Content-Security-Policy header, e.g., "
                    "`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self'`."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
                ],
            )
        )

    # 3. Strict-Transport-Security (HSTS)
    if is_https and "strict-transport-security" not in headers:
        findings.append(
            RawFinding(
                title="Missing Strict-Transport-Security (HSTS) Header on HTTPS Endpoint",
                category="HTTP Security Headers",
                module="web",
                severity="Medium",
                confidence="Confirmed",
                finding_classification="Confirmed Configuration Finding",
                description=(
                    "The HTTPS endpoint did not return a Strict-Transport-Security header to enforce "
                    "browser-level HTTPS pinning."
                ),
                evidence=f"HTTPS URL {current_target.normalized_url} lacked `Strict-Transport-Security`.",
                impact=(
                    "Browsers may attempt initial plaintext HTTP connections, increasing exposure to "
                    "protocol downgrade or SSL-stripping attacks."
                ),
                remediation=(
                    "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses."
                ),
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"
                ],
            )
        )
    elif not is_https:
        findings.append(
            RawFinding(
                title="Strict-Transport-Security (HSTS) Not Applicable Over Plaintext HTTP",
                category="HTTP Security Headers",
                module="web",
                severity="Informational",
                confidence="Confirmed",
                finding_classification="Informational Observation",
                description=(
                    "RFC 6797 specifies that user agents must ignore HSTS headers received over "
                    "insecure HTTP connections. Enable HTTPS before deploying HSTS."
                ),
                evidence=f"Scheme is http; HSTS present in response: {'strict-transport-security' in headers}",
                impact="HSTS cannot protect users until the service is migrated to HTTPS.",
                remediation="Enable TLS/HTTPS first, then configure `Strict-Transport-Security`.",
                references=["https://datatracker.ietf.org/doc/html/rfc6797"],
            )
        )

    # 4. X-Content-Type-Options
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(
            RawFinding(
                title="Missing or Misconfigured X-Content-Type-Options Header",
                category="HTTP Security Headers",
                module="web",
                severity="Low",
                confidence="Confirmed",
                finding_classification="Confirmed Configuration Finding",
                description=(
                    "The response lacks `X-Content-Type-Options: nosniff`, permitting browsers "
                    "to MIME-sniff response payloads."
                ),
                evidence=f"Observed X-Content-Type-Options: '{headers.get('x-content-type-options', 'absent')}'",
                impact=(
                    "MIME type sniffing can cause browsers to interpret non-executable files "
                    "(such as user uploads or text) as executable HTML or JavaScript."
                ),
                remediation="Set `X-Content-Type-Options: nosniff` on all HTTP responses.",
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
                    "https://owasp.org/www-project-secure-headers/",
                ],
            )
        )

    # 5. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
    csp_val = headers.get("content-security-policy", "").lower()
    has_frame_ancestors = "frame-ancestors" in csp_val
    has_xfo = "x-frame-options" in headers
    if not has_frame_ancestors and not has_xfo:
        findings.append(
            RawFinding(
                title="Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
                category="HTTP Security Headers",
                module="web",
                severity="Medium" if is_html_response else "Low",
                confidence="Confirmed",
                finding_classification="Confirmed Configuration Finding",
                description=(
                    "Neither `X-Frame-Options` nor CSP `frame-ancestors` was present in the response."
                ),
                evidence="X-Frame-Options absent; CSP frame-ancestors directive absent.",
                impact=(
                    "Interactive HTML pages without framing restrictions can be embedded in malicious "
                    "iframes for clickjacking (UI redressing) attacks."
                ),
                remediation=(
                    "Configure `Content-Security-Policy: frame-ancestors 'self'` (or `'none'`) "
                    "and `X-Frame-Options: DENY` or `SAMEORIGIN`."
                ),
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"
                ],
            )
        )

    # 6. Referrer-Policy
    if "referrer-policy" not in headers:
        findings.append(
            RawFinding(
                title="Missing Referrer-Policy Header",
                category="HTTP Security Headers",
                module="web",
                severity="Low",
                confidence="Confirmed",
                finding_classification="Confirmed Configuration Finding",
                description=(
                    "The response does not specify a `Referrer-Policy` header to control URL "
                    "information leaked when navigating to external origins."
                ),
                evidence="Referrer-Policy header absent.",
                impact=(
                    "Sensitive query parameters or internal path structures may leak in the HTTP "
                    "`Referer` header to third-party links."
                ),
                remediation="Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"],
            )
        )

    # 7. Permissions-Policy
    if "permissions-policy" not in headers:
        findings.append(
            RawFinding(
                title="Missing Permissions-Policy Header",
                category="HTTP Security Headers",
                module="web",
                severity="Low" if is_html_response else "Informational",
                confidence="Confirmed",
                finding_classification="Confirmed Configuration Finding",
                description=(
                    "No `Permissions-Policy` header is set to restrict browser features such as "
                    "camera, microphone, or geolocation access."
                ),
                evidence="Permissions-Policy header absent.",
                impact=(
                    "Embedded third-party scripts or frames may access powerful browser APIs unless "
                    "explicitly restricted."
                ),
                remediation=(
                    "Set `Permissions-Policy: geolocation=(), microphone=(), camera=()` as a baseline."
                ),
                references=["https://owasp.org/www-project-secure-headers/"],
            )
        )

    # 8. Server / X-Powered-By information disclosure
    disclosed = []
    if "server" in headers and any(ch.isdigit() for ch in headers["server"]):
        disclosed.append(f"Server: {headers['server']}")
    elif "server" in headers:
        disclosed.append(f"Server: {headers['server']}")
    if "x-powered-by" in headers:
        disclosed.append(f"X-Powered-By: {headers['x-powered-by']}")

    if disclosed:
        has_version = any(any(c.isdigit() for c in d) for d in disclosed)
        findings.append(
            RawFinding(
                title="Web Server Technology Information Disclosure",
                category="Information Disclosure",
                module="web",
                severity="Low" if has_version else "Informational",
                confidence="Confirmed",
                finding_classification="Confirmed Configuration Finding",
                description=(
                    "Response headers expose backend web server or framework identifiers, "
                    "which can assist attackers in fingerprinting software stacks."
                ),
                evidence="; ".join(disclosed),
                impact=(
                    "Version banners reduce reconnaissance effort for attackers looking up known CVEs "
                    "targeting specific server builds."
                ),
                remediation=(
                    "Remove `X-Powered-By` and suppress detailed version tokens in the `Server` header "
                    "at the reverse proxy or application server layer."
                ),
                references=["https://owasp.org/www-project-web-security-testing-guide/"],
            )
        )

    # 9. Cookie attributes
    set_cookies = response.headers.get_list("set-cookie")
    findings.extend(_analyze_set_cookie_headers(set_cookies, is_https=is_https))

    metadata = {
        "final_url": current_target.normalized_url,
        "visited_urls": visited_urls,
        "status_code": response.status_code,
        "content_type": content_type,
        "headers_observed": dict(response.headers),
    }
    logger.info(
        "Completed web security configuration assessment",
        extra={"extra_data": {"url": current_target.normalized_url, "findings_count": len(findings)}},
    )
    return findings, metadata
