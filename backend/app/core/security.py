"""Security controls: authorization scope enforcement, SSRF prevention, rate limiting, and upload checks."""

import ipaddress
import json
import re
import socket
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from fastapi import HTTPException, Request, UploadFile, status

from app.core.config import Settings, get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

# Explicitly forbidden addresses regardless of configuration (e.g., cloud metadata, multicast, unspecified)
BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure link-local metadata service
    ipaddress.ip_network("fe80::/10"),       # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),       # Unspecified / current network
    ipaddress.ip_network("224.0.0.0/4"),     # Multicast
    ipaddress.ip_network("240.0.0.0/4"),     # Reserved
    ipaddress.ip_network("ff00::/8"),        # IPv6 multicast
)


class ScopeValidationError(ValueError):
    """Raised when a target fails authorization or SSRF validation."""


@dataclass(frozen=True)
class ValidatedTarget:
    """Normalized and SSRF-validated target metadata."""

    raw_input: str
    scheme: str
    hostname: str
    port: Optional[int]
    resolved_ip: str
    normalized_url: str


def _is_ip_authorized(ip_str: str, settings: Settings) -> bool:
    """Check whether an IP address is explicitly allowed in the laboratory scope."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:169.254.169.254) so IPv4 rules apply strictly
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    for blocked in BLOCKED_NETWORKS:
        if ip_obj in blocked:
            return False

    if ip_obj.is_loopback:
        return True

    if not settings.allow_private_lab_networks:
        return False

    if ip_obj.is_global or not ip_obj.is_private:
        return False

    for cidr in settings.allowed_private_cidrs:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if ip_obj in net:
                return True
        except ValueError:
            continue

    return False


def resolve_and_validate_host(hostname: str, settings: Optional[Settings] = None) -> str:
    """Resolve a hostname and verify ALL returned IP addresses stay within authorized lab scope."""
    settings = settings or get_settings()
    clean_host = hostname.strip().lower().strip("[]")

    if not clean_host:
        raise ScopeValidationError("Target hostname cannot be empty.")

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(clean_host)
        if not _is_ip_authorized(str(ip_obj), settings):
            raise ScopeValidationError(
                f"Target IP '{clean_host}' is outside authorized localhost/private laboratory scope."
            )
        return str(ip_obj)
    except ValueError:
        pass

    # Hostname must be explicitly permitted or resolve strictly to authorized private/loopback IPs
    if (
        settings.allowed_lab_hosts
        and clean_host not in settings.allowed_lab_hosts
        and not clean_host.endswith(".localhost")
    ):
        raise ScopeValidationError(
            f"Hostname '{clean_host}' is not in ALLOWED_LAB_HOSTS. "
            "VulnScope restricts active assessments to explicitly authorized laboratory hosts."
        )

    try:
        addr_info = socket.getaddrinfo(clean_host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ScopeValidationError(f"Unable to resolve laboratory hostname '{clean_host}': {exc}") from exc

    resolved_ips: List[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        ip_str = sockaddr[0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ScopeValidationError(f"No IP addresses resolved for '{clean_host}'.")

    # Every resolved address must be authorized to mitigate DNS rebinding / dual-record SSRF
    for ip_str in resolved_ips:
        if not _is_ip_authorized(ip_str, settings):
            raise ScopeValidationError(
                f"Hostname '{clean_host}' resolved to unauthorized address '{ip_str}'. "
                "Public internet and metadata addresses are blocked."
            )

    return resolved_ips[0]


def validate_authorized_target(
    target: str,
    authorization_confirmed: bool,
    default_scheme: str = "http",
    settings: Optional[Settings] = None,
) -> ValidatedTarget:
    """Validate authorization flag, URL syntax, scheme, and resolved IP boundaries."""
    settings = settings or get_settings()

    if not authorization_confirmed:
        raise ScopeValidationError(
            "Explicit authorization confirmation is required before running any assessment."
        )

    raw = (target or "").strip()
    if not raw or len(raw) > 2048:
        raise ScopeValidationError("Target must be a non-empty host or URL under 2048 characters.")

    if any(ch.isspace() for ch in raw):
        raise ScopeValidationError("Target cannot contain whitespace.")

    candidate = raw if "://" in raw else f"{default_scheme}://{raw}"
    parsed = urlparse(candidate)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ScopeValidationError(
            f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are permitted."
        )

    if parsed.username or parsed.password:
        raise ScopeValidationError("Embedded credentials in target URLs are not permitted.")

    hostname = parsed.hostname
    if not hostname:
        raise ScopeValidationError("Unable to extract a valid hostname from target.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeValidationError(f"Invalid port number in target: {exc}") from exc

    if port is not None and not (1 <= port <= 65535):
        raise ScopeValidationError("Port must be between 1 and 65535.")

    resolved_ip = resolve_and_validate_host(hostname, settings=settings)

    netloc = f"[{hostname}]" if ":" in hostname else hostname
    if port:
        netloc = f"{netloc}:{port}"
    path = parsed.path or ""
    normalized_url = f"{parsed.scheme.lower()}://{netloc}{path}"

    return ValidatedTarget(
        raw_input=raw,
        scheme=parsed.scheme.lower(),
        hostname=hostname.lower(),
        port=port,
        resolved_ip=resolved_ip,
        normalized_url=normalized_url,
    )


class SlidingWindowRateLimiter:
    """In-memory per-client sliding window rate limiter for assessment endpoints."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, client_key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        bucket = self._buckets[client_key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

        if len(bucket) >= self.max_requests:
            retry_after = max(1, int(self.window_seconds - (now - bucket[0])))
            return False, retry_after

        bucket.append(now)
        return True, 0


_rate_limiter: Optional[SlidingWindowRateLimiter] = None


def get_rate_limiter() -> SlidingWindowRateLimiter:
    """Return shared rate limiter configured from settings."""
    global _rate_limiter
    if _rate_limiter is None:
        settings = get_settings()
        _rate_limiter = SlidingWindowRateLimiter(
            max_requests=settings.rate_limit_max_requests,
            window_seconds=settings.rate_limit_window_seconds,
        )
    return _rate_limiter


async def enforce_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing conservative request rate limits."""
    client_host = request.client.host if request.client else "unknown"
    allowed, retry_after = get_rate_limiter().check(client_host)
    if not allowed:
        logger.warning(
            "Rate limit exceeded",
            extra={"extra_data": {"client": client_host, "retry_after": retry_after}},
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded. Retry after {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )


async def validate_json_upload(
    file: UploadFile,
    max_bytes: Optional[int] = None,
) -> Tuple[str, dict]:
    """Validate uploaded cloud configuration JSON size, extension, and syntax."""
    settings = get_settings()
    limit = max_bytes or settings.max_upload_size_bytes

    filename = (file.filename or "upload.json").strip()
    if not filename.lower().endswith(".json"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .json configuration files are permitted.",
        )

    allowed_types = {"application/json", "text/json", "text/plain", "application/octet-stream", ""}
    if file.content_type and file.content_type.lower() not in allowed_types:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported content type '{file.content_type}'. Upload a valid JSON file.",
        )

    raw_bytes = await file.read(limit + 1)
    if len(raw_bytes) > limit:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {limit} bytes.",
        )
    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded JSON file is empty.",
        )

    try:
        decoded = raw_bytes.decode("utf-8")
        parsed = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid UTF-8 JSON file: {exc}",
        ) from exc

    if not isinstance(parsed, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Top-level JSON structure must be an object.",
        )

    # Sanitize filename to basename only
    safe_name = filename.replace("\\", "/").split("/")[-1]
    return safe_name, parsed


DOMAIN_LABEL_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
RESERVED_PASSIVE_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".localdomain",
    ".lan",
    ".home",
    ".arpa",
    ".test",
    ".invalid",
)


def validate_passive_domain(raw_input: str) -> str:
    """Validate and normalize a public domain name for strictly passive OSINT analysis.

    Rejects IP literals, localhost, internal/reserved suffixes, ports, credentials, and
    malformed strings so the passive module can never be abused for internal SSRF.
    """
    text = (raw_input or "").strip().lower()
    if not text or len(text) > 512:
        raise ValueError("Domain input must be non-empty and under 512 characters.")
    if any(ch.isspace() for ch in text):
        raise ValueError("Domain cannot contain whitespace.")

    candidate = text if "://" in text else f"https://{text}"
    parsed = urlparse(candidate)

    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials are not permitted in domain input.")

    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        raise ValueError("Could not extract a valid domain name.")

    # Reject raw IP addresses (IPv4/IPv6) to ensure passive lookup operates on public domains only
    try:
        ipaddress.ip_address(hostname)
        raise ValueError("Passive Website Analysis accepts public domain names only, not IP addresses.")
    except ValueError as exc:
        if "Passive Website Analysis" in str(exc):
            raise

    if hostname == "localhost" or any(hostname.endswith(sfx) for sfx in RESERVED_PASSIVE_SUFFIXES):
        raise ValueError(
            f"Domain '{hostname}' is a local or reserved hostname and cannot be queried as a public domain."
        )

    if not DOMAIN_LABEL_RE.match(hostname):
        raise ValueError(
            f"'{hostname}' is not a valid public domain name (example: google.com)."
        )

    return hostname


def validate_authorized_ldap_target(
    host: str,
    port: int,
    authorization_confirmed: bool,
    settings: Optional[Settings] = None,
) -> Tuple[str, str, int]:
    """Validate authorization and SSRF scope for read-only laboratory LDAP queries."""
    settings = settings or get_settings()
    if not authorization_confirmed:
        raise ScopeValidationError(
            "Explicit authorization confirmation is required before auditing a directory."
        )
    clean_host = (host or "").strip().lower()
    if not clean_host or any(ch.isspace() for ch in clean_host):
        raise ScopeValidationError("Directory host must be a valid non-empty hostname or loopback IP.")
    if not (1 <= port <= 65535):
        raise ScopeValidationError("Directory port must be between 1 and 65535.")

    resolved_ip = resolve_and_validate_host(clean_host, settings=settings)
    return clean_host, resolved_ip, port

