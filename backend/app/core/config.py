"""Application configuration management using Pydantic settings."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized configuration for VulnScope backend services."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="VulnScope", alias="VULNSCOPE_APP_NAME")
    app_version: str = "1.0.0"
    env: str = Field(default="development", alias="VULNSCOPE_ENV")
    host: str = Field(default="127.0.0.1", alias="VULNSCOPE_HOST")
    port: int = Field(default=8000, alias="VULNSCOPE_PORT")
    log_level: str = Field(default="INFO", alias="VULNSCOPE_LOG_LEVEL")

    database_url: str = Field(
        default="sqlite:///./data/vulnscope.db",
        alias="DATABASE_URL",
    )

    cors_origins_raw: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000",
        alias="CORS_ORIGINS",
    )

    # Authorization & Scope Controls
    allow_private_lab_networks: bool = Field(
        default=True,
        alias="ALLOW_PRIVATE_LAB_NETWORKS",
    )
    allowed_lab_hosts_raw: str = Field(
        default="localhost,127.0.0.1,::1,insecure-app,secure-app,demo-tls,ad-lab-dc,host.docker.internal",
        alias="ALLOWED_LAB_HOSTS",
    )
    allowed_private_cidrs_raw: str = Field(
        default="127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
        alias="ALLOWED_PRIVATE_CIDRS",
    )

    # Safety Limits
    scan_timeout_seconds: float = Field(default=2.0, alias="SCAN_TIMEOUT_SECONDS")
    web_request_timeout_seconds: float = Field(
        default=5.0,
        alias="WEB_REQUEST_TIMEOUT_SECONDS",
    )
    rate_limit_max_requests: int = Field(default=30, alias="RATE_LIMIT_MAX_REQUESTS")
    rate_limit_window_seconds: int = Field(default=60, alias="RATE_LIMIT_WINDOW_SECONDS")
    default_lab_ports_raw: str = Field(
        default="22,80,443,3000,5000,5432,6379,8000,8080,8081,8082,8443,8444,9000",
        alias="DEFAULT_LAB_PORTS",
    )

    # Uploads & Reports
    max_upload_size_bytes: int = Field(default=1_048_576, alias="MAX_UPLOAD_SIZE_BYTES")
    reports_dir: str = Field(default="./data/reports", alias="REPORTS_DIR")

    # NIST NVD API
    nvd_api_base_url: str = Field(
        default="https://services.nvd.nist.gov/rest/json/cves/2.0",
        alias="NVD_API_BASE_URL",
    )
    nvd_api_key: str = Field(default="", alias="NVD_API_KEY")
    nvd_cache_ttl_hours: int = Field(default=24, alias="NVD_CACHE_TTL_HOURS")
    nvd_request_timeout_seconds: float = Field(
        default=10.0,
        alias="NVD_REQUEST_TIMEOUT_SECONDS",
    )
    nvd_enable_live_api: bool = Field(default=True, alias="NVD_ENABLE_LIVE_API")

    # Passive Website Analysis (Public OSINT / DNS-over-HTTPS / Certificate Transparency)
    passive_dns_doh_url: str = Field(
        default="https://dns.google/resolve",
        alias="PASSIVE_DNS_DOH_URL",
    )
    passive_ct_url: str = Field(
        default="https://crt.sh/",
        alias="PASSIVE_CT_URL",
    )
    passive_request_timeout_seconds: float = Field(
        default=8.0,
        alias="PASSIVE_REQUEST_TIMEOUT_SECONDS",
    )
    passive_enable_live_apis: bool = Field(default=True, alias="PASSIVE_ENABLE_LIVE_APIS")

    # Active Directory Lab Read-Only Audit Settings
    ad_lab_default_host: str = Field(default="ad-lab-dc", alias="AD_LAB_DEFAULT_HOST")
    ad_lab_default_port: int = Field(default=3389, alias="AD_LAB_DEFAULT_PORT")
    ad_lab_base_dn: str = Field(default="dc=vulnscope,dc=lab", alias="AD_LAB_BASE_DN")
    ad_lab_bind_dn: str = Field(default="", alias="AD_LAB_BIND_DN")
    ad_lab_bind_password: str = Field(default="", alias="AD_LAB_BIND_PASSWORD")
    ad_inactive_days_threshold: int = Field(default=90, alias="AD_INACTIVE_DAYS_THRESHOLD")

    # Nmap Authorized Recon & Passive Subdomain Discovery
    nmap_timeout_seconds: float = Field(default=30.0, alias="NMAP_TIMEOUT_SECONDS")
    subdomain_max_verify: int = Field(default=30, alias="SUBDOMAIN_MAX_VERIFY")

    @property
    def cors_origins(self) -> List[str]:
        """Parse comma-separated CORS origins."""
        return [item.strip() for item in self.cors_origins_raw.split(",") if item.strip()]

    @property
    def allowed_lab_hosts(self) -> List[str]:
        """Parse allowed hostnames for laboratory assessments."""
        return [
            item.strip().lower()
            for item in self.allowed_lab_hosts_raw.split(",")
            if item.strip()
        ]

    @property
    def allowed_private_cidrs(self) -> List[str]:
        """Parse allowed CIDR blocks for private laboratory networks."""
        return [
            item.strip()
            for item in self.allowed_private_cidrs_raw.split(",")
            if item.strip()
        ]

    @property
    def default_lab_ports(self) -> List[int]:
        """Parse bounded list of authorized TCP ports."""
        ports: List[int] = []
        for item in self.default_lab_ports_raw.split(","):
            item = item.strip()
            if item.isdigit():
                port_num = int(item)
                if 1 <= port_num <= 65535:
                    ports.append(port_num)
        return ports

    @property
    def reports_path(self) -> Path:
        """Resolve and ensure the generated reports directory exists."""
        path = Path(self.reports_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
