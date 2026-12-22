"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    db_path: str = "/var/lib/upanel/upanel.db"
    worker_sock: str = "/run/upanel/worker.sock"
    worker_token: str = ""
    base_domain: str = ""
    portal_fqdn: str = "portal.example.com"
    portal_url: str = ""
    admin_user: str = "admin"
    existing_users: tuple[str, ...] = field(default_factory=tuple)
    certbot_email: str = "admin@example.com"
    base_home: str = "/mnt/data/home"
    certs_dir: str = "/etc/upanel/certs"
    ssh_host: str = ""
    cookie_name: str = "upanel_session"
    sso_cookie_name: str = "upanel_proxy_sso"
    sso_ticket_ttl_sec: int = 60
    cookie_secure: bool = True
    session_ttl_hours: int = 168
    activation_ttl_hours: int = 24
    port_pool_start: int = 20000
    port_pool_end: int = 59999
    port_block_size: int = 100
    rate_limit_max: int = 10
    rate_limit_window_sec: int = 300

    @classmethod
    def from_env(cls) -> "Settings":
        base_domain = os.environ.get("UPANEL_BASE_DOMAIN", "").strip().lower()
        portal_fqdn = os.environ.get("UPANEL_PORTAL_FQDN", "").strip().lower()
        if not portal_fqdn:
            portal_fqdn = f"portal.{base_domain}" if base_domain else "portal.example.com"
        portal_url = os.environ.get("UPANEL_PORTAL_URL", "").strip().rstrip("/")
        existing_raw = os.environ.get("UPANEL_EXISTING_USERS", "")
        existing = tuple(u.strip() for u in existing_raw.split(",") if u.strip())
        return cls(
            db_path=os.environ.get("UPANEL_DB_PATH", "/var/lib/upanel/upanel.db"),
            worker_sock=os.environ.get("UPANEL_WORKER_SOCK", "/run/upanel/worker.sock"),
            worker_token=os.environ.get("UPANEL_WORKER_TOKEN", "").strip(),
            base_domain=base_domain,
            portal_fqdn=portal_fqdn,
            portal_url=portal_url,
            admin_user=os.environ.get("UPANEL_ADMIN_USER", "admin").strip(),
            existing_users=existing,
            certbot_email=os.environ.get("UPANEL_CERTBOT_EMAIL", "admin@example.com").strip(),
            base_home=os.environ.get("UPANEL_BASE_HOME", "/mnt/data/home").strip(),
            certs_dir=os.environ.get("UPANEL_CERTS_DIR", "/etc/upanel/certs").strip(),
            ssh_host=os.environ.get("UPANEL_SSH_HOST", "").strip() or portal_fqdn,
            cookie_secure=_env_bool("UPANEL_COOKIE_SECURE", True),
            session_ttl_hours=int(os.environ.get("UPANEL_SESSION_TTL_HOURS", "168")),
            activation_ttl_hours=int(os.environ.get("UPANEL_ACTIVATION_TTL_HOURS", "24")),
            port_pool_start=int(os.environ.get("UPANEL_PORT_POOL_START", "20000")),
            port_pool_end=int(os.environ.get("UPANEL_PORT_POOL_END", "59999")),
            port_block_size=int(os.environ.get("UPANEL_PORT_BLOCK_SIZE", "100")),
        )

    def build_portal_base_url(self, *, https_hint: bool = True) -> str:
        if self.portal_url:
            return self.portal_url.rstrip("/")
        scheme = "https" if (https_hint or self.cookie_secure) else "http"
        return f"{scheme}://{self.portal_fqdn}"

    def build_activation_url(self, token: str, *, https_hint: bool = True) -> str:
        base = self.build_portal_base_url(https_hint=https_hint)
        return f"{base}/#/activate?token={token}"
