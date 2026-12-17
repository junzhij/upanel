"""Idempotent CLI bootstrap run during host installation."""

from __future__ import annotations

import argparse
import sys

from shared.validators import validate_domain
from web.app.config import Settings
from web.app.db import get_conn, init_db, utc_now
from web.app.services import (
    create_activation_token,
    import_existing_os_users,
    sync_user_ssh_keys,
)
from web.app.worker_client import WorkerClient


def bootstrap(*, reset_admin: bool = False) -> None:
    settings = Settings.from_env()
    init_db(settings.db_path, default_port_block_size=settings.port_block_size)
    worker = WorkerClient(settings.worker_sock, settings.worker_token)

    with get_conn(settings.db_path) as conn:
        portal_has_tls = False
        # Sync portal nginx config first so the worker reports whether a cert exists
        # on disk (private keys are never mounted into the web container).
        try:
            sync_res = worker.call(
                "nginx.sync_portal",
                {
                    "portal_fqdn": settings.portal_fqdn,
                    "base_domain": settings.base_domain or None,
                },
            )
            portal_has_tls = bool(isinstance(sync_res, dict) and sync_res.get("tls_active"))
        except Exception as exc:
            print(f"[bootstrap] Warning: portal nginx sync deferred: {exc}", file=sys.stderr)

        if settings.base_domain:
            dom = validate_domain(settings.base_domain)
            has_cert = portal_has_tls
            tls_mode = "cf_origin" if has_cert else "http_only"
            existing_dom = conn.execute(
                "SELECT id FROM base_domains WHERE domain = ?", (dom,)
            ).fetchone()
            if existing_dom is None:
                conn.execute(
                    """
                    INSERT INTO base_domains
                        (domain, tls_mode, cert_path, key_path, enabled, created_at)
                    VALUES (?, ?, ?, ?, 1, ?)
                    """,
                    (
                        dom,
                        tls_mode,
                        f"/etc/upanel/certs/{dom}/fullchain.pem" if has_cert else None,
                        f"/etc/upanel/certs/{dom}/privkey.pem" if has_cert else None,
                        utc_now(),
                    ),
                )
            elif has_cert:
                conn.execute(
                    """
                    UPDATE base_domains
                    SET tls_mode = 'cf_origin', cert_path = ?, key_path = ?
                    WHERE domain = ?
                    """,
                    (
                        f"/etc/upanel/certs/{dom}/fullchain.pem",
                        f"/etc/upanel/certs/{dom}/privkey.pem",
                        dom,
                    ),
                )
            conn.commit()

        imported = import_existing_os_users(
            conn,
            settings,
            worker,
            actor_user_id=None,
            actor_username="bootstrap",
        )
        print(f"[bootstrap] Imported/checked existing OS users: {[u['username'] for u in imported]}")

        # Ensure authorized_keys.d stays aligned for all non-deleted, non-suspended users
        rows = conn.execute(
            "SELECT id, username FROM users WHERE status IN ('active', 'pending', 'unmanaged')"
        ).fetchall()
        for r in rows:
            sync_user_ssh_keys(conn, worker, int(r["id"]), str(r["username"]))

        admin = conn.execute(
            "SELECT * FROM users WHERE username = ?", (settings.admin_user,)
        ).fetchone()
        if admin is None:
            print(
                f"[bootstrap] ERROR: Admin OS user '{settings.admin_user}' not found on host.",
                file=sys.stderr,
            )
            sys.exit(1)

        if not admin["password_hash"] or reset_admin:
            raw_token, expires_at = create_activation_token(
                conn,
                settings,
                user_id=int(admin["id"]),
                purpose="activate" if not admin["password_hash"] else "reset_password",
                created_by=None,
            )
            conn.commit()
            url = settings.build_activation_url(raw_token, https_hint=portal_has_tls)
            print("")
            print("================================================================")
            print(f" upanel admin user: {settings.admin_user}")
            print(f" One-time activation URL (expires {expires_at}):")
            print(f" {url}")
            print("================================================================")
            print("")
        else:
            print(f"[bootstrap] Admin '{settings.admin_user}' already has a password configured.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Bootstrap upanel database and admin user")
    parser.add_argument(
        "--reset-admin",
        action="store_true",
        help="Generate a new one-time password reset link for UPANEL_ADMIN_USER",
    )
    args = parser.parse_args()
    bootstrap(reset_admin=args.reset_admin)


if __name__ == "__main__":
    main()
