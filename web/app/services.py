"""Shared domain helpers (sessions, activation tokens, route sync, jobs, imports)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from fastapi import Response

from web.app.config import Settings
from web.app.db import (
    allocate_port_block,
    get_app_setting,
    get_conn,
    record_audit,
    utc_now,
)
from web.app.security import generate_token, sha256_hex
from web.app.worker_client import WorkerClient


def create_session(
    conn: sqlite3.Connection,
    settings: Settings,
    *,
    user_id: int,
    ip_address: str,
) -> tuple[str, str]:
    raw_token = generate_token(32)
    csrf_token = generate_token(24)
    expires_at = (
        datetime.now(timezone.utc) + timedelta(hours=settings.session_ttl_hours)
    ).isoformat()
    conn.execute(
        """
        INSERT INTO sessions (id, user_id, csrf_token, ip_address, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (sha256_hex(raw_token), user_id, csrf_token, ip_address, expires_at, utc_now()),
    )
    return raw_token, csrf_token


def set_session_cookie(response: Response, settings: Settings, raw_token: str) -> None:
    response.set_cookie(
        key=settings.cookie_name,
        value=raw_token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.cookie_name,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )


def create_activation_token(
    conn: sqlite3.Connection,
    settings: Settings,
    *,
    user_id: int,
    purpose: str,
    created_by: int | None,
) -> tuple[str, str]:
    # Invalidate prior unused tokens of the same purpose for this user
    conn.execute(
        """
        DELETE FROM activation_tokens
        WHERE user_id = ? AND purpose = ? AND used_at IS NULL
        """,
        (user_id, purpose),
    )
    raw = generate_token(32)
    expires_at = (
        datetime.now(timezone.utc) + timedelta(hours=settings.activation_ttl_hours)
    ).isoformat()
    conn.execute(
        """
        INSERT INTO activation_tokens
            (token_hash, user_id, purpose, expires_at, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (sha256_hex(raw), user_id, purpose, expires_at, created_by, utc_now()),
    )
    return raw, expires_at


def get_route_with_domain(
    conn: sqlite3.Connection, route_id: int
) -> sqlite3.Row | None:
    return conn.execute(
        """
        SELECT r.*, b.domain AS base_domain, b.tls_mode AS base_tls_mode,
               b.enabled AS base_enabled, u.username AS owner_username,
               u.status AS owner_status
        FROM proxy_routes r
        JOIN users u ON u.id = r.user_id
        LEFT JOIN base_domains b ON b.id = r.base_domain_id
        WHERE r.id = ?
        """,
        (route_id,),
    ).fetchone()


def parse_json_str_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw if isinstance(x, str) and x.strip()]
    if not raw or not isinstance(raw, str):
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(x) for x in parsed if isinstance(x, str) and x.strip()]
    except (ValueError, TypeError):
        pass
    return []


def route_to_worker_payload(row: sqlite3.Row) -> dict[str, Any]:
    effective_enabled = bool(row["enabled"]) and row["owner_status"] in ("active", "pending")
    if row["kind"] == "subdomain":
        if row["base_enabled"] == 0:
            effective_enabled = False
        tls_enabled = bool(row["tls_enabled"]) and row["base_tls_mode"] == "cf_origin"
    else:
        tls_enabled = bool(row["tls_enabled"]) and row["cert_status"] == "issued"
    keys = row.keys()
    return {
        "id": int(row["id"]),
        "kind": row["kind"],
        "base_domain": row["base_domain"],
        "fqdn": row["fqdn"],
        "target_port": int(row["target_port"]),
        "websocket": bool(row["websocket"]),
        "client_max_body": row["client_max_body"],
        "tls_enabled": tls_enabled,
        "enabled": effective_enabled,
        "sso_enabled": bool(row["sso_enabled"]) if "sso_enabled" in keys else False,
    }


def serialize_route(
    row: sqlite3.Row, *, sso_active_sessions: int = 0
) -> dict[str, Any]:
    keys = row.keys()
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "kind": row["kind"],
        "base_domain_id": row["base_domain_id"],
        "base_domain": row["base_domain"] if "base_domain" in keys else None,
        "base_tls_mode": row["base_tls_mode"] if "base_tls_mode" in keys else None,
        "subdomain_label": row["subdomain_label"],
        "fqdn": row["fqdn"],
        "target_port": row["target_port"],
        "websocket": bool(row["websocket"]),
        "client_max_body": row["client_max_body"],
        "tls_enabled": bool(row["tls_enabled"]),
        "cert_status": row["cert_status"],
        "cert_expires_at": row["cert_expires_at"],
        "enabled": bool(row["enabled"]),
        "sso_enabled": bool(row["sso_enabled"]) if "sso_enabled" in keys else False,
        "sso_mode": str(row["sso_mode"] or "owner_or_admin") if "sso_mode" in keys else "owner_or_admin",
        "sso_allowed_users": parse_json_str_list(row["sso_allowed_users"]) if "sso_allowed_users" in keys else [],
        "sso_bypass_paths": parse_json_str_list(row["sso_bypass_paths"]) if "sso_bypass_paths" in keys else [],
        "sso_active_sessions": int(sso_active_sessions),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def sync_user_ssh_keys(
    conn: sqlite3.Connection, worker: WorkerClient, user_id: int, username: str
) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT public_key FROM ssh_keys WHERE user_id = ? ORDER BY id ASC",
        (user_id,),
    ).fetchall()
    keys = [str(r["public_key"]) for r in rows]
    return worker.call("ssh.sync", {"username": username, "keys": keys}, timeout=20.0)


def create_job(
    conn: sqlite3.Connection,
    *,
    action: str,
    target_user_id: int | None,
    actor_user_id: int | None,
) -> str:
    job_id = uuid.uuid4().hex
    conn.execute(
        """
        INSERT INTO jobs (id, action, target_user_id, actor_user_id, status, created_at)
        VALUES (?, ?, ?, ?, 'queued', ?)
        """,
        (job_id, action, target_user_id, actor_user_id, utc_now()),
    )
    return job_id


async def run_job_async(
    db_path: str,
    job_id: str,
    fn: Callable[[], dict[str, Any]],
    *,
    on_success: Callable[[sqlite3.Connection, dict[str, Any]], None] | None = None,
    on_error: Callable[[sqlite3.Connection, str], None] | None = None,
) -> None:
    with get_conn(db_path) as conn:
        conn.execute("UPDATE jobs SET status = 'running' WHERE id = ?", (job_id,))
        conn.commit()
    try:
        result = await asyncio.to_thread(fn)
        log_text = ""
        if isinstance(result, dict):
            log_text = str(result.get("log") or "")

        def _commit_success() -> None:
            with get_conn(db_path) as conn:
                if on_success:
                    on_success(conn, result if isinstance(result, dict) else {})
                conn.execute(
                    """
                    UPDATE jobs
                    SET status = 'succeeded', output_log = ?, finished_at = ?
                    WHERE id = ?
                    """,
                    (log_text, utc_now(), job_id),
                )
                conn.commit()

        await asyncio.to_thread(_commit_success)
    except Exception as exc:
        msg = str(exc)

        def _commit_error() -> None:
            with get_conn(db_path) as conn:
                if on_error:
                    on_error(conn, msg)
                conn.execute(
                    """
                    UPDATE jobs
                    SET status = 'failed', error_message = ?, finished_at = ?
                    WHERE id = ?
                    """,
                    (msg, utc_now(), job_id),
                )
                conn.commit()

        await asyncio.to_thread(_commit_error)


def import_existing_os_users(
    conn: sqlite3.Connection,
    settings: Settings,
    worker: WorkerClient,
    *,
    actor_user_id: int | None,
    actor_username: str,
    ip_address: str = "",
) -> list[dict[str, Any]]:
    data = worker.call("user.inspect_existing", {}, timeout=30.0)
    os_users = data.get("users") or [] if isinstance(data, dict) else []
    block_size = int(
        get_app_setting(conn, "default_port_block_size", str(settings.port_block_size))
    )
    imported: list[dict[str, Any]] = []
    now = utc_now()

    for entry in os_users:
        uname = str(entry["username"])
        home_dir = str(entry["home_dir"])
        valid_keys = entry.get("valid_keys") or []
        existing = conn.execute(
            "SELECT * FROM users WHERE username = ?", (uname,)
        ).fetchone()
        if existing is None:
            is_admin = uname == settings.admin_user
            role = "superadmin" if is_admin else "user"
            status_val = "pending" if is_admin else "unmanaged"
            p_start, p_end = allocate_port_block(
                conn,
                size=block_size,
                pool_start=settings.port_pool_start,
                pool_end=settings.port_pool_end,
            )
            cur = conn.execute(
                """
                INSERT INTO users
                    (username, display_name, email, role, status, is_existing_os,
                     home_dir, port_start, port_end, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                """,
                (uname, uname, "", role, status_val, home_dir, p_start, p_end, now, now),
            )
            user_id = int(cur.lastrowid)
            record_audit(
                conn,
                actor_user_id=actor_user_id,
                actor_username=actor_username,
                action="user.import_existing",
                target=uname,
                detail={"role": role, "status": status_val, "home_dir": home_dir},
                ip_address=ip_address,
            )
            imported.append({"username": uname, "role": role, "status": status_val})
        else:
            user_id = int(existing["id"])
            if existing["status"] == "deleted":
                continue

        # Import any missing SSH keys without overwriting existing managed entries
        for k in valid_keys:
            fp = k.get("fingerprint")
            pub = k.get("public_key")
            ktype = k.get("key_type")
            if not fp or not pub or not ktype:
                continue
            dup = conn.execute(
                "SELECT id FROM ssh_keys WHERE fingerprint = ?", (fp,)
            ).fetchone()
            if dup:
                continue
            title = (k.get("comment") or "Imported key")[:100]
            conn.execute(
                """
                INSERT INTO ssh_keys
                    (user_id, title, key_type, public_key, fingerprint,
                     locked_by_admin, added_by, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (user_id, title, ktype, pub, fp, actor_user_id, now),
            )
    conn.commit()
    return imported
