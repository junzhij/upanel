"""SQLite WAL database initialization, connection management, and helpers."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

DEFAULT_RESERVED_LABELS = (
    "portal",
    "panel",
    "upanel",
    "admin",
    "administrator",
    "www",
    "api",
    "auth",
    "login",
    "sso",
    "oauth",
    "mail",
    "smtp",
    "imap",
    "pop",
    "webmail",
    "ns1",
    "ns2",
    "dns",
    "ftp",
    "ssh",
    "vpn",
    "root",
    "status",
    "health",
    "metrics",
    "monitor",
    "cdn",
    "static",
    "assets",
    "localhost",
    "proxy",
    "gateway",
    "dashboard",
    "console",
    "system",
    "support",
    "security",
    "abuse",
    "postmaster",
    "hostmaster",
    "webmaster",
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL DEFAULT '',
    email           TEXT NOT NULL DEFAULT '',
    role            TEXT NOT NULL CHECK (role IN ('superadmin', 'admin', 'user')),
    status          TEXT NOT NULL CHECK (status IN ('active', 'pending', 'suspended', 'unmanaged', 'deleted')),
    is_existing_os  INTEGER NOT NULL DEFAULT 0,
    home_dir        TEXT NOT NULL,
    port_start      INTEGER,
    port_end        INTEGER,
    password_hash   TEXT,
    docker_status   TEXT NOT NULL DEFAULT 'not_initialized',
    agy_status      TEXT NOT NULL DEFAULT 'not_installed',
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    suspended_at    TEXT,
    deleted_at      TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_active_port_start
    ON users(port_start) WHERE port_start IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_active_port_end
    ON users(port_end) WHERE port_end IS NOT NULL;

CREATE TABLE IF NOT EXISTS sessions (
    id              TEXT PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token      TEXT NOT NULL,
    ip_address      TEXT NOT NULL DEFAULT '',
    expires_at      TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activation_tokens (
    token_hash      TEXT PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose         TEXT NOT NULL CHECK (purpose IN ('activate', 'reset_password')),
    expires_at      TEXT NOT NULL,
    used_at         TEXT,
    created_by      INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ssh_keys (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title           TEXT NOT NULL,
    key_type        TEXT NOT NULL,
    public_key      TEXT NOT NULL,
    fingerprint     TEXT NOT NULL UNIQUE,
    locked_by_admin INTEGER NOT NULL DEFAULT 0,
    added_by        INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS base_domains (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain          TEXT NOT NULL UNIQUE,
    tls_mode        TEXT NOT NULL CHECK (tls_mode IN ('cf_origin', 'http_only')),
    cert_path       TEXT,
    key_path        TEXT,
    cert_expires_at TEXT,
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reserved_labels (
    label           TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS proxy_routes (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind              TEXT NOT NULL CHECK (kind IN ('subdomain', 'custom')),
    base_domain_id    INTEGER REFERENCES base_domains(id) ON DELETE RESTRICT,
    subdomain_label   TEXT,
    fqdn              TEXT NOT NULL UNIQUE,
    target_port       INTEGER NOT NULL,
    websocket         INTEGER NOT NULL DEFAULT 1,
    client_max_body   TEXT NOT NULL DEFAULT '100m',
    tls_enabled       INTEGER NOT NULL DEFAULT 1,
    cert_status       TEXT NOT NULL DEFAULT 'none',
    cert_expires_at   TEXT,
    enabled           INTEGER NOT NULL DEFAULT 1,
    sso_enabled       INTEGER NOT NULL DEFAULT 0,
    sso_mode          TEXT NOT NULL DEFAULT 'owner_or_admin',
    sso_allowed_users TEXT NOT NULL DEFAULT '[]',
    sso_bypass_paths  TEXT NOT NULL DEFAULT '[]',
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sso_tickets (
    token_hash      TEXT PRIMARY KEY,
    route_id        INTEGER NOT NULL REFERENCES proxy_routes(id) ON DELETE CASCADE,
    session_id      TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fqdn            TEXT NOT NULL,
    next_uri        TEXT NOT NULL DEFAULT '/',
    expires_at      TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sso_tickets_expires ON sso_tickets(expires_at);

CREATE TABLE IF NOT EXISTS sso_grants (
    token_hash      TEXT PRIMARY KEY,
    route_id        INTEGER NOT NULL REFERENCES proxy_routes(id) ON DELETE CASCADE,
    session_id      TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fqdn            TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sso_grants_session ON sso_grants(session_id);
CREATE INDEX IF NOT EXISTS idx_sso_grants_route ON sso_grants(route_id);

CREATE TABLE IF NOT EXISTS app_settings (
    key             TEXT PRIMARY KEY,
    value           TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    id              TEXT PRIMARY KEY,
    action          TEXT NOT NULL,
    target_user_id  INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_user_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    status          TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    output_log      TEXT NOT NULL DEFAULT '',
    error_message   TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    finished_at     TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_username  TEXT NOT NULL,
    action          TEXT NOT NULL,
    target          TEXT NOT NULL,
    detail_json     TEXT NOT NULL DEFAULT '{}',
    ip_address      TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at DESC);

CREATE TABLE IF NOT EXISTS node_apps (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    unit_name       TEXT NOT NULL,
    cwd             TEXT NOT NULL,
    node_version    TEXT NOT NULL DEFAULT 'system',
    package_manager TEXT NOT NULL DEFAULT 'npm',
    start_cmd       TEXT NOT NULL,
    build_cmd       TEXT NOT NULL DEFAULT '',
    port            INTEGER,
    env_json        TEXT NOT NULL DEFAULT '{}',
    auto_start      INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE(user_id, name),
    UNIQUE(user_id, unit_name)
);

CREATE INDEX IF NOT EXISTS idx_node_apps_user ON node_apps(user_id, name);

CREATE TABLE IF NOT EXISTS db_instances (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    container_name  TEXT NOT NULL,
    container_id    TEXT NOT NULL DEFAULT '',
    engine          TEXT NOT NULL CHECK (engine IN ('mysql', 'mongo', 'postgres')),
    tag             TEXT NOT NULL,
    image           TEXT NOT NULL,
    docker_network  TEXT NOT NULL,
    hostname        TEXT NOT NULL,
    container_port  INTEGER NOT NULL,
    host_port       INTEGER,
    bind_ip         TEXT NOT NULL DEFAULT '127.0.0.1',
    data_subdir     TEXT NOT NULL,
    data_path       TEXT NOT NULL,
    admin_user      TEXT NOT NULL,
    admin_password  TEXT NOT NULL,
    initial_db      TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'creating',
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE(user_id, docker_network, hostname),
    UNIQUE(user_id, container_name),
    UNIQUE(user_id, data_subdir)
);

CREATE INDEX IF NOT EXISTS idx_db_instances_user ON db_instances(user_id, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_db_instances_user_host_port
    ON db_instances(user_id, host_port) WHERE host_port IS NOT NULL;
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect(db_path: str) -> sqlite3.Connection:
    parent = os.path.dirname(db_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


@contextmanager
def get_conn(db_path: str) -> Iterator[sqlite3.Connection]:
    conn = connect(db_path)
    try:
        yield conn
    finally:
        conn.close()


def _migrate_schema(conn: sqlite3.Connection) -> None:
    """Apply idempotent additive column migrations for existing databases."""
    cols = {
        str(r["name"])
        for r in conn.execute("PRAGMA table_info(proxy_routes)").fetchall()
    }
    additions = (
        ("sso_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("sso_mode", "TEXT NOT NULL DEFAULT 'owner_or_admin'"),
        ("sso_allowed_users", "TEXT NOT NULL DEFAULT '[]'"),
        ("sso_bypass_paths", "TEXT NOT NULL DEFAULT '[]'"),
    )
    for col_name, col_def in additions:
        if col_name not in cols:
            conn.execute(f"ALTER TABLE proxy_routes ADD COLUMN {col_name} {col_def}")


def init_db(db_path: str, *, default_port_block_size: int = 100) -> None:
    now = utc_now()
    with get_conn(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        _migrate_schema(conn)
        conn.executemany(
            "INSERT OR IGNORE INTO reserved_labels (label) VALUES (?)",
            [(lbl,) for lbl in DEFAULT_RESERVED_LABELS],
        )
        conn.execute(
            "INSERT OR IGNORE INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)",
            ("agy_default_settings_json", "{}\n", now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)",
            ("default_port_block_size", str(default_port_block_size), now),
        )
        conn.commit()


def get_app_setting(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row else default


def set_app_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        """
        INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (key, value, utc_now()),
    )


def allocate_port_block(
    conn: sqlite3.Connection,
    *,
    size: int,
    pool_start: int,
    pool_end: int,
) -> tuple[int, int]:
    """Find the lowest non-overlapping [start, start+size-1] block in the pool."""
    rows = conn.execute(
        """
        SELECT port_start, port_end FROM users
        WHERE port_start IS NOT NULL AND port_end IS NOT NULL
        ORDER BY port_start ASC
        """
    ).fetchall()
    used = [(int(r["port_start"]), int(r["port_end"])) for r in rows]
    candidate = pool_start
    for s, e in used:
        if candidate + size - 1 < s:
            return candidate, candidate + size - 1
        if e + 1 > candidate:
            candidate = e + 1
    if candidate + size - 1 <= pool_end:
        return candidate, candidate + size - 1
    raise ValueError("No free contiguous port block available in configured pool")


def port_block_overlaps(
    conn: sqlite3.Connection,
    start: int,
    end: int,
    *,
    exclude_user_id: int | None = None,
) -> str | None:
    if exclude_user_id is not None:
        row = conn.execute(
            """
            SELECT username FROM users
            WHERE id != ? AND port_start IS NOT NULL AND port_end IS NOT NULL
              AND NOT (port_end < ? OR port_start > ?)
            LIMIT 1
            """,
            (exclude_user_id, start, end),
        ).fetchone()
    else:
        row = conn.execute(
            """
            SELECT username FROM users
            WHERE port_start IS NOT NULL AND port_end IS NOT NULL
              AND NOT (port_end < ? OR port_start > ?)
            LIMIT 1
            """,
            (start, end),
        ).fetchone()
    return str(row["username"]) if row else None


def record_audit(
    conn: sqlite3.Connection,
    *,
    actor_user_id: int | None,
    actor_username: str,
    action: str,
    target: str,
    detail: dict[str, Any] | None = None,
    ip_address: str = "",
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs
            (actor_user_id, actor_username, action, target, detail_json, ip_address, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            actor_user_id,
            actor_username,
            action,
            target,
            json.dumps(detail or {}, ensure_ascii=False),
            ip_address,
            utc_now(),
        ),
    )


def serialize_user(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "email": row["email"],
        "role": row["role"],
        "status": row["status"],
        "is_existing_os": bool(row["is_existing_os"]),
        "home_dir": row["home_dir"],
        "port_start": row["port_start"],
        "port_end": row["port_end"],
        "docker_status": row["docker_status"],
        "agy_status": row["agy_status"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "suspended_at": row["suspended_at"],
    }
