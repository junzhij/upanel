"""Admin system health, global settings, and audit log endpoints."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from shared.validators import ValidationError, validate_json_object
from web.app.config import Settings
from web.app.db import get_app_setting, record_audit, set_app_setting
from web.app.deps import (
    AuthContext,
    get_client_ip,
    get_db,
    get_settings,
    get_worker,
    require_admin,
)
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(prefix="/api/admin", tags=["admin-settings"])


class UpdateSettingsRequest(BaseModel):
    agy_default_settings_json: str | None = None
    default_port_block_size: int | None = None


@router.get("/system")
def system_status(
    _auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    worker_ok = True
    worker_info: dict[str, Any] = {}
    worker_error = ""
    try:
        worker_info = worker.call("ping", {}, timeout=10.0) or {}
    except WorkerError as exc:
        worker_ok = False
        worker_error = str(exc)

    counts = conn.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM users WHERE status = 'active') AS users_active,
            (SELECT COUNT(*) FROM users WHERE status = 'pending') AS users_pending,
            (SELECT COUNT(*) FROM users WHERE status = 'suspended') AS users_suspended,
            (SELECT COUNT(*) FROM users WHERE status = 'unmanaged') AS users_unmanaged,
            (SELECT COUNT(*) FROM proxy_routes WHERE enabled = 1) AS routes_enabled,
            (SELECT COUNT(*) FROM ssh_keys) AS ssh_keys_total,
            (SELECT COUNT(*) FROM base_domains WHERE enabled = 1) AS domains_enabled
        """
    ).fetchone()
    return {
        "worker_ok": worker_ok,
        "worker_error": worker_error,
        "worker": worker_info,
        "portal_fqdn": settings.portal_fqdn,
        "base_domain": settings.base_domain,
        "port_pool": [settings.port_pool_start, settings.port_pool_end],
        "counts": dict(counts) if counts else {},
    }


@router.get("/settings")
def get_global_settings(
    _auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    return {
        "agy_default_settings_json": get_app_setting(
            conn, "agy_default_settings_json", "{}\n"
        ),
        "default_port_block_size": int(
            get_app_setting(
                conn, "default_port_block_size", str(settings.port_block_size)
            )
        ),
    }


@router.put("/settings")
def update_global_settings(
    payload: UpdateSettingsRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    changed: dict[str, Any] = {}
    if payload.agy_default_settings_json is not None:
        try:
            _, formatted = validate_json_object(payload.agy_default_settings_json)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        set_app_setting(conn, "agy_default_settings_json", formatted)
        changed["agy_default_settings_json"] = "updated"
    if payload.default_port_block_size is not None:
        size = payload.default_port_block_size
        if size < 5 or size > 2000:
            raise HTTPException(
                status_code=400, detail="default_port_block_size must be 5..2000"
            )
        set_app_setting(conn, "default_port_block_size", str(size))
        changed["default_port_block_size"] = size

    if changed:
        record_audit(
            conn,
            actor_user_id=int(auth.user["id"]),
            actor_username=str(auth.user["username"]),
            action="settings.update",
            target="global",
            detail=changed,
            ip_address=get_client_ip(request),
        )
        conn.commit()
    return {
        "agy_default_settings_json": get_app_setting(
            conn, "agy_default_settings_json", "{}\n"
        ),
        "default_port_block_size": int(
            get_app_setting(conn, "default_port_block_size", "100")
        ),
    }


@router.get("/audit")
def list_audit_logs(
    _auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    q: str = Query(""),
) -> dict[str, Any]:
    search = q.strip()
    if search:
        like = f"%{search}%"
        rows = conn.execute(
            """
            SELECT * FROM audit_logs
            WHERE actor_username LIKE ? OR action LIKE ? OR target LIKE ?
            ORDER BY id DESC LIMIT ? OFFSET ?
            """,
            (like, like, like, limit, offset),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
    items = []
    for r in rows:
        try:
            detail = json.loads(r["detail_json"])
        except json.JSONDecodeError:
            detail = {}
        items.append(
            {
                "id": r["id"],
                "actor_username": r["actor_username"],
                "action": r["action"],
                "target": r["target"],
                "detail": detail,
                "ip_address": r["ip_address"],
                "created_at": r["created_at"],
            }
        )
    return {"logs": items}
