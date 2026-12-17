"""Admin system health, global settings, and audit log endpoints."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from shared.validators import (
    ValidationError,
    validate_agy_version,
    validate_json_object,
    validate_username,
)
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
from web.app.services import create_job, run_job_async
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(prefix="/api/admin", tags=["admin-settings"])


class UpdateSettingsRequest(BaseModel):
    agy_default_settings_json: str | None = None
    default_port_block_size: int | None = None


class PullAgyVersionRequest(BaseModel):
    set_default: bool = True


class SetDefaultAgyVersionRequest(BaseModel):
    version: str


class RolloutAgyVersionRequest(BaseModel):
    version: str = ""
    usernames: list[str] | None = None
    pin_version: bool | None = None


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


# --- Host agy-cli Version Store & Fleet Rollout ---


@router.get("/agy/versions")
async def list_admin_agy_versions(
    check_upstream: bool = Query(False),
    force_check: bool = Query(False),
    _auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT username FROM users WHERE status != 'deleted' ORDER BY username ASC"
    ).fetchall()
    usernames = [str(r["username"]) for r in rows]
    try:
        return await worker.acall(
            "agy.versions.list",
            {
                "check_upstream": check_upstream,
                "force_check": force_check,
                "usernames": usernames,
            },
            timeout=25.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/agy/versions/pull")
async def pull_admin_agy_version(
    request: Request,
    payload: PullAgyVersionRequest | None = None,
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    active = conn.execute(
        """
        SELECT id FROM jobs
        WHERE action = 'agy.versions.pull' AND status IN ('queued', 'running')
        LIMIT 1
        """
    ).fetchone()
    if active:
        raise HTTPException(
            status_code=409,
            detail=f"官方版本拉取任务正在执行中 (job {active['id']})",
        )

    set_default = True if payload is None else bool(payload.set_default)
    job_id = create_job(
        conn,
        action="agy.versions.pull",
        target_user_id=None,
        actor_user_id=int(auth.user["id"]),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="agy.versions.pull",
        target="host",
        detail={"set_default": set_default, "job_id": job_id},
        ip_address=get_client_ip(request),
    )
    conn.commit()

    def _work() -> dict[str, Any]:
        return worker.call(
            "agy.versions.pull", {"set_default": set_default}, timeout=300.0
        )

    asyncio.create_task(run_job_async(settings.db_path, job_id, _work))
    return {"job_id": job_id, "status": "queued"}


@router.post("/agy/versions/default")
async def set_default_admin_agy_version(
    payload: SetDefaultAgyVersionRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        ver = validate_agy_version(payload.version)
        res = await worker.acall(
            "agy.versions.set_default", {"version": ver}, timeout=30.0
        )
    except (ValidationError, WorkerError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="agy.versions.set_default",
        target=ver,
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@router.delete("/agy/versions/{version}")
async def delete_admin_agy_version(
    version: str,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        ver = validate_agy_version(version)
        res = await worker.acall(
            "agy.versions.remove", {"version": ver}, timeout=20.0
        )
    except (ValidationError, WorkerError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="agy.versions.remove",
        target=ver,
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@router.post("/agy/versions/rollout")
async def rollout_admin_agy_version(
    payload: RolloutAgyVersionRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    req_ver = ""
    if payload.version and payload.version.strip():
        try:
            req_ver = validate_agy_version(payload.version, allow_latest=True)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    explicit_targets = payload.usernames is not None
    if explicit_targets:
        if not payload.usernames:
            raise HTTPException(status_code=400, detail="请至少选择一个目标用户")
        cleaned_names: list[str] = []
        for raw_u in payload.usernames:
            try:
                u = validate_username(raw_u, allow_reserved=True)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            row = conn.execute(
                "SELECT username, status FROM users WHERE username = ?", (u,)
            ).fetchone()
            if row is None or row["status"] in ("deleted", "suspended"):
                raise HTTPException(
                    status_code=400, detail=f"用户 '{u}' 不存在或处于冻结状态"
                )
            if u not in cleaned_names:
                cleaned_names.append(u)
        targets = cleaned_names
    else:
        rows = conn.execute(
            "SELECT username FROM users WHERE status NOT IN ('deleted', 'suspended') ORDER BY username ASC"
        ).fetchall()
        targets = [str(r["username"]) for r in rows]

    pin_version = payload.pin_version
    job_id = create_job(
        conn,
        action="agy.versions.rollout",
        target_user_id=None,
        actor_user_id=int(auth.user["id"]),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="agy.versions.rollout",
        target=req_ver or "default",
        detail={
            "targets": targets if explicit_targets else "installed_users",
            "pin_version": pin_version,
            "job_id": job_id,
        },
        ip_address=get_client_ip(request),
    )
    conn.commit()

    def _work() -> dict[str, Any]:
        logs: list[str] = []
        updated: list[str] = []
        failed: list[str] = []
        for uname in targets:
            try:
                if not explicit_targets:
                    st = worker.call("agy.status", {"username": uname}, timeout=20.0)
                    if not isinstance(st, dict) or not st.get("installed"):
                        continue
                wparams: dict[str, Any] = {"username": uname, "overwrite": True}
                if req_ver:
                    wparams["version"] = req_ver
                if pin_version is not None:
                    wparams["pin_version"] = pin_version
                res = worker.call("agy.install", wparams, timeout=300.0)
                new_ver = res.get("version") if isinstance(res, dict) else ""
                updated.append(uname)
                logs.append(f"[{uname}] synced -> {new_ver or 'ok'}")
            except Exception as exc:
                failed.append(uname)
                logs.append(f"[{uname}] FAILED: {exc}")
        if not updated and not failed:
            logs.append("当前没有已安装 agy-cli 的活跃用户需要同步。")
        if failed and not updated:
            raise RuntimeError("\n".join(logs))
        return {"updated": updated, "failed": failed, "log": "\n".join(logs)}

    asyncio.create_task(run_job_async(settings.db_path, job_id, _work))
    return {"job_id": job_id, "status": "queued"}


@router.get("/agy/changelog")
async def get_admin_agy_changelog(
    limit: int = Query(12, ge=1, le=30),
    _auth: AuthContext = Depends(require_admin),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        return await worker.acall("agy.changelog", {"limit": limit}, timeout=20.0)
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
