"""Node.js multi-version runtime management and per-user hosted Node apps API."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from shared.validators import (
    ValidationError,
    validate_container_env,
    validate_journal_lines,
    validate_journal_priority,
    validate_journal_since,
    validate_node_app_name,
    validate_node_app_op,
    validate_node_cmd,
    validate_node_pm,
    validate_node_version,
    validate_port,
)
from web.app.config import Settings
from web.app.db import record_audit, utc_now
from web.app.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_db,
    get_settings,
    get_worker,
    require_admin,
    resolve_target_user,
)
from web.app.services import create_job, run_job_async
from web.app.worker_client import WorkerClient, WorkerError

user_router = APIRouter(prefix="/api/users/{target}/node", tags=["node-user"])
admin_router = APIRouter(prefix="/api/admin/node", tags=["node-admin"])


class SetDefaultVersionRequest(BaseModel):
    version: str = "system"


class InstallVersionRequest(BaseModel):
    version: str


class CreateNodeAppRequest(BaseModel):
    name: str
    cwd: str
    node_version: str = "system"
    package_manager: str = "npm"
    start_cmd: str
    build_cmd: str = ""
    port: int | None = None
    env: dict[str, str] | list[dict[str, str]] = Field(default_factory=dict)
    auto_start: bool = True
    start_now: bool = True


class UpdateNodeAppRequest(BaseModel):
    cwd: str | None = None
    node_version: str | None = None
    package_manager: str | None = None
    start_cmd: str | None = None
    build_cmd: str | None = None
    port: int | None = None
    clear_port: bool = False
    env: dict[str, str] | list[dict[str, str]] | None = None
    auto_start: bool | None = None
    restart: bool = True


class AppActionRequest(BaseModel):
    op: str


class AppRunCmdRequest(BaseModel):
    command: str = ""


def _ensure_not_suspended(user: sqlite3.Row) -> None:
    if user["status"] == "suspended":
        raise HTTPException(status_code=400, detail="当前账号已冻结，无法操作 Node 托管资源")


def _validate_user_port(
    conn: sqlite3.Connection,
    user: sqlite3.Row,
    port: int | None,
    *,
    exclude_app_id: int | None = None,
) -> int | None:
    if port is None:
        return None
    p = validate_port(port, low=1024, high=65535)
    ps, pe = user["port_start"], user["port_end"]
    if ps is None or pe is None:
        raise ValidationError("当前账号尚未分配端口范围，请先联系管理员分配端口")
    if not (int(ps) <= p <= int(pe)):
        raise ValidationError(f"端口 {p} 超出当前账号专属端口范围 ({ps}–{pe})")
    if exclude_app_id is not None:
        dup = conn.execute(
            "SELECT name FROM node_apps WHERE user_id = ? AND port = ? AND id != ?",
            (user["id"], p, exclude_app_id),
        ).fetchone()
    else:
        dup = conn.execute(
            "SELECT name FROM node_apps WHERE user_id = ? AND port = ?",
            (user["id"], p),
        ).fetchone()
    if dup:
        raise ValidationError(f"端口 {p} 已被托管应用 '{dup['name']}' 占用")
    db_dup = conn.execute(
        "SELECT name FROM db_instances WHERE user_id = ? AND host_port = ?",
        (user["id"], p),
    ).fetchone()
    if db_dup:
        raise ValidationError(f"端口 {p} 已被数据库实例 '{db_dup['name']}' 占用")
    return p


def _serialize_app(
    row: sqlite3.Row,
    *,
    runtime: dict[str, Any] | None = None,
    routes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    try:
        env_obj = json.loads(row["env_json"] or "{}")
        if not isinstance(env_obj, dict):
            env_obj = {}
    except json.JSONDecodeError:
        env_obj = {}
    rt = runtime or {}
    return {
        "id": int(row["id"]),
        "name": str(row["name"]),
        "unit_name": str(row["unit_name"]),
        "cwd": str(row["cwd"]),
        "node_version": str(row["node_version"]),
        "package_manager": str(row["package_manager"]),
        "start_cmd": str(row["start_cmd"]),
        "build_cmd": str(row["build_cmd"] or ""),
        "port": int(row["port"]) if row["port"] is not None else None,
        "env": env_obj,
        "auto_start": bool(row["auto_start"]),
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
        "active_state": str(rt.get("active_state") or "inactive"),
        "sub_state": str(rt.get("sub_state") or "dead"),
        "unit_file_state": str(rt.get("unit_file_state") or ""),
        "main_pid": rt.get("main_pid"),
        "memory_bytes": rt.get("memory_bytes"),
        "active_since": str(rt.get("active_since") or ""),
        "routes": routes or [],
    }


def _get_app_or_404(
    conn: sqlite3.Connection, user: sqlite3.Row, app_id: int
) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM node_apps WHERE id = ? AND user_id = ?",
        (app_id, user["id"]),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="找不到该 Node 托管应用")
    return row


def _suggest_next_port(conn: sqlite3.Connection, user: sqlite3.Row) -> int | None:
    ps, pe = user["port_start"], user["port_end"]
    if ps is None or pe is None:
        return None
    used = {
        int(r["port"])
        for r in conn.execute(
            "SELECT port FROM node_apps WHERE user_id = ? AND port IS NOT NULL",
            (user["id"],),
        ).fetchall()
    }
    used |= {
        int(r["target_port"])
        for r in conn.execute(
            "SELECT target_port FROM proxy_routes WHERE user_id = ?",
            (user["id"],),
        ).fetchall()
    }
    used |= {
        int(r["host_port"])
        for r in conn.execute(
            "SELECT host_port FROM db_instances WHERE user_id = ? AND host_port IS NOT NULL",
            (user["id"],),
        ).fetchall()
    }
    for cand in range(int(ps), int(pe) + 1):
        if cand not in used:
            return cand
    return int(ps)


# ---------------------------------------------------------------------------
# Admin shared Node.js runtime catalog endpoints
# ---------------------------------------------------------------------------


@admin_router.get("/versions")
def admin_list_node_versions(
    check_upstream: bool = Query(False),
    force: bool = Query(False),
    _auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        res = worker.call(
            "node.versions.list",
            {"check_upstream": check_upstream, "force_check": force},
            timeout=25.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    usage_rows = conn.execute(
        "SELECT node_version, COUNT(*) AS cnt FROM node_apps GROUP BY node_version"
    ).fetchall()
    usage_map = {str(r["node_version"]): int(r["cnt"]) for r in usage_rows}
    if isinstance(res, dict):
        for item in res.get("installed") or []:
            item["apps_using"] = usage_map.get(item.get("version", ""), 0)
        if isinstance(res.get("system_node"), dict):
            res["system_node"]["apps_using"] = usage_map.get("system", 0)
    return res


@admin_router.post("/versions/install")
async def admin_install_node_version(
    payload: InstallVersionRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        ver = validate_node_version(payload.version, allow_system=False)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    job_id = create_job(
        conn,
        action=f"node.versions.install:{ver}",
        target_user_id=None,
        actor_user_id=auth.user["id"],
    )
    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="node.versions.install",
        target=f"node:v{ver}",
        ip_address=get_client_ip(request),
    )
    conn.commit()

    def _run() -> dict[str, Any]:
        return worker.call("node.versions.install", {"version": ver}, timeout=300.0)

    asyncio.create_task(run_job_async(settings.db_path, job_id, _run))
    return {"job_id": job_id, "version": ver}


@admin_router.delete("/versions/{version}")
def admin_remove_node_version(
    version: str,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        ver = validate_node_version(version, allow_system=False)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    in_use = conn.execute(
        """
        SELECT a.name, u.username
        FROM node_apps a
        JOIN users u ON u.id = a.user_id
        WHERE a.node_version = ?
        """,
        (ver,),
    ).fetchall()
    if in_use:
        refs = ", ".join(f"{r['username']}/{r['name']}" for r in in_use[:5])
        raise HTTPException(
            status_code=400,
            detail=f"无法删除 Node v{ver}：正被托管应用使用（{refs}）",
        )

    try:
        res = worker.call("node.versions.remove", {"version": ver}, timeout=20.0)
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="node.versions.remove",
        target=f"node:v{ver}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


# ---------------------------------------------------------------------------
# Per-user Node runtime & hosted apps endpoints
# ---------------------------------------------------------------------------


@user_router.get("")
def get_user_node_overview(
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    uname = str(user["username"])
    try:
        status_info = worker.call("node.user.status", {"username": uname}, timeout=20.0)
    except WorkerError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    rows = conn.execute(
        "SELECT * FROM node_apps WHERE user_id = ? ORDER BY name ASC", (user["id"],)
    ).fetchall()
    unit_names = [str(r["unit_name"]) for r in rows]
    rt_map: dict[str, dict[str, Any]] = {}
    if unit_names:
        try:
            batch = worker.call(
                "node.app.status_batch",
                {"username": uname, "unit_names": unit_names},
                timeout=20.0,
            )
            rt_map = batch.get("statuses") or {} if isinstance(batch, dict) else {}
        except WorkerError:
            rt_map = {}

    route_rows = conn.execute(
        "SELECT id, fqdn, target_port, tls_enabled, enabled, sso_enabled FROM proxy_routes WHERE user_id = ?",
        (user["id"],),
    ).fetchall()
    routes_by_port: dict[int, list[dict[str, Any]]] = {}
    for rr in route_rows:
        p = int(rr["target_port"])
        routes_by_port.setdefault(p, []).append(
            {
                "id": int(rr["id"]),
                "fqdn": str(rr["fqdn"]),
                "tls_enabled": bool(rr["tls_enabled"]),
                "enabled": bool(rr["enabled"]),
                "sso_enabled": bool(rr["sso_enabled"]),
            }
        )

    apps = [
        _serialize_app(
            r,
            runtime=rt_map.get(str(r["unit_name"])),
            routes=routes_by_port.get(int(r["port"]), []) if r["port"] is not None else [],
        )
        for r in rows
    ]

    return {
        "runtime": status_info,
        "suggested_port": _suggest_next_port(conn, user),
        "port_start": user["port_start"],
        "port_end": user["port_end"],
        "apps": apps,
    }


@user_router.post("/default-version")
def set_user_default_node_version(
    payload: SetDefaultVersionRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        ver = validate_node_version(payload.version, allow_system=True)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "node.user.set_default",
            {"username": str(user["username"]), "version": ver},
            timeout=20.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="node.user.set_default",
        target=f"node:{user['username']}",
        detail={"version": ver},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@user_router.get("/inspect-dir")
def inspect_node_project_dir(
    cwd: str = Query(""),
    user: sqlite3.Row = Depends(resolve_target_user),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        return worker.call(
            "node.inspect_dir",
            {"username": str(user["username"]), "cwd": cwd},
            timeout=15.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@user_router.post("/apps")
def create_node_app(
    payload: CreateNodeAppRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        app_name = validate_node_app_name(payload.name)
        ver = validate_node_version(payload.node_version, allow_system=True)
        pm = validate_node_pm(payload.package_manager)
        start_cmd = validate_node_cmd(payload.start_cmd, required=True, label="启动命令")
        build_cmd = validate_node_cmd(payload.build_cmd, required=False, label="构建命令")
        env_pairs = validate_container_env(payload.env)
        port = _validate_user_port(conn, user, payload.port)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    dup = conn.execute(
        "SELECT id FROM node_apps WHERE user_id = ? AND name = ?",
        (user["id"], app_name),
    ).fetchone()
    if dup:
        raise HTTPException(status_code=409, detail=f"应用 '{app_name}' 已存在")

    env_dict = dict(env_pairs)
    try:
        sync_res = worker.call(
            "node.app.sync",
            {
                "username": str(user["username"]),
                "name": app_name,
                "cwd": payload.cwd,
                "node_version": ver,
                "start_cmd": start_cmd,
                "port": port,
                "env": env_dict,
                "auto_start": bool(payload.auto_start),
                "start_now": bool(payload.start_now),
            },
            timeout=60.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utc_now()
    unit_name = str(sync_res.get("unit_name") or f"upanel-node-{app_name}.service")
    resolved_cwd = str(sync_res.get("cwd") or payload.cwd)
    cur = conn.execute(
        """
        INSERT INTO node_apps
            (user_id, name, unit_name, cwd, node_version, package_manager,
             start_cmd, build_cmd, port, env_json, auto_start, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            app_name,
            unit_name,
            resolved_cwd,
            ver,
            pm,
            start_cmd,
            build_cmd,
            port,
            json.dumps(env_dict, ensure_ascii=False),
            1 if payload.auto_start else 0,
            now,
            now,
        ),
    )
    app_id = int(cur.lastrowid)
    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="node.app.create",
        target=f"node-app:{user['username']}:{app_name}",
        detail={"cwd": resolved_cwd, "node_version": ver, "port": port},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM node_apps WHERE id = ?", (app_id,)).fetchone()
    return {"app": _serialize_app(row, runtime=sync_res.get("record"))}


@user_router.put("/apps/{app_id}")
def update_node_app(
    app_id: int,
    payload: UpdateNodeAppRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_app_or_404(conn, user, app_id)

    try:
        cwd = payload.cwd if payload.cwd is not None else str(row["cwd"])
        ver = validate_node_version(
            payload.node_version if payload.node_version is not None else row["node_version"],
            allow_system=True,
        )
        pm = validate_node_pm(
            payload.package_manager if payload.package_manager is not None else row["package_manager"]
        )
        start_cmd = validate_node_cmd(
            payload.start_cmd if payload.start_cmd is not None else row["start_cmd"],
            required=True,
            label="启动命令",
        )
        build_cmd = validate_node_cmd(
            payload.build_cmd if payload.build_cmd is not None else row["build_cmd"],
            required=False,
            label="构建命令",
        )
        if payload.clear_port:
            port = None
        elif payload.port is not None:
            port = _validate_user_port(conn, user, payload.port, exclude_app_id=app_id)
        else:
            port = int(row["port"]) if row["port"] is not None else None

        if payload.env is not None:
            env_dict = dict(validate_container_env(payload.env))
        else:
            env_dict = json.loads(row["env_json"] or "{}")
        auto_start = (
            bool(payload.auto_start)
            if payload.auto_start is not None
            else bool(row["auto_start"])
        )
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        sync_res = worker.call(
            "node.app.sync",
            {
                "username": str(user["username"]),
                "name": str(row["name"]),
                "cwd": cwd,
                "node_version": ver,
                "start_cmd": start_cmd,
                "port": port,
                "env": env_dict,
                "auto_start": auto_start,
                "start_now": bool(payload.restart),
            },
            timeout=60.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    resolved_cwd = str(sync_res.get("cwd") or cwd)
    conn.execute(
        """
        UPDATE node_apps
        SET cwd = ?, node_version = ?, package_manager = ?, start_cmd = ?,
            build_cmd = ?, port = ?, env_json = ?, auto_start = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            resolved_cwd,
            ver,
            pm,
            start_cmd,
            build_cmd,
            port,
            json.dumps(env_dict, ensure_ascii=False),
            1 if auto_start else 0,
            utc_now(),
            app_id,
        ),
    )
    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="node.app.update",
        target=f"node-app:{user['username']}:{row['name']}",
        detail={"node_version": ver, "port": port, "restart": bool(payload.restart)},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    updated = conn.execute("SELECT * FROM node_apps WHERE id = ?", (app_id,)).fetchone()
    return {"app": _serialize_app(updated, runtime=sync_res.get("record"))}


@user_router.post("/apps/{app_id}/action")
def action_node_app(
    app_id: int,
    payload: AppActionRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_app_or_404(conn, user, app_id)
    try:
        op = validate_node_app_op(payload.op)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "node.app.action",
            {
                "username": str(user["username"]),
                "unit_name": str(row["unit_name"]),
                "op": op,
            },
            timeout=50.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if op in ("enable", "disable"):
        conn.execute(
            "UPDATE node_apps SET auto_start = ?, updated_at = ? WHERE id = ?",
            (1 if op == "enable" else 0, utc_now(), app_id),
        )
    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action=f"node.app.{op}",
        target=f"node-app:{user['username']}:{row['name']}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@user_router.get("/apps/{app_id}/logs")
def get_node_app_logs(
    app_id: int,
    lines: int = Query(200, ge=1, le=2000),
    since: str = Query(""),
    priority: str = Query(""),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    row = _get_app_or_404(conn, user, app_id)
    try:
        n = validate_journal_lines(lines)
        s = validate_journal_since(since)
        p = validate_journal_priority(priority)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        return worker.call(
            "node.app.logs",
            {
                "username": str(user["username"]),
                "unit_name": str(row["unit_name"]),
                "lines": n,
                "since": s,
                "priority": p,
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@user_router.post("/apps/{app_id}/install")
async def install_node_app_deps(
    app_id: int,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_app_or_404(conn, user, app_id)
    pm = str(row["package_manager"] or "npm")
    cmd = "npm install" if pm in ("npm", "none") else f"{pm} install"
    env_dict = json.loads(row["env_json"] or "{}")

    job_id = create_job(
        conn,
        action=f"node.app.install:{row['name']}",
        target_user_id=user["id"],
        actor_user_id=auth.user["id"],
    )
    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="node.app.install",
        target=f"node-app:{user['username']}:{row['name']}",
        detail={"command": cmd},
        ip_address=get_client_ip(request),
    )
    conn.commit()

    uname = str(user["username"])
    cwd = str(row["cwd"])
    ver = str(row["node_version"])

    def _run() -> dict[str, Any]:
        return worker.call(
            "node.app.run_cmd",
            {
                "username": uname,
                "cwd": cwd,
                "node_version": ver,
                "command": cmd,
                "env": env_dict,
            },
            timeout=310.0,
        )

    asyncio.create_task(run_job_async(settings.db_path, job_id, _run))
    return {"job_id": job_id, "command": cmd}


@user_router.post("/apps/{app_id}/build")
async def build_node_app(
    app_id: int,
    payload: AppRunCmdRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_app_or_404(conn, user, app_id)
    try:
        cmd = validate_node_cmd(
            payload.command or row["build_cmd"], required=True, label="构建命令"
        )
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    env_dict = json.loads(row["env_json"] or "{}")

    job_id = create_job(
        conn,
        action=f"node.app.build:{row['name']}",
        target_user_id=user["id"],
        actor_user_id=auth.user["id"],
    )
    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="node.app.build",
        target=f"node-app:{user['username']}:{row['name']}",
        detail={"command": cmd},
        ip_address=get_client_ip(request),
    )
    conn.commit()

    uname = str(user["username"])
    cwd = str(row["cwd"])
    ver = str(row["node_version"])

    def _run() -> dict[str, Any]:
        return worker.call(
            "node.app.run_cmd",
            {
                "username": uname,
                "cwd": cwd,
                "node_version": ver,
                "command": cmd,
                "env": env_dict,
            },
            timeout=310.0,
        )

    asyncio.create_task(run_job_async(settings.db_path, job_id, _run))
    return {"job_id": job_id, "command": cmd}


@user_router.delete("/apps/{app_id}")
def delete_node_app(
    app_id: int,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_app_or_404(conn, user, app_id)
    try:
        worker.call(
            "node.app.delete",
            {"username": str(user["username"]), "unit_name": str(row["unit_name"])},
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn.execute("DELETE FROM node_apps WHERE id = ?", (app_id,))
    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="node.app.delete",
        target=f"node-app:{user['username']}:{row['name']}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"deleted": True, "id": app_id, "name": row["name"]}
