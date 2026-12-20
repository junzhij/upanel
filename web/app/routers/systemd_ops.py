"""User-level (`systemctl --user`) and admin system-level (`systemctl`) API endpoints."""

from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from shared.validators import (
    ValidationError,
    validate_journal_lines,
    validate_journal_priority,
    validate_journal_since,
    validate_systemd_op,
    validate_systemd_unit,
    validate_systemd_unit_content,
)
from web.app.db import record_audit
from web.app.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_db,
    get_worker,
    require_admin,
    resolve_target_user,
)
from web.app.worker_client import WorkerClient, WorkerError

user_router = APIRouter(prefix="/api/users/{target}/systemd", tags=["systemd-user"])
admin_router = APIRouter(prefix="/api/admin/systemd", tags=["systemd-admin"])


class UnitActionRequest(BaseModel):
    op: str


class SaveUnitRequest(BaseModel):
    content: str
    enable: bool = False
    start: bool = False


class LingerRequest(BaseModel):
    enabled: bool = True


def _ensure_not_suspended(user: sqlite3.Row) -> None:
    if user["status"] == "suspended":
        raise HTTPException(status_code=400, detail="当前账号已冻结，无法操作用户级服务")


# ---------------------------------------------------------------------------
# User-level systemctl --user endpoints
# ---------------------------------------------------------------------------


@user_router.get("")
def list_user_units(
    include_transient: bool = Query(False),
    user: sqlite3.Row = Depends(resolve_target_user),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        return worker.call(
            "systemd.list",
            {
                "scope": "user",
                "username": str(user["username"]),
                "include_transient": include_transient,
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@user_router.get("/units/{unit}")
def inspect_user_unit(
    unit: str,
    user: sqlite3.Row = Depends(resolve_target_user),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        unit_name = validate_systemd_unit(unit)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        return worker.call(
            "systemd.inspect",
            {"scope": "user", "username": str(user["username"]), "unit": unit_name},
            timeout=20.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@user_router.post("/units/{unit}/action")
def action_user_unit(
    unit: str,
    payload: UnitActionRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        unit_name = validate_systemd_unit(unit)
        op = validate_systemd_op(payload.op)
        if op == "daemon-reload":
            raise ValidationError("Use POST /daemon-reload for daemon-reload")
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "systemd.action",
            {
                "scope": "user",
                "username": str(user["username"]),
                "unit": unit_name,
                "op": op,
            },
            timeout=50.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action=f"systemd.user.{op}",
        target=f"systemd-user:{user['username']}:{unit_name}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@user_router.post("/daemon-reload")
def user_daemon_reload(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        res = worker.call(
            "systemd.action",
            {
                "scope": "user",
                "username": str(user["username"]),
                "op": "daemon-reload",
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="systemd.user.daemon_reload",
        target=f"systemd-user:{user['username']}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@user_router.get("/units/{unit}/logs")
def get_user_unit_logs(
    unit: str,
    lines: int = Query(200, ge=1, le=2000),
    since: str = Query(""),
    priority: str = Query(""),
    user: sqlite3.Row = Depends(resolve_target_user),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        unit_name = validate_systemd_unit(unit)
        n = validate_journal_lines(lines)
        since_val = validate_journal_since(since)
        prio_val = validate_journal_priority(priority)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        return worker.call(
            "systemd.logs",
            {
                "scope": "user",
                "username": str(user["username"]),
                "unit": unit_name,
                "lines": n,
                "since": since_val,
                "priority": prio_val,
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@user_router.put("/units/{unit}")
def save_user_unit(
    unit: str,
    payload: SaveUnitRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        unit_name = validate_systemd_unit(unit)
        content = validate_systemd_unit_content(payload.content)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "systemd.save_unit",
            {
                "scope": "user",
                "username": str(user["username"]),
                "unit": unit_name,
                "content": content,
                "enable": bool(payload.enable),
                "start": bool(payload.start),
            },
            timeout=60.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="systemd.user.save",
        target=f"systemd-user:{user['username']}:{unit_name}",
        detail={"enable": bool(payload.enable), "start": bool(payload.start)},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@user_router.delete("/units/{unit}")
def delete_user_unit(
    unit: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        unit_name = validate_systemd_unit(unit)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "systemd.delete_unit",
            {"scope": "user", "username": str(user["username"]), "unit": unit_name},
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="systemd.user.delete",
        target=f"systemd-user:{user['username']}:{unit_name}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@user_router.post("/linger")
def set_user_linger(
    payload: LingerRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        res = worker.call(
            "systemd.linger",
            {"username": str(user["username"]), "enabled": bool(payload.enabled)},
            timeout=25.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="systemd.user.linger",
        target=f"systemd-user:{user['username']}",
        detail={"enabled": bool(payload.enabled)},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


# ---------------------------------------------------------------------------
# Admin system-level systemctl endpoints
# ---------------------------------------------------------------------------


@admin_router.get("")
def list_system_units(
    include_transient: bool = Query(False),
    _auth: AuthContext = Depends(require_admin),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        return worker.call(
            "systemd.list",
            {"scope": "system", "include_transient": include_transient},
            timeout=35.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@admin_router.get("/units/{unit}")
def inspect_system_unit(
    unit: str,
    _auth: AuthContext = Depends(require_admin),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        unit_name = validate_systemd_unit(unit)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        return worker.call(
            "systemd.inspect",
            {"scope": "system", "unit": unit_name},
            timeout=20.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@admin_router.post("/units/{unit}/action")
def action_system_unit(
    unit: str,
    payload: UnitActionRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        unit_name = validate_systemd_unit(unit)
        op = validate_systemd_op(payload.op)
        if op == "daemon-reload":
            raise ValidationError("Use POST /daemon-reload for daemon-reload")
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "systemd.action",
            {"scope": "system", "unit": unit_name, "op": op},
            timeout=50.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action=f"systemd.system.{op}",
        target=f"systemd-system:{unit_name}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@admin_router.post("/daemon-reload")
def system_daemon_reload(
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        res = worker.call(
            "systemd.action",
            {"scope": "system", "op": "daemon-reload"},
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="systemd.system.daemon_reload",
        target="systemd-system:host",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@admin_router.get("/units/{unit}/logs")
def get_system_unit_logs(
    unit: str,
    lines: int = Query(200, ge=1, le=2000),
    since: str = Query(""),
    priority: str = Query(""),
    _auth: AuthContext = Depends(require_admin),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        unit_name = validate_systemd_unit(unit)
        n = validate_journal_lines(lines)
        since_val = validate_journal_since(since)
        prio_val = validate_journal_priority(priority)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        return worker.call(
            "systemd.logs",
            {
                "scope": "system",
                "unit": unit_name,
                "lines": n,
                "since": since_val,
                "priority": prio_val,
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@admin_router.put("/units/{unit}")
def save_system_unit(
    unit: str,
    payload: SaveUnitRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        unit_name = validate_systemd_unit(unit)
        content = validate_systemd_unit_content(payload.content)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "systemd.save_unit",
            {
                "scope": "system",
                "unit": unit_name,
                "content": content,
                "enable": bool(payload.enable),
                "start": bool(payload.start),
            },
            timeout=60.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="systemd.system.save",
        target=f"systemd-system:{unit_name}",
        detail={"enable": bool(payload.enable), "start": bool(payload.start)},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@admin_router.delete("/units/{unit}")
def delete_system_unit(
    unit: str,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        unit_name = validate_systemd_unit(unit)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "systemd.delete_unit",
            {"scope": "system", "unit": unit_name},
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="systemd.system.delete",
        target=f"systemd-system:{unit_name}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res
