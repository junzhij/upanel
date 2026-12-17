"""Per-user isolated agy-cli binary and settings.json management endpoints."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from shared.validators import ValidationError, validate_json_object
from web.app.config import Settings
from web.app.db import get_app_setting, record_audit, utc_now
from web.app.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_db,
    get_settings,
    get_worker,
    resolve_target_user,
)
from web.app.services import create_job, run_job_async
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(prefix="/api/users/{target}/agy", tags=["agy"])


class InstallAgyRequest(BaseModel):
    overwrite: bool = False


class WriteSettingsRequest(BaseModel):
    raw: str


class ApplyTemplateRequest(BaseModel):
    mode: str = "merge"  # "merge" | "replace"


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in override.items():
        if k in out and isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


@router.get("")
def get_agy_status(
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        info = worker.call("agy.status", {"username": str(user["username"])}, timeout=20.0)
    except WorkerError as exc:
        return {
            "username": user["username"],
            "status": user["agy_status"],
            "error": str(exc),
        }
    if isinstance(info, dict) and info.get("status"):
        if user["agy_status"] != "installing":
            conn.execute(
                "UPDATE users SET agy_status = ?, updated_at = ? WHERE id = ?",
                (str(info["status"]), utc_now(), user["id"]),
            )
            conn.commit()
    return info


@router.post("/install")
async def install_agy(
    payload: InstallAgyRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    active_job = conn.execute(
        """
        SELECT id FROM jobs
        WHERE target_user_id = ? AND action = 'agy.install'
          AND status IN ('queued', 'running')
        LIMIT 1
        """,
        (user["id"],),
    ).fetchone()
    if active_job:
        raise HTTPException(
            status_code=409,
            detail=f"agy-cli installation already in progress (job {active_job['id']})",
        )

    username = str(user["username"])
    user_id = int(user["id"])
    overwrite = bool(payload.overwrite)
    job_id = create_job(
        conn,
        action="agy.install",
        target_user_id=user_id,
        actor_user_id=int(auth.user["id"]),
    )
    conn.execute(
        "UPDATE users SET agy_status = 'installing', updated_at = ? WHERE id = ?",
        (utc_now(), user_id),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="agy.install",
        target=username,
        detail={"overwrite": overwrite, "job_id": job_id},
        ip_address=get_client_ip(request),
    )
    conn.commit()

    def _work() -> dict[str, Any]:
        return worker.call(
            "agy.install",
            {"username": username, "overwrite": overwrite},
            timeout=180.0,
        )

    def _on_success(c: sqlite3.Connection, res: dict[str, Any]) -> None:
        st = str(res.get("status") or "ready")
        c.execute(
            "UPDATE users SET agy_status = ?, updated_at = ? WHERE id = ?",
            (st, utc_now(), user_id),
        )

    def _on_error(c: sqlite3.Connection, _err: str) -> None:
        c.execute(
            "UPDATE users SET agy_status = 'error', updated_at = ? WHERE id = ?",
            (utc_now(), user_id),
        )

    asyncio.create_task(
        run_job_async(
            settings.db_path,
            job_id,
            _work,
            on_success=_on_success,
            on_error=_on_error,
        )
    )
    return {"job_id": job_id, "status": "queued"}


@router.get("/settings")
def read_agy_settings(
    user: sqlite3.Row = Depends(resolve_target_user),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        return worker.call(
            "agy.read_settings", {"username": str(user["username"])}, timeout=15.0
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/settings")
def write_agy_settings(
    payload: WriteSettingsRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        _, formatted = validate_json_object(payload.raw)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "agy.write_settings",
            {"username": str(user["username"]), "content_json": formatted},
            timeout=15.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="agy.write_settings",
        target=str(user["username"]),
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@router.post("/settings/apply-template")
def apply_template(
    payload: ApplyTemplateRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    if payload.mode not in ("merge", "replace"):
        raise HTTPException(status_code=400, detail="mode must be 'merge' or 'replace'")
    tpl_raw = get_app_setting(conn, "agy_default_settings_json", "{}\n")
    try:
        tpl_obj, tpl_fmt = validate_json_object(tpl_raw)
    except ValidationError as exc:
        raise HTTPException(status_code=500, detail=f"Invalid admin template: {exc}") from exc

    if payload.mode == "replace":
        final_raw = tpl_fmt
    else:
        try:
            cur = worker.call(
                "agy.read_settings", {"username": str(user["username"])}, timeout=15.0
            )
            cur_obj = cur.get("settings") if isinstance(cur, dict) else {}
            if not isinstance(cur_obj, dict):
                cur_obj = {}
        except WorkerError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        merged = _deep_merge(tpl_obj, cur_obj)
        final_raw = json.dumps(merged, indent=2, ensure_ascii=False) + "\n"

    try:
        res = worker.call(
            "agy.write_settings",
            {"username": str(user["username"]), "content_json": final_raw},
            timeout=15.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="agy.apply_template",
        target=str(user["username"]),
        detail={"mode": payload.mode},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res
