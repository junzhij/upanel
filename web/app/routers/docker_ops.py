"""Per-user Rootless Docker provisioning and service control endpoints."""

from __future__ import annotations

import asyncio
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from shared.validators import ValidationError, validate_docker_op
from web.app.config import Settings
from web.app.db import record_audit, utc_now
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

router = APIRouter(prefix="/api/users/{target}/docker", tags=["docker"])


@router.get("")
def get_docker_status(
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        info = worker.call("docker.status", {"username": str(user["username"])}, timeout=15.0)
    except WorkerError as exc:
        return {
            "username": user["username"],
            "status": user["docker_status"],
            "error": str(exc),
        }
    if isinstance(info, dict) and info.get("status"):
        if user["docker_status"] != "initializing":
            conn.execute(
                "UPDATE users SET docker_status = ?, updated_at = ? WHERE id = ?",
                (str(info["status"]), utc_now(), user["id"]),
            )
            conn.commit()
    return info


@router.post("/init")
async def init_docker(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    if user["status"] == "suspended":
        raise HTTPException(status_code=400, detail="Cannot initialize Docker for suspended user")
    active_job = conn.execute(
        """
        SELECT id FROM jobs
        WHERE target_user_id = ? AND action = 'docker.init'
          AND status IN ('queued', 'running')
        LIMIT 1
        """,
        (user["id"],),
    ).fetchone()
    if active_job:
        raise HTTPException(
            status_code=409,
            detail=f"Docker initialization already in progress (job {active_job['id']})",
        )

    username = str(user["username"])
    user_id = int(user["id"])
    job_id = create_job(
        conn,
        action="docker.init",
        target_user_id=user_id,
        actor_user_id=int(auth.user["id"]),
    )
    conn.execute(
        "UPDATE users SET docker_status = 'initializing', updated_at = ? WHERE id = ?",
        (utc_now(), user_id),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="docker.init",
        target=username,
        detail={"job_id": job_id},
        ip_address=get_client_ip(request),
    )
    conn.commit()

    def _work() -> dict[str, Any]:
        return worker.call("docker.init", {"username": username}, timeout=300.0)

    def _on_success(c: sqlite3.Connection, res: dict[str, Any]) -> None:
        st = str(res.get("status") or "ready")
        c.execute(
            "UPDATE users SET docker_status = ?, updated_at = ? WHERE id = ?",
            (st, utc_now(), user_id),
        )

    def _on_error(c: sqlite3.Connection, _err: str) -> None:
        c.execute(
            "UPDATE users SET docker_status = 'error', updated_at = ? WHERE id = ?",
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


@router.post("/{op}")
def control_docker(
    op: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        action = validate_docker_op(op)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if user["status"] == "suspended" and action in ("start", "restart"):
        raise HTTPException(status_code=400, detail="Cannot start Docker for suspended user")

    try:
        info = worker.call(
            "docker.control",
            {"username": str(user["username"]), "op": action},
            timeout=60.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if isinstance(info, dict) and info.get("status"):
        conn.execute(
            "UPDATE users SET docker_status = ?, updated_at = ? WHERE id = ?",
            (str(info["status"]), utc_now(), user["id"]),
        )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action=f"docker.{action}",
        target=str(user["username"]),
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return info
