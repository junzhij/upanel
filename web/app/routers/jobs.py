"""Background job status and log polling endpoints."""

from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from web.app.deps import AuthContext, get_current_auth, get_db

router = APIRouter(prefix="/api/jobs", tags=["jobs"])


def _serialize_job(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "action": row["action"],
        "target_user_id": row["target_user_id"],
        "target_username": row["target_username"] if "target_username" in row.keys() else None,
        "actor_user_id": row["actor_user_id"],
        "actor_username": row["actor_username"] if "actor_username" in row.keys() else None,
        "status": row["status"],
        "output_log": row["output_log"],
        "error_message": row["error_message"],
        "created_at": row["created_at"],
        "finished_at": row["finished_at"],
    }


@router.get("")
def list_jobs(
    auth: AuthContext = Depends(get_current_auth),
    conn: sqlite3.Connection = Depends(get_db),
    limit: int = Query(50, ge=1, le=200),
) -> dict[str, Any]:
    if auth.is_admin:
        rows = conn.execute(
            """
            SELECT j.*, tu.username AS target_username, au.username AS actor_username
            FROM jobs j
            LEFT JOIN users tu ON tu.id = j.target_user_id
            LEFT JOIN users au ON au.id = j.actor_user_id
            ORDER BY j.created_at DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT j.*, tu.username AS target_username, au.username AS actor_username
            FROM jobs j
            LEFT JOIN users tu ON tu.id = j.target_user_id
            LEFT JOIN users au ON au.id = j.actor_user_id
            WHERE j.target_user_id = ?
            ORDER BY j.created_at DESC LIMIT ?
            """,
            (auth.user["id"], limit),
        ).fetchall()
    return {"jobs": [_serialize_job(r) for r in rows]}


@router.get("/{job_id}")
def get_job(
    job_id: str,
    auth: AuthContext = Depends(get_current_auth),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    row = conn.execute(
        """
        SELECT j.*, tu.username AS target_username, au.username AS actor_username
        FROM jobs j
        LEFT JOIN users tu ON tu.id = j.target_user_id
        LEFT JOIN users au ON au.id = j.actor_user_id
        WHERE j.id = ?
        """,
        (job_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Job not found")
    if not auth.is_admin and row["target_user_id"] != auth.user["id"]:
        raise HTTPException(status_code=403, detail="Forbidden")
    return {"job": _serialize_job(row)}
