"""User and admin-delegated SSH public key management."""

from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from shared.validators import (
    ValidationError,
    validate_key_title,
    validate_keygen_type,
    validate_passphrase,
    validate_ssh_host_alias,
    validate_ssh_pubkey_line,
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
    resolve_target_user,
)
from web.app.services import sync_user_ssh_keys
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(prefix="/api/users/{target}/ssh-keys", tags=["ssh-keys"])


class AddKeyRequest(BaseModel):
    title: str = ""
    public_key: str
    locked_by_admin: bool = False


class GenerateKeyRequest(BaseModel):
    title: str = ""
    key_type: str = "ed25519"
    passphrase: str = ""
    host_alias: str = ""
    locked_by_admin: bool = False


class UpdateKeyRequest(BaseModel):
    locked_by_admin: bool | None = None
    title: str | None = None


def _serialize_key(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "title": row["title"],
        "key_type": row["key_type"],
        "public_key": row["public_key"],
        "fingerprint": row["fingerprint"],
        "locked_by_admin": bool(row["locked_by_admin"]),
        "created_at": row["created_at"],
    }


@router.get("")
def list_keys(
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT * FROM ssh_keys WHERE user_id = ? ORDER BY id DESC", (user["id"],)
    ).fetchall()
    return {"keys": [_serialize_key(r) for r in rows]}


@router.post("")
def add_key(
    payload: AddKeyRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        validate_ssh_pubkey_line(payload.public_key)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        info = worker.call("ssh.validate", {"raw_key": payload.public_key}, timeout=15.0)
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        title = validate_key_title(payload.title or info.get("comment") or "SSH key")
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    locked = 1 if (payload.locked_by_admin and auth.is_admin) else 0
    dup = conn.execute(
        "SELECT id FROM ssh_keys WHERE fingerprint = ?", (info["fingerprint"],)
    ).fetchone()
    if dup:
        raise HTTPException(status_code=409, detail="This SSH public key is already registered")

    cur = conn.execute(
        """
        INSERT INTO ssh_keys
            (user_id, title, key_type, public_key, fingerprint,
             locked_by_admin, added_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            title,
            info["key_type"],
            info["public_key"],
            info["fingerprint"],
            locked,
            int(auth.user["id"]),
            utc_now(),
        ),
    )
    key_id = int(cur.lastrowid)
    conn.commit()

    if user["status"] != "suspended":
        try:
            sync_user_ssh_keys(conn, worker, int(user["id"]), str(user["username"]))
        except WorkerError as exc:
            conn.execute("DELETE FROM ssh_keys WHERE id = ?", (key_id,))
            conn.commit()
            raise HTTPException(
                status_code=500, detail=f"Failed to sync authorized_keys: {exc}"
            ) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="ssh_key.add",
        target=str(user["username"]),
        detail={"fingerprint": info["fingerprint"], "locked": bool(locked)},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM ssh_keys WHERE id = ?", (key_id,)).fetchone()
    return {"key": _serialize_key(row)}


@router.post("/generate")
def generate_key(
    payload: GenerateKeyRequest,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    username = str(user["username"])
    try:
        key_type = validate_keygen_type(payload.key_type)
        passphrase = validate_passphrase(payload.passphrase)
        alias_raw = payload.host_alias.strip() if payload.host_alias else f"upanel-{username}"
        host_alias = validate_ssh_host_alias(alias_raw)
        title = validate_key_title(payload.title or f"{host_alias} ({key_type})")
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    comment = f"{username}@{settings.ssh_host}"
    try:
        gen = worker.call(
            "ssh.generate",
            {"key_type": key_type, "comment": comment, "passphrase": passphrase},
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    locked = 1 if (payload.locked_by_admin and auth.is_admin) else 0
    cur = conn.execute(
        """
        INSERT INTO ssh_keys
            (user_id, title, key_type, public_key, fingerprint,
             locked_by_admin, added_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            title,
            gen["key_type"],
            gen["public_key"],
            gen["fingerprint"],
            locked,
            int(auth.user["id"]),
            utc_now(),
        ),
    )
    key_id = int(cur.lastrowid)
    conn.commit()

    if user["status"] != "suspended":
        try:
            sync_user_ssh_keys(conn, worker, int(user["id"]), username)
        except WorkerError as exc:
            conn.execute("DELETE FROM ssh_keys WHERE id = ?", (key_id,))
            conn.commit()
            raise HTTPException(
                status_code=500, detail=f"Failed to sync authorized_keys: {exc}"
            ) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="ssh_key.generate",
        target=username,
        detail={
            "fingerprint": gen["fingerprint"],
            "key_type": gen["key_type"],
            "has_passphrase": bool(passphrase),
            "locked": bool(locked),
        },
        ip_address=get_client_ip(request),
    )
    conn.commit()

    filename = f"id_{key_type}_{host_alias}"
    ssh_config = (
        f"Host {host_alias}\n"
        f"    HostName {settings.ssh_host}\n"
        f"    User {username}\n"
        f"    Port 22\n"
        f"    IdentityFile ~/.ssh/{filename}\n"
        f"    IdentitiesOnly yes\n"
        f"    ServerAliveInterval 60\n"
        f"    ServerAliveCountMax 3\n"
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"

    row = conn.execute("SELECT * FROM ssh_keys WHERE id = ?", (key_id,)).fetchone()
    return {
        "key": _serialize_key(row),
        "private_key": gen["private_key"],
        "filename": filename,
        "host_alias": host_alias,
        "ssh_config": ssh_config,
    }


@router.patch("/{key_id}")
def update_key(
    key_id: int,
    payload: UpdateKeyRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM ssh_keys WHERE id = ? AND user_id = ?", (key_id, user["id"])
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="SSH key not found")

    if payload.locked_by_admin is not None and not auth.is_admin:
        raise HTTPException(status_code=403, detail="Only admins can lock/unlock SSH keys")

    new_locked = (
        int(payload.locked_by_admin)
        if payload.locked_by_admin is not None
        else int(row["locked_by_admin"])
    )
    new_title = row["title"]
    if payload.title is not None:
        try:
            new_title = validate_key_title(payload.title)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn.execute(
        "UPDATE ssh_keys SET title = ?, locked_by_admin = ? WHERE id = ?",
        (new_title, new_locked, key_id),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="ssh_key.update",
        target=str(user["username"]),
        detail={"key_id": key_id, "locked": bool(new_locked)},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    refreshed = conn.execute("SELECT * FROM ssh_keys WHERE id = ?", (key_id,)).fetchone()
    return {"key": _serialize_key(refreshed)}


@router.delete("/{key_id}")
def delete_key(
    key_id: int,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, bool]:
    row = conn.execute(
        "SELECT * FROM ssh_keys WHERE id = ? AND user_id = ?", (key_id, user["id"])
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="SSH key not found")
    if row["locked_by_admin"] and not auth.is_admin:
        raise HTTPException(
            status_code=403,
            detail="This SSH key is locked by an administrator and cannot be deleted",
        )

    conn.execute("DELETE FROM ssh_keys WHERE id = ?", (key_id,))
    conn.commit()
    if user["status"] != "suspended":
        try:
            sync_user_ssh_keys(conn, worker, int(user["id"]), str(user["username"]))
        except WorkerError as exc:
            # Restore row on sync failure
            conn.execute(
                """
                INSERT INTO ssh_keys
                    (id, user_id, title, key_type, public_key, fingerprint,
                     locked_by_admin, added_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["id"],
                    row["user_id"],
                    row["title"],
                    row["key_type"],
                    row["public_key"],
                    row["fingerprint"],
                    row["locked_by_admin"],
                    row["added_by"],
                    row["created_at"],
                ),
            )
            conn.commit()
            raise HTTPException(
                status_code=500, detail=f"Failed to sync authorized_keys: {exc}"
            ) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="ssh_key.delete",
        target=str(user["username"]),
        detail={"fingerprint": row["fingerprint"]},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"deleted": True}
