"""Admin user onboarding, adoption, port allocation, and two-stage offboarding."""

from __future__ import annotations

import os
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from shared.validators import (
    ValidationError,
    validate_display_name,
    validate_email,
    validate_port_block,
    validate_role,
    validate_username,
)
from web.app.config import Settings
from web.app.db import (
    allocate_port_block,
    get_app_setting,
    port_block_overlaps,
    record_audit,
    serialize_user,
    utc_now,
)
from web.app.deps import (
    AuthContext,
    get_client_ip,
    get_db,
    get_settings,
    get_worker,
    require_admin,
)
from web.app.services import (
    create_activation_token,
    get_route_with_domain,
    import_existing_os_users,
    route_to_worker_payload,
    sync_user_ssh_keys,
)
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(prefix="/api/admin/users", tags=["admin-users"])


class CreateUserRequest(BaseModel):
    username: str
    display_name: str = ""
    email: str = ""
    role: str = "user"
    port_start: int | None = None
    port_end: int | None = None


class UpdateUserRequest(BaseModel):
    display_name: str | None = None
    email: str | None = None
    role: str | None = None
    port_start: int | None = None
    port_end: int | None = None


class AdoptUserRequest(BaseModel):
    role: str = "user"
    display_name: str = ""
    email: str = ""


def _portal_https_hint(conn: sqlite3.Connection, settings: Settings) -> bool:
    if not settings.base_domain:
        return settings.cookie_secure
    row = conn.execute(
        "SELECT tls_mode FROM base_domains WHERE domain = ?", (settings.base_domain,)
    ).fetchone()
    return bool(row and row["tls_mode"] == "cf_origin")


def _get_user_or_404(conn: sqlite3.Connection, username: str) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM users WHERE username = ? AND status != 'deleted'", (username,)
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="User not found")
    return row


def _sync_all_user_routes(
    conn: sqlite3.Connection, worker: WorkerClient, user_id: int
) -> list[str]:
    warnings: list[str] = []
    rows = conn.execute(
        "SELECT id FROM proxy_routes WHERE user_id = ? ORDER BY id ASC", (user_id,)
    ).fetchall()
    for r in rows:
        full = get_route_with_domain(conn, int(r["id"]))
        if full is None:
            continue
        payload = route_to_worker_payload(full)
        try:
            if payload["enabled"]:
                worker.call(
                    "nginx.sync_route",
                    {"route": payload, "owner_username": full["owner_username"]},
                )
            else:
                worker.call("nginx.delete_route", {"route_id": int(full["id"])})
        except WorkerError as exc:
            warnings.append(f"route {full['fqdn']}: {exc}")
    return warnings


@router.get("")
def list_users(
    _auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    rows = conn.execute(
        """
        SELECT u.*,
               (SELECT COUNT(*) FROM ssh_keys k WHERE k.user_id = u.id) AS ssh_key_count,
               (SELECT COUNT(*) FROM proxy_routes r WHERE r.user_id = u.id) AS route_count
        FROM users u
        WHERE u.status != 'deleted'
        ORDER BY CASE u.role WHEN 'superadmin' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, u.username ASC
        """
    ).fetchall()
    items = []
    for r in rows:
        data = serialize_user(r)
        data["ssh_key_count"] = r["ssh_key_count"]
        data["route_count"] = r["route_count"]
        items.append(data)
    return {"users": items}


@router.post("")
def create_user(
    payload: CreateUserRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        username = validate_username(payload.username)
        display_name = validate_display_name(payload.display_name) or username
        email = validate_email(payload.email)
        role = validate_role(payload.role, allow_superadmin=False)
        if role == "admin" and not auth.is_superadmin:
            raise HTTPException(status_code=403, detail="Only superadmin can create admins")
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    existing = conn.execute(
        "SELECT id FROM users WHERE username = ?", (username,)
    ).fetchone()
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists")

    block_size = int(
        get_app_setting(conn, "default_port_block_size", str(settings.port_block_size))
    )
    if payload.port_start is not None or payload.port_end is not None:
        try:
            p_start, p_end = validate_port_block(payload.port_start, payload.port_end)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        conflict = port_block_overlaps(conn, p_start, p_end)
        if conflict:
            raise HTTPException(
                status_code=409,
                detail=f"Port range overlaps with user '{conflict}'",
            )
    else:
        try:
            p_start, p_end = allocate_port_block(
                conn,
                size=block_size,
                pool_start=settings.port_pool_start,
                pool_end=settings.port_pool_end,
            )
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    home_dir = os.path.normpath(os.path.join(settings.base_home, username))
    try:
        worker.call("user.create", {"username": username, "home_dir": home_dir}, timeout=60.0)
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utc_now()
    try:
        cur = conn.execute(
            """
            INSERT INTO users
                (username, display_name, email, role, status, is_existing_os,
                 home_dir, port_start, port_end, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?, ?)
            """,
            (username, display_name, email, role, home_dir, p_start, p_end, now, now),
        )
        user_id = int(cur.lastrowid)
        raw_token, expires_at = create_activation_token(
            conn,
            settings,
            user_id=user_id,
            purpose="activate",
            created_by=int(auth.user["id"]),
        )
        record_audit(
            conn,
            actor_user_id=int(auth.user["id"]),
            actor_username=str(auth.user["username"]),
            action="user.create",
            target=username,
            detail={"role": role, "ports": [p_start, p_end], "home_dir": home_dir},
            ip_address=get_client_ip(request),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise

    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    url = settings.build_activation_url(
        raw_token, https_hint=_portal_https_hint(conn, settings)
    )
    return {
        "user": serialize_user(row),
        "activation_token": raw_token,
        "activation_url": url,
        "expires_at": expires_at,
    }


@router.post("/import")
def import_existing(
    request: Request,
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        imported = import_existing_os_users(
            conn,
            settings,
            worker,
            actor_user_id=int(auth.user["id"]),
            actor_username=str(auth.user["username"]),
            ip_address=get_client_ip(request),
        )
    except WorkerError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"imported": imported}


@router.patch("/{username}")
def update_user(
    username: str,
    payload: UpdateUserRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    target = _get_user_or_404(conn, username)
    if target["role"] == "superadmin" and not auth.is_superadmin:
        raise HTTPException(status_code=403, detail="Cannot modify superadmin account")

    updates: dict[str, Any] = {}
    try:
        if payload.display_name is not None:
            updates["display_name"] = validate_display_name(payload.display_name)
        if payload.email is not None:
            updates["email"] = validate_email(payload.email)
        if payload.role is not None:
            if target["role"] == "superadmin":
                raise HTTPException(status_code=400, detail="Cannot change superadmin role")
            if int(target["id"]) == int(auth.user["id"]):
                raise HTTPException(status_code=400, detail="Cannot change your own role")
            if not auth.is_superadmin:
                raise HTTPException(status_code=403, detail="Only superadmin can change roles")
            updates["role"] = validate_role(payload.role, allow_superadmin=False)
        if payload.port_start is not None or payload.port_end is not None:
            p_start = payload.port_start if payload.port_start is not None else target["port_start"]
            p_end = payload.port_end if payload.port_end is not None else target["port_end"]
            p_start, p_end = validate_port_block(p_start, p_end)
            conflict = port_block_overlaps(conn, p_start, p_end, exclude_user_id=int(target["id"]))
            if conflict:
                raise HTTPException(
                    status_code=409,
                    detail=f"Port range overlaps with user '{conflict}'",
                )
            out_of_range = conn.execute(
                """
                SELECT fqdn, target_port FROM proxy_routes
                WHERE user_id = ? AND (target_port < ? OR target_port > ?)
                LIMIT 1
                """,
                (target["id"], p_start, p_end),
            ).fetchone()
            if out_of_range:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"Existing route {out_of_range['fqdn']} uses port "
                        f"{out_of_range['target_port']} outside the new range"
                    ),
                )
            db_out_of_range = conn.execute(
                """
                SELECT name, host_port FROM db_instances
                WHERE user_id = ? AND host_port IS NOT NULL AND (host_port < ? OR host_port > ?)
                LIMIT 1
                """,
                (target["id"], p_start, p_end),
            ).fetchone()
            if db_out_of_range:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"Existing database '{db_out_of_range['name']}' uses port "
                        f"{db_out_of_range['host_port']} outside the new range"
                    ),
                )
            updates["port_start"] = p_start
            updates["port_end"] = p_end
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if updates:
        updates["updated_at"] = utc_now()
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        conn.execute(
            f"UPDATE users SET {set_clause} WHERE id = ?",
            [*updates.values(), target["id"]],
        )
        record_audit(
            conn,
            actor_user_id=int(auth.user["id"]),
            actor_username=str(auth.user["username"]),
            action="user.update",
            target=str(target["username"]),
            detail=updates,
            ip_address=get_client_ip(request),
        )
        conn.commit()

    refreshed = _get_user_or_404(conn, username)
    return {"user": serialize_user(refreshed)}


@router.post("/{username}/adopt")
def adopt_user(
    username: str,
    payload: AdoptUserRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    target = _get_user_or_404(conn, username)
    if target["status"] != "unmanaged":
        raise HTTPException(status_code=400, detail="Only unmanaged users can be adopted")
    try:
        role = validate_role(payload.role, allow_superadmin=False)
        if role == "admin" and not auth.is_superadmin:
            raise HTTPException(status_code=403, detail="Only superadmin can grant admin role")
        display_name = validate_display_name(payload.display_name) or target["display_name"]
        email = validate_email(payload.email)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn.execute(
        """
        UPDATE users
        SET role = ?, display_name = ?, email = ?, status = 'pending', updated_at = ?
        WHERE id = ?
        """,
        (role, display_name, email, utc_now(), target["id"]),
    )
    raw_token, expires_at = create_activation_token(
        conn,
        settings,
        user_id=int(target["id"]),
        purpose="activate",
        created_by=int(auth.user["id"]),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="user.adopt",
        target=str(target["username"]),
        detail={"role": role},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    url = settings.build_activation_url(
        raw_token, https_hint=_portal_https_hint(conn, settings)
    )
    return {
        "user": serialize_user(_get_user_or_404(conn, username)),
        "activation_token": raw_token,
        "activation_url": url,
        "expires_at": expires_at,
    }


@router.post("/{username}/reset-link")
def issue_reset_link(
    username: str,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    target = _get_user_or_404(conn, username)
    if target["role"] == "superadmin" and not auth.is_superadmin:
        raise HTTPException(status_code=403, detail="Cannot reset superadmin password")
    if target["status"] in ("suspended", "unmanaged"):
        raise HTTPException(
            status_code=400,
            detail=f"Cannot issue reset link for '{target['status']}' user",
        )
    purpose = "activate" if not target["password_hash"] else "reset_password"
    raw_token, expires_at = create_activation_token(
        conn,
        settings,
        user_id=int(target["id"]),
        purpose=purpose,
        created_by=int(auth.user["id"]),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="user.reset_link",
        target=str(target["username"]),
        detail={"purpose": purpose},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {
        "purpose": purpose,
        "activation_token": raw_token,
        "activation_url": settings.build_activation_url(
            raw_token, https_hint=_portal_https_hint(conn, settings)
        ),
        "expires_at": expires_at,
    }


@router.post("/{username}/suspend")
def suspend_user(
    username: str,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    target = _get_user_or_404(conn, username)
    if int(target["id"]) == int(auth.user["id"]):
        raise HTTPException(status_code=400, detail="Cannot suspend yourself")
    if target["role"] == "superadmin" or target["username"] == settings.admin_user:
        raise HTTPException(status_code=403, detail="Cannot suspend protected admin user")

    try:
        worker.call("user.suspend", {"username": str(target["username"])}, timeout=45.0)
    except WorkerError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    now = utc_now()
    conn.execute(
        """
        UPDATE users
        SET status = 'suspended', suspended_at = ?, updated_at = ?,
            docker_status = CASE WHEN docker_status = 'ready' THEN 'stopped' ELSE docker_status END
        WHERE id = ?
        """,
        (now, now, target["id"]),
    )
    conn.execute(
        """
        UPDATE db_instances
        SET status = 'stopped', updated_at = ?
        WHERE user_id = ? AND status IN ('running', 'starting')
        """,
        (now, target["id"]),
    )
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (target["id"],))
    conn.execute("DELETE FROM activation_tokens WHERE user_id = ?", (target["id"],))
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="user.suspend",
        target=str(target["username"]),
        ip_address=get_client_ip(request),
    )
    conn.commit()
    warnings = _sync_all_user_routes(conn, worker, int(target["id"]))
    return {"user": serialize_user(_get_user_or_404(conn, username)), "warnings": warnings}


@router.post("/{username}/resume")
def resume_user(
    username: str,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    target = _get_user_or_404(conn, username)
    if target["status"] != "suspended":
        raise HTTPException(status_code=400, detail="User is not suspended")

    try:
        worker.call("user.resume", {"username": str(target["username"])}, timeout=30.0)
        sync_user_ssh_keys(conn, worker, int(target["id"]), str(target["username"]))
    except WorkerError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    new_status = "active" if target["password_hash"] else "pending"
    conn.execute(
        """
        UPDATE users SET status = ?, suspended_at = NULL, updated_at = ? WHERE id = ?
        """,
        (new_status, utc_now(), target["id"]),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="user.resume",
        target=str(target["username"]),
        detail={"restored_status": new_status},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    warnings = _sync_all_user_routes(conn, worker, int(target["id"]))
    return {"user": serialize_user(_get_user_or_404(conn, username)), "warnings": warnings}


@router.delete("/{username}")
def delete_user(
    username: str,
    request: Request,
    confirm: str = Query(...),
    archive: bool = Query(True),
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    target = _get_user_or_404(conn, username)
    if confirm != target["username"]:
        raise HTTPException(
            status_code=400, detail="Confirmation username does not match"
        )
    if int(target["id"]) == int(auth.user["id"]):
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    if target["role"] == "superadmin" or target["username"] == settings.admin_user:
        raise HTTPException(status_code=403, detail="Cannot delete protected admin user")
    if target["status"] == "active":
        raise HTTPException(
            status_code=400,
            detail="Two-stage offboarding: suspend the active user before deleting",
        )

    # Remove nginx configs first
    route_rows = conn.execute(
        "SELECT id FROM proxy_routes WHERE user_id = ?", (target["id"],)
    ).fetchall()
    for r in route_rows:
        try:
            worker.call("nginx.delete_route", {"route_id": int(r["id"])})
        except WorkerError:
            pass

    try:
        res = worker.call(
            "user.delete",
            {"username": str(target["username"]), "archive": archive},
            timeout=300.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    try:
        worker.call(
            "db.user.cleanup_data",
            {"username": str(target["username"])},
            timeout=30.0,
        )
    except WorkerError:
        pass

    now = utc_now()
    tombstone = f"{target['username']}__deleted_{target['id']}"
    conn.execute("DELETE FROM db_instances WHERE user_id = ?", (target["id"],))
    conn.execute("DELETE FROM ssh_keys WHERE user_id = ?", (target["id"],))
    conn.execute("DELETE FROM proxy_routes WHERE user_id = ?", (target["id"],))
    conn.execute(
        """
        UPDATE db_instances
        SET status = 'stopped', updated_at = ?
        WHERE user_id = ? AND status IN ('running', 'starting')
        """,
        (now, target["id"]),
    )
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (target["id"],))
    conn.execute("DELETE FROM activation_tokens WHERE user_id = ?", (target["id"],))
    conn.execute(
        """
        UPDATE users
        SET username = ?, status = 'deleted', port_start = NULL, port_end = NULL,
            password_hash = NULL, deleted_at = ?, updated_at = ?
        WHERE id = ?
        """,
        (tombstone, now, now, target["id"]),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="user.delete",
        target=username,
        detail={"archive": archive, "archive_path": (res or {}).get("archive_path")},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {
        "deleted": True,
        "username": username,
        "archive_path": (res or {}).get("archive_path"),
    }
