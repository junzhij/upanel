"""Authentication, one-time account activation, and password management."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel

from shared.validators import (
    ValidationError,
    validate_key_title,
    validate_password,
    validate_ssh_pubkey_line,
)
from web.app.config import Settings
from web.app.db import record_audit, serialize_user, utc_now
from web.app.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_db,
    get_settings,
    get_worker,
)
from web.app.security import hash_password, sha256_hex, verify_password
from web.app.services import (
    clear_session_cookie,
    create_session,
    set_session_cookie,
    sync_user_ssh_keys,
)
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class ActivateRequest(BaseModel):
    token: str
    password: str
    ssh_key_title: str | None = None
    ssh_public_key: str | None = None


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    ip = get_client_ip(request)
    username = payload.username.strip()
    limiter = request.app.state.rate_limiter
    ip_key = f"ip:{ip}"
    pair_key = f"pair:{ip}:{username}"
    if limiter.is_limited(ip_key) or limiter.is_limited(pair_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please try again later.",
        )

    row = conn.execute(
        "SELECT * FROM users WHERE username = ? AND status != 'deleted'", (username,)
    ).fetchone()
    if row is None or not verify_password(payload.password, row["password_hash"]):
        limiter.record_failure(ip_key)
        limiter.record_failure(pair_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    if row["status"] != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account is currently '{row['status']}'",
        )

    limiter.reset(pair_key)
    raw_token, csrf_token = create_session(
        conn, settings, user_id=int(row["id"]), ip_address=ip
    )
    record_audit(
        conn,
        actor_user_id=int(row["id"]),
        actor_username=str(row["username"]),
        action="auth.login",
        target=str(row["username"]),
        ip_address=ip,
    )
    conn.commit()
    set_session_cookie(response, settings, raw_token)
    return {
        "user": serialize_user(row),
        "csrf_token": csrf_token,
        "portal_fqdn": settings.portal_fqdn,
        "ssh_host": settings.ssh_host,
        "base_domain": settings.base_domain,
    }


@router.post("/logout")
def logout(
    response: Response,
    auth: AuthContext = Depends(get_current_auth),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, bool]:
    conn.execute("DELETE FROM sessions WHERE id = ?", (auth.session_id,))
    conn.commit()
    clear_session_cookie(response, settings)
    return {"ok": True}


@router.get("/me")
def me(
    auth: AuthContext = Depends(get_current_auth),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return {
        "user": serialize_user(auth.user),
        "csrf_token": auth.csrf_token,
        "portal_fqdn": settings.portal_fqdn,
        "ssh_host": settings.ssh_host,
        "base_domain": settings.base_domain,
    }


def _lookup_valid_token(conn: sqlite3.Connection, raw_token: str) -> sqlite3.Row:
    if not raw_token or len(raw_token) < 16:
        raise HTTPException(status_code=404, detail="Invalid or expired activation link")
    th = sha256_hex(raw_token.strip())
    row = conn.execute(
        """
        SELECT t.*, u.username, u.display_name, u.status AS user_status, u.role
        FROM activation_tokens t
        JOIN users u ON u.id = t.user_id
        WHERE t.token_hash = ?
        """,
        (th,),
    ).fetchone()
    if row is None or row["used_at"] is not None:
        raise HTTPException(status_code=404, detail="Invalid or already used activation link")
    expires = datetime.fromisoformat(row["expires_at"])
    if expires <= datetime.now(timezone.utc):
        raise HTTPException(status_code=410, detail="Activation link has expired")
    if row["user_status"] in ("suspended", "deleted"):
        raise HTTPException(status_code=403, detail="Account is not eligible for activation")
    return row


@router.get("/activate/{token}")
def preview_activation(
    token: str,
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    row = _lookup_valid_token(conn, token)
    return {
        "username": row["username"],
        "display_name": row["display_name"],
        "purpose": row["purpose"],
        "expires_at": row["expires_at"],
    }


@router.post("/activate")
def complete_activation(
    payload: ActivateRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        password = validate_password(payload.password)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    key_info: dict[str, str] | None = None
    key_title = ""
    if payload.ssh_public_key and payload.ssh_public_key.strip():
        try:
            validate_ssh_pubkey_line(payload.ssh_public_key)
            key_info = worker.call("ssh.validate", {"raw_key": payload.ssh_public_key})
            raw_title = (
                payload.ssh_key_title
                or (key_info.get("comment") if key_info else "")
                or "Initial key"
            )
            key_title = validate_key_title(raw_title)
        except (ValidationError, WorkerError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utc_now()
    ip = get_client_ip(request)
    th = sha256_hex(payload.token.strip())

    try:
        conn.execute("BEGIN IMMEDIATE")
        tok = _lookup_valid_token(conn, payload.token)
        cur = conn.execute(
            """
            UPDATE activation_tokens SET used_at = ?
            WHERE token_hash = ? AND used_at IS NULL
            """,
            (now, th),
        )
        if cur.rowcount != 1:
            conn.rollback()
            raise HTTPException(status_code=404, detail="Activation link already used")

        user_id = int(tok["user_id"])
        username = str(tok["username"])
        conn.execute(
            """
            UPDATE users
            SET password_hash = ?, status = 'active', updated_at = ?
            WHERE id = ?
            """,
            (hash_password(password), now, user_id),
        )
        # Invalidate old sessions on password reset
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

        key_added = False
        if key_info is not None:
            dup = conn.execute(
                "SELECT id FROM ssh_keys WHERE fingerprint = ?", (key_info["fingerprint"],)
            ).fetchone()
            if dup is None:
                conn.execute(
                    """
                    INSERT INTO ssh_keys
                        (user_id, title, key_type, public_key, fingerprint,
                         locked_by_admin, added_by, created_at)
                    VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        user_id,
                        key_title,
                        key_info["key_type"],
                        key_info["public_key"],
                        key_info["fingerprint"],
                        user_id,
                        now,
                    ),
                )
                key_added = True

        raw_session, csrf_token = create_session(
            conn, settings, user_id=user_id, ip_address=ip
        )
        record_audit(
            conn,
            actor_user_id=user_id,
            actor_username=username,
            action=f"auth.{tok['purpose']}",
            target=username,
            detail={"ssh_key_added": key_added},
            ip_address=ip,
        )
        conn.commit()
    except HTTPException:
        if conn.in_transaction:
            conn.rollback()
        raise
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise

    if key_added:
        try:
            sync_user_ssh_keys(conn, worker, user_id, username)
        except WorkerError as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Account activated, but SSH key sync failed: {exc}",
            ) from exc

    user_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    set_session_cookie(response, settings, raw_session)
    return {
        "user": serialize_user(user_row),
        "csrf_token": csrf_token,
        "portal_fqdn": settings.portal_fqdn,
        "ssh_host": settings.ssh_host,
        "base_domain": settings.base_domain,
    }


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, bool]:
    if not verify_password(payload.current_password, auth.user["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    try:
        new_pw = validate_password(payload.new_password)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn.execute(
        "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
        (hash_password(new_pw), utc_now(), auth.user["id"]),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="auth.change_password",
        target=str(auth.user["username"]),
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"ok": True}
