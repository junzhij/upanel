"""FastAPI dependencies for authentication, authorization, CSRF, and DB access."""

from __future__ import annotations

import hmac
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator

from fastapi import Depends, HTTPException, Request, status

from web.app.config import Settings
from web.app.db import connect
from web.app.security import sha256_hex
from web.app.worker_client import WorkerClient


@dataclass
class AuthContext:
    user: sqlite3.Row
    session_id: str
    csrf_token: str

    @property
    def is_admin(self) -> bool:
        return self.user["role"] in ("superadmin", "admin")

    @property
    def is_superadmin(self) -> bool:
        return self.user["role"] == "superadmin"


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_worker(request: Request) -> WorkerClient:
    return request.app.state.worker


def get_db(settings: Settings = Depends(get_settings)) -> Iterator[sqlite3.Connection]:
    conn = connect(settings.db_path)
    try:
        yield conn
    finally:
        conn.close()


def get_client_ip(request: Request) -> str:
    # Nginx behind Cloudflare sets X-Real-IP using real_ip_header CF-Connecting-IP.
    forwarded = request.headers.get("x-real-ip")
    if forwarded:
        return forwarded.strip()[:64]
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()[:64]
    return request.client.host if request.client else ""


def get_current_auth(
    request: Request,
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> AuthContext:
    raw_token = request.cookies.get(settings.cookie_name)
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    sid = sha256_hex(raw_token)
    row = conn.execute(
        """
        SELECT s.id AS session_id, s.csrf_token, s.expires_at, u.*
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.id = ?
        """,
        (sid,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session invalid")
    try:
        expires = datetime.fromisoformat(row["expires_at"])
    except ValueError:
        expires = datetime.min.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        conn.execute("DELETE FROM sessions WHERE id = ?", (sid,))
        conn.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")
    if row["status"] != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account status is '{row['status']}'",
        )

    # Enforce CSRF token on all state-changing requests
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        provided_csrf = request.headers.get("x-csrf-token", "")
        if not provided_csrf or not hmac.compare_digest(provided_csrf, row["csrf_token"]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token"
            )

    return AuthContext(user=row, session_id=row["session_id"], csrf_token=row["csrf_token"])


def require_admin(auth: AuthContext = Depends(get_current_auth)) -> AuthContext:
    if not auth.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")
    return auth


def resolve_target_user(
    target: str,
    auth: AuthContext = Depends(get_current_auth),
    conn: sqlite3.Connection = Depends(get_db),
) -> sqlite3.Row:
    if target == "me" or target == auth.user["username"]:
        return auth.user
    if not auth.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot manage another user's resources",
        )
    row = conn.execute(
        "SELECT * FROM users WHERE username = ? AND status != 'deleted'", (target,)
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return row
