"""User and admin-delegated Nginx reverse proxy route management."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from shared.validators import (
    ValidationError,
    is_subdomain_or_equal,
    validate_client_max_body,
    validate_domain,
    validate_port,
    validate_sso_allowed_users,
    validate_sso_bypass_paths,
    validate_sso_mode,
    validate_subdomain_label,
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
from web.app.services import (
    create_job,
    get_route_with_domain,
    route_to_worker_payload,
    run_job_async,
    serialize_route,
)
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(prefix="/api/users/{target}/routes", tags=["routes"])


class CreateRouteRequest(BaseModel):
    kind: str  # "subdomain" | "custom"
    base_domain_id: int | None = None
    subdomain_label: str | None = None
    custom_domain: str | None = None
    target_port: int
    websocket: bool = True
    client_max_body: str = "100m"
    enabled: bool = True
    sso_enabled: bool = False
    sso_mode: str = "owner_or_admin"
    sso_allowed_users: list[str] | str = []
    sso_bypass_paths: list[str] | str = []


class UpdateRouteRequest(BaseModel):
    target_port: int | None = None
    websocket: bool | None = None
    client_max_body: str | None = None
    tls_enabled: bool | None = None
    enabled: bool | None = None
    sso_enabled: bool | None = None
    sso_mode: str | None = None
    sso_allowed_users: list[str] | str | None = None
    sso_bypass_paths: list[str] | str | None = None


def _sso_session_counts(conn: sqlite3.Connection, route_ids: list[int]) -> dict[int, int]:
    if not route_ids:
        return {}
    now = utc_now()
    placeholders = ",".join("?" for _ in route_ids)
    rows = conn.execute(
        f"""
        SELECT g.route_id, COUNT(*) AS cnt
        FROM sso_grants g
        JOIN sessions s ON s.id = g.session_id
        WHERE g.route_id IN ({placeholders})
          AND g.expires_at > ?
          AND s.expires_at > ?
        GROUP BY g.route_id
        """,
        [*route_ids, now, now],
    ).fetchall()
    return {int(r["route_id"]): int(r["cnt"]) for r in rows}


def _check_port_in_user_block(user: sqlite3.Row, port: int) -> int:
    if user["port_start"] is None or user["port_end"] is None:
        raise HTTPException(status_code=400, detail="User has no allocated port range")
    try:
        p = validate_port(port, low=1024, high=65535)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if p < int(user["port_start"]) or p > int(user["port_end"]):
        raise HTTPException(
            status_code=400,
            detail=f"Port {p} is outside your assigned range ({user['port_start']}-{user['port_end']})",
        )
    return p


@router.get("")
def list_routes(
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    rows = conn.execute(
        """
        SELECT r.*, b.domain AS base_domain, b.tls_mode AS base_tls_mode
        FROM proxy_routes r
        LEFT JOIN base_domains b ON b.id = r.base_domain_id
        WHERE r.user_id = ?
        ORDER BY r.id DESC
        """,
        (user["id"],),
    ).fetchall()
    counts = _sso_session_counts(conn, [int(r["id"]) for r in rows])
    return {
        "routes": [
            serialize_route(r, sso_active_sessions=counts.get(int(r["id"]), 0))
            for r in rows
        ]
    }


@router.post("")
def create_route(
    payload: CreateRouteRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    target_port = _check_port_in_user_block(user, payload.target_port)
    try:
        max_body = validate_client_max_body(payload.client_max_body)
        sso_mode = validate_sso_mode(payload.sso_mode)
        sso_allowed_users = validate_sso_allowed_users(payload.sso_allowed_users)
        sso_bypass_paths = validate_sso_bypass_paths(payload.sso_bypass_paths)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    kind = payload.kind
    base_domain_id: int | None = None
    subdomain_label: str | None = None
    cert_status = "none"
    cert_expires_at: str | None = None

    if kind == "subdomain":
        if payload.base_domain_id is None:
            raise HTTPException(status_code=400, detail="base_domain_id is required")
        bd = conn.execute(
            "SELECT * FROM base_domains WHERE id = ?", (payload.base_domain_id,)
        ).fetchone()
        if bd is None or (not bd["enabled"] and not auth.is_admin):
            raise HTTPException(status_code=404, detail="Base domain not available")
        try:
            label = validate_subdomain_label(payload.subdomain_label)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        reserved = conn.execute(
            "SELECT 1 FROM reserved_labels WHERE label = ?", (label,)
        ).fetchone()
        if reserved:
            raise HTTPException(
                status_code=400, detail=f"Subdomain label '{label}' is reserved"
            )
        fqdn = f"{label}.{bd['domain']}"
        base_domain_id = int(bd["id"])
        subdomain_label = label
        cert_status = "inherited" if bd["tls_mode"] == "cf_origin" else "none"
        cert_expires_at = bd["cert_expires_at"]
    elif kind == "custom":
        try:
            fqdn = validate_domain(payload.custom_domain)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if fqdn == settings.portal_fqdn:
            raise HTTPException(status_code=400, detail="Domain conflicts with portal hostname")
        # Prevent bypassing reserved_labels or single-level constraints on managed base domains
        managed = conn.execute("SELECT domain FROM base_domains").fetchall()
        for m in managed:
            if is_subdomain_or_equal(fqdn, str(m["domain"])):
                raise HTTPException(
                    status_code=400,
                    detail=f"'{fqdn}' belongs to managed base domain '{m['domain']}'; use the Subdomain tab instead",
                )
    else:
        raise HTTPException(status_code=400, detail="kind must be 'subdomain' or 'custom'")

    if fqdn == settings.portal_fqdn:
        raise HTTPException(status_code=400, detail="Hostname conflicts with portal")

    dup = conn.execute("SELECT id FROM proxy_routes WHERE fqdn = ?", (fqdn,)).fetchone()
    if dup:
        raise HTTPException(status_code=409, detail=f"Hostname '{fqdn}' is already taken")

    now = utc_now()
    cur = conn.execute(
        """
        INSERT INTO proxy_routes
            (user_id, kind, base_domain_id, subdomain_label, fqdn, target_port,
             websocket, client_max_body, tls_enabled, cert_status, cert_expires_at,
             enabled, sso_enabled, sso_mode, sso_allowed_users, sso_bypass_paths,
             created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            kind,
            base_domain_id,
            subdomain_label,
            fqdn,
            target_port,
            1 if payload.websocket else 0,
            max_body,
            cert_status,
            cert_expires_at,
            1 if payload.enabled else 0,
            1 if payload.sso_enabled else 0,
            sso_mode,
            json.dumps(sso_allowed_users, ensure_ascii=False),
            json.dumps(sso_bypass_paths, ensure_ascii=False),
            now,
            now,
        ),
    )
    route_id = int(cur.lastrowid)
    conn.commit()

    full = get_route_with_domain(conn, route_id)
    assert full is not None
    w_payload = route_to_worker_payload(full)
    if w_payload["enabled"]:
        try:
            worker.call(
                "nginx.sync_route",
                {"route": w_payload, "owner_username": str(user["username"])},
                timeout=30.0,
            )
        except WorkerError as exc:
            conn.execute("DELETE FROM proxy_routes WHERE id = ?", (route_id,))
            conn.commit()
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="route.create",
        target=fqdn,
        detail={
            "owner": str(user["username"]),
            "port": target_port,
            "kind": kind,
            "sso_enabled": bool(payload.sso_enabled),
            "sso_mode": sso_mode,
        },
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"route": serialize_route(full)}


@router.patch("/{route_id}")
def update_route(
    route_id: int,
    payload: UpdateRouteRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    prev = conn.execute(
        "SELECT * FROM proxy_routes WHERE id = ? AND user_id = ?", (route_id, user["id"])
    ).fetchone()
    if prev is None:
        raise HTTPException(status_code=404, detail="Route not found")

    updates: dict[str, Any] = {}
    if payload.target_port is not None:
        updates["target_port"] = _check_port_in_user_block(user, payload.target_port)
    if payload.websocket is not None:
        updates["websocket"] = 1 if payload.websocket else 0
    if payload.client_max_body is not None:
        try:
            updates["client_max_body"] = validate_client_max_body(payload.client_max_body)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if payload.tls_enabled is not None:
        updates["tls_enabled"] = 1 if payload.tls_enabled else 0
    if payload.enabled is not None:
        updates["enabled"] = 1 if payload.enabled else 0
    if payload.sso_enabled is not None:
        updates["sso_enabled"] = 1 if payload.sso_enabled else 0
    if payload.sso_mode is not None:
        try:
            updates["sso_mode"] = validate_sso_mode(payload.sso_mode)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if payload.sso_allowed_users is not None:
        try:
            allowed_list = validate_sso_allowed_users(payload.sso_allowed_users)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        updates["sso_allowed_users"] = json.dumps(allowed_list, ensure_ascii=False)
    if payload.sso_bypass_paths is not None:
        try:
            bypass_list = validate_sso_bypass_paths(payload.sso_bypass_paths)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        updates["sso_bypass_paths"] = json.dumps(bypass_list, ensure_ascii=False)

    if updates:
        updates["updated_at"] = utc_now()
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        conn.execute(
            f"UPDATE proxy_routes SET {set_clause} WHERE id = ?",
            [*updates.values(), route_id],
        )
        conn.commit()
        full = get_route_with_domain(conn, route_id)
        assert full is not None
        w_payload = route_to_worker_payload(full)
        try:
            if w_payload["enabled"]:
                worker.call(
                    "nginx.sync_route",
                    {"route": w_payload, "owner_username": str(user["username"])},
                    timeout=30.0,
                )
            else:
                worker.call("nginx.delete_route", {"route_id": route_id}, timeout=20.0)
        except WorkerError as exc:
            # Revert DB row to previous values
            conn.execute(
                """
                UPDATE proxy_routes
                SET target_port = ?, websocket = ?, client_max_body = ?,
                    tls_enabled = ?, enabled = ?,
                    sso_enabled = ?, sso_mode = ?, sso_allowed_users = ?, sso_bypass_paths = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    prev["target_port"],
                    prev["websocket"],
                    prev["client_max_body"],
                    prev["tls_enabled"],
                    prev["enabled"],
                    prev["sso_enabled"],
                    prev["sso_mode"],
                    prev["sso_allowed_users"],
                    prev["sso_bypass_paths"],
                    prev["updated_at"],
                    route_id,
                ),
            )
            conn.commit()
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if updates.get("sso_enabled") == 0:
            conn.execute("DELETE FROM sso_grants WHERE route_id = ?", (route_id,))
            conn.execute("DELETE FROM sso_tickets WHERE route_id = ?", (route_id,))

        record_audit(
            conn,
            actor_user_id=int(auth.user["id"]),
            actor_username=str(auth.user["username"]),
            action="route.update",
            target=str(prev["fqdn"]),
            detail={"owner": str(user["username"]), **updates},
            ip_address=get_client_ip(request),
        )
        conn.commit()

    refreshed = get_route_with_domain(conn, route_id)
    assert refreshed is not None
    cnt = _sso_session_counts(conn, [route_id]).get(route_id, 0)
    return {"route": serialize_route(refreshed, sso_active_sessions=cnt)}


@router.post("/{route_id}/sso/revoke")
def revoke_route_sso_sessions(
    route_id: int,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    row = conn.execute(
        "SELECT id, fqdn FROM proxy_routes WHERE id = ? AND user_id = ?",
        (route_id, user["id"]),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Route not found")
    cur = conn.execute("DELETE FROM sso_grants WHERE route_id = ?", (route_id,))
    conn.execute("DELETE FROM sso_tickets WHERE route_id = ?", (route_id,))
    revoked = int(cur.rowcount or 0)
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="route.sso_revoke",
        target=str(row["fqdn"]),
        detail={"owner": str(user["username"]), "revoked": revoked},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"revoked": revoked}


@router.delete("/{route_id}")
def delete_route(
    route_id: int,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, bool]:
    row = conn.execute(
        "SELECT * FROM proxy_routes WHERE id = ? AND user_id = ?", (route_id, user["id"])
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Route not found")
    try:
        worker.call("nginx.delete_route", {"route_id": route_id}, timeout=20.0)
    except WorkerError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    conn.execute("DELETE FROM proxy_routes WHERE id = ?", (route_id,))
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="route.delete",
        target=str(row["fqdn"]),
        detail={"owner": str(user["username"])},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"deleted": True}


@router.post("/{route_id}/issue-cert")
async def issue_custom_cert(
    route_id: int,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    row = get_route_with_domain(conn, route_id)
    if row is None or int(row["user_id"]) != int(user["id"]):
        raise HTTPException(status_code=404, detail="Route not found")
    if row["kind"] != "custom":
        raise HTTPException(
            status_code=400,
            detail="Only custom domains use Certbot HTTP-01 certificates",
        )
    if not row["enabled"]:
        raise HTTPException(
            status_code=400,
            detail="Enable the route first so HTTP-01 challenge is reachable on port 80",
        )

    fqdn = str(row["fqdn"])
    owner_username = str(user["username"])
    email = settings.certbot_email

    # Ensure HTTP-01 server block is synced before certbot runs
    try:
        w_payload = route_to_worker_payload(row)
        await worker.acall(
            "nginx.sync_route",
            {"route": w_payload, "owner_username": owner_username},
            timeout=25.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    job_id = create_job(
        conn,
        action="nginx.issue_custom_cert",
        target_user_id=int(user["id"]),
        actor_user_id=int(auth.user["id"]),
    )
    conn.execute(
        "UPDATE proxy_routes SET cert_status = 'pending', updated_at = ? WHERE id = ?",
        (utc_now(), route_id),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="route.issue_cert",
        target=fqdn,
        detail={"job_id": job_id},
        ip_address=get_client_ip(request),
    )
    conn.commit()

    def _work() -> dict[str, Any]:
        return worker.call(
            "nginx.issue_custom_cert",
            {"fqdn": fqdn, "email": email},
            timeout=150.0,
        )

    def _on_success(c: sqlite3.Connection, res: dict[str, Any]) -> None:
        c.execute(
            """
            UPDATE proxy_routes
            SET cert_status = 'issued', tls_enabled = 1, cert_expires_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (res.get("expires_at") or "", utc_now(), route_id),
        )
        c.commit()
        updated = get_route_with_domain(c, route_id)
        if updated is not None:
            worker.call(
                "nginx.sync_route",
                {
                    "route": route_to_worker_payload(updated),
                    "owner_username": owner_username,
                },
                timeout=30.0,
            )

    def _on_error(c: sqlite3.Connection, _err: str) -> None:
        c.execute(
            "UPDATE proxy_routes SET cert_status = 'failed', updated_at = ? WHERE id = ?",
            (utc_now(), route_id),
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
