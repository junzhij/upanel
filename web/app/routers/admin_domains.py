"""Pre-configured base domains, Cloudflare Origin Certs, and reserved labels."""

from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from shared.validators import (
    ValidationError,
    validate_domain,
    validate_pem_bundle,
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
    require_admin,
)
from web.app.services import get_route_with_domain, route_to_worker_payload
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(tags=["domains"])


class CreateDomainRequest(BaseModel):
    domain: str
    enabled: bool = True


class UpdateDomainRequest(BaseModel):
    enabled: bool | None = None
    tls_mode: str | None = None


class UploadCertRequest(BaseModel):
    cert_pem: str
    key_pem: str


class ReservedLabelRequest(BaseModel):
    label: str


def _serialize_domain(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "domain": row["domain"],
        "tls_mode": row["tls_mode"],
        "has_cert": bool(row["cert_path"] and row["key_path"]),
        "cert_expires_at": row["cert_expires_at"],
        "enabled": bool(row["enabled"]),
        "created_at": row["created_at"],
    }


def _resync_domain_routes(
    conn: sqlite3.Connection,
    settings: Settings,
    worker: WorkerClient,
    domain_id: int,
    domain_name: str,
) -> list[str]:
    warnings: list[str] = []
    rows = conn.execute(
        "SELECT id FROM proxy_routes WHERE base_domain_id = ?", (domain_id,)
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
            warnings.append(f"{full['fqdn']}: {exc}")

    if settings.base_domain == domain_name or settings.portal_fqdn.endswith("." + domain_name):
        dom_row = conn.execute(
            "SELECT tls_mode FROM base_domains WHERE id = ?", (domain_id,)
        ).fetchone()
        use_base = domain_name if (dom_row and dom_row["tls_mode"] == "cf_origin") else None
        try:
            worker.call(
                "nginx.sync_portal",
                {"portal_fqdn": settings.portal_fqdn, "base_domain": use_base},
            )
        except WorkerError as exc:
            warnings.append(f"portal: {exc}")
    return warnings


@router.get("/api/domains")
def list_domains(
    auth: AuthContext = Depends(get_current_auth),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    if auth.is_admin:
        rows = conn.execute("SELECT * FROM base_domains ORDER BY domain ASC").fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM base_domains WHERE enabled = 1 ORDER BY domain ASC"
        ).fetchall()
    return {"domains": [_serialize_domain(r) for r in rows]}


@router.post("/api/admin/domains")
def create_domain(
    payload: CreateDomainRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    try:
        dom = validate_domain(payload.domain)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    dup = conn.execute("SELECT id FROM base_domains WHERE domain = ?", (dom,)).fetchone()
    if dup:
        raise HTTPException(status_code=409, detail="Domain already exists")
    cur = conn.execute(
        """
        INSERT INTO base_domains (domain, tls_mode, enabled, created_at)
        VALUES (?, 'http_only', ?, ?)
        """,
        (dom, 1 if payload.enabled else 0, utc_now()),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="domain.create",
        target=dom,
        ip_address=get_client_ip(request),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM base_domains WHERE id = ?", (cur.lastrowid,)).fetchone()
    return {"domain": _serialize_domain(row)}


@router.patch("/api/admin/domains/{domain_id}")
def update_domain(
    domain_id: int,
    payload: UpdateDomainRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM base_domains WHERE id = ?", (domain_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Domain not found")

    enabled = int(payload.enabled) if payload.enabled is not None else int(row["enabled"])
    tls_mode = row["tls_mode"]
    if payload.tls_mode is not None:
        if payload.tls_mode not in ("cf_origin", "http_only"):
            raise HTTPException(status_code=400, detail="Invalid tls_mode")
        if payload.tls_mode == "cf_origin" and not (row["cert_path"] and row["key_path"]):
            raise HTTPException(
                status_code=400,
                detail="Upload an origin certificate before enabling cf_origin TLS",
            )
        tls_mode = payload.tls_mode

    conn.execute(
        "UPDATE base_domains SET enabled = ?, tls_mode = ? WHERE id = ?",
        (enabled, tls_mode, domain_id),
    )
    conn.execute(
        """
        UPDATE proxy_routes
        SET cert_status = ?
        WHERE base_domain_id = ?
        """,
        ("inherited" if tls_mode == "cf_origin" else "none", domain_id),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="domain.update",
        target=str(row["domain"]),
        detail={"enabled": bool(enabled), "tls_mode": tls_mode},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    warnings = _resync_domain_routes(conn, settings, worker, domain_id, str(row["domain"]))
    refreshed = conn.execute("SELECT * FROM base_domains WHERE id = ?", (domain_id,)).fetchone()
    return {"domain": _serialize_domain(refreshed), "warnings": warnings}


@router.delete("/api/admin/domains/{domain_id}")
def delete_domain(
    domain_id: int,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, bool]:
    row = conn.execute("SELECT * FROM base_domains WHERE id = ?", (domain_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    in_use = conn.execute(
        "SELECT COUNT(*) AS c FROM proxy_routes WHERE base_domain_id = ?", (domain_id,)
    ).fetchone()["c"]
    if in_use > 0:
        raise HTTPException(
            status_code=409,
            detail=f"Domain still has {in_use} active route(s); remove them first",
        )
    conn.execute("DELETE FROM base_domains WHERE id = ?", (domain_id,))
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="domain.delete",
        target=str(row["domain"]),
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"deleted": True}


@router.post("/api/admin/domains/{domain_id}/cert")
def upload_origin_cert(
    domain_id: int,
    payload: UploadCertRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM base_domains WHERE id = ?", (domain_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    try:
        cert_pem, key_pem = validate_pem_bundle(payload.cert_pem, payload.key_pem)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "nginx.write_cert",
            {"domain": str(row["domain"]), "cert_pem": cert_pem, "key_pem": key_pem},
            timeout=20.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn.execute(
        """
        UPDATE base_domains
        SET tls_mode = 'cf_origin', cert_path = ?, key_path = ?, cert_expires_at = ?
        WHERE id = ?
        """,
        (res["cert_path"], res["key_path"], res.get("expires_at") or "", domain_id),
    )
    conn.execute(
        """
        UPDATE proxy_routes
        SET cert_status = 'inherited', cert_expires_at = ?
        WHERE base_domain_id = ?
        """,
        (res.get("expires_at") or "", domain_id),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="domain.upload_cert",
        target=str(row["domain"]),
        detail={"expires_at": res.get("expires_at") or ""},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    warnings = _resync_domain_routes(conn, settings, worker, domain_id, str(row["domain"]))
    refreshed = conn.execute("SELECT * FROM base_domains WHERE id = ?", (domain_id,)).fetchone()
    return {"domain": _serialize_domain(refreshed), "warnings": warnings}


@router.get("/api/admin/reserved-labels")
def list_reserved_labels(
    _auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, list[str]]:
    rows = conn.execute("SELECT label FROM reserved_labels ORDER BY label ASC").fetchall()
    return {"labels": [str(r["label"]) for r in rows]}


@router.post("/api/admin/reserved-labels")
def add_reserved_label(
    payload: ReservedLabelRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, str]:
    try:
        label = validate_subdomain_label(payload.label)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    conn.execute("INSERT OR IGNORE INTO reserved_labels (label) VALUES (?)", (label,))
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="reserved_label.add",
        target=label,
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"label": label}


@router.delete("/api/admin/reserved-labels/{label}")
def remove_reserved_label(
    label: str,
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, bool]:
    cleaned = label.strip().lower()
    if cleaned in ("portal", "admin", "www", "api"):
        raise HTTPException(status_code=400, detail="Core reserved label cannot be removed")
    conn.execute("DELETE FROM reserved_labels WHERE label = ?", (cleaned,))
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="reserved_label.remove",
        target=cleaned,
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"deleted": True}
