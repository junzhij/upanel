"""Machine telemetry dashboard API, Nginx SSO verifier for local Grafana, and Grafana data API."""

from __future__ import annotations

import datetime
import hmac
import json
import sqlite3
import time
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from web.app.db import get_app_setting, record_audit, set_app_setting
from web.app.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_db,
    get_worker,
    require_admin,
)
from web.app.security import generate_token
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(tags=["telemetry"])

_GRAFANA_SETTING_KEY = "grafana_config_json"
_DEFAULT_MORE_DATA_URL = "/grafana/d/upanel-host/host-telemetry"

_WINDOW_SEC = {
    "5m": 300,
    "15m": 900,
    "1h": 3600,
    "6h": 21600,
    "24h": 86400,
}

_GRAFANA_TARGET_MAP = {
    "cpu.total": "cpu_total",
    "cpu.user": "cpu_user",
    "cpu.system": "cpu_system",
    "cpu.iowait": "cpu_iowait",
    "memory.pct": "mem_pct",
    "memory.used_bytes": "mem_used",
    "memory.cache_bytes": "mem_cache",
    "network.rx_bps": "net_rx_bps",
    "network.tx_bps": "net_tx_bps",
    "load.1m": "load_1",
}


class GrafanaQueryTarget(BaseModel):
    target: str = ""
    refId: str = "A"
    type: str = "timeserie"


class GrafanaQueryRange(BaseModel):
    from_: str = Field(default="", alias="from")
    to: str = ""


class GrafanaQueryRequest(BaseModel):
    range: GrafanaQueryRange | None = None
    targets: list[GrafanaQueryTarget] = Field(default_factory=list)
    maxDataPoints: int = 240


def _load_grafana_config(conn: sqlite3.Connection) -> dict[str, Any]:
    raw = get_app_setting(conn, _GRAFANA_SETTING_KEY, "")
    cfg: dict[str, Any] = {}
    if raw:
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                cfg = loaded
        except json.JSONDecodeError:
            cfg = {}

    changed = False
    if not cfg.get("export_token"):
        cfg["export_token"] = "upgf_" + generate_token(24)
        changed = True
    if "export_enabled" not in cfg:
        cfg["export_enabled"] = True
        changed = True
    if not cfg.get("more_data_url"):
        cfg["more_data_url"] = _DEFAULT_MORE_DATA_URL
        changed = True

    if changed:
        set_app_setting(conn, _GRAFANA_SETTING_KEY, json.dumps(cfg, ensure_ascii=False))
        conn.commit()
    return cfg


def _parse_iso_ts(raw: str) -> float | None:
    if not raw:
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


# --- Nginx auth_request SSO Verifier for Local Grafana (/grafana/) ---


@router.get("/api/auth/nginx-verify")
def nginx_verify_session(auth: AuthContext = Depends(get_current_auth)) -> Response:
    gf_role = "Admin" if auth.is_admin else "Viewer"
    return Response(
        status_code=204,
        headers={
            "X-Upanel-User": str(auth.user["username"]),
            "X-Upanel-Grafana-Role": gf_role,
            "Cache-Control": "no-store",
        },
    )


# --- Native Dashboard Telemetry Endpoint ---


@router.get("/api/telemetry")
async def get_telemetry(
    window: str = Query("15m"),
    max_points: int = Query(180, ge=30, le=360),
    _auth: AuthContext = Depends(get_current_auth),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    win = window if window in _WINDOW_SEC else "15m"
    try:
        snap = await worker.acall(
            "metrics.snapshot",
            {"window": win, "max_points": max_points},
            timeout=10.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    gcfg = _load_grafana_config(conn)
    snap["source"] = snap.get("source") or "proc_ring"
    snap["more_data_url"] = str(gcfg.get("more_data_url") or _DEFAULT_MORE_DATA_URL)
    return snap


# --- Built-in Grafana / Prometheus External API ---


@router.get("/api/admin/grafana")
def get_admin_grafana_token(
    _auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    gcfg = _load_grafana_config(conn)
    return {
        "export_enabled": bool(gcfg.get("export_enabled", True)),
        "export_token": str(gcfg.get("export_token", "")),
        "more_data_url": str(gcfg.get("more_data_url") or _DEFAULT_MORE_DATA_URL),
    }


@router.post("/api/admin/grafana/rotate-token")
def rotate_grafana_export_token(
    request: Request,
    auth: AuthContext = Depends(require_admin),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    gcfg = _load_grafana_config(conn)
    gcfg["export_token"] = "upgf_" + generate_token(24)
    gcfg["export_enabled"] = True
    set_app_setting(conn, _GRAFANA_SETTING_KEY, json.dumps(gcfg, ensure_ascii=False))
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="grafana.token.rotate",
        target="telemetry",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {
        "export_enabled": True,
        "export_token": gcfg["export_token"],
        "more_data_url": str(gcfg.get("more_data_url") or _DEFAULT_MORE_DATA_URL),
    }


def _require_grafana_bearer(
    conn: sqlite3.Connection = Depends(get_db),
    authorization: str | None = Header(default=None),
    x_grafana_token: str | None = Header(default=None),
    token: str | None = Query(default=None),
) -> dict[str, Any]:
    gcfg = _load_grafana_config(conn)
    if not gcfg.get("export_enabled", True):
        raise HTTPException(status_code=403, detail="Grafana API export is disabled")
    expected = str(gcfg.get("export_token") or "")
    provided = ""
    if authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()
    elif x_grafana_token:
        provided = x_grafana_token.strip()
    elif token:
        provided = token.strip()
    if not expected or not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing Grafana API Bearer token")
    return gcfg


@router.get("/api/grafana")
@router.get("/api/grafana/")
def grafana_datasource_health(
    _gcfg: dict[str, Any] = Depends(_require_grafana_bearer),
) -> dict[str, Any]:
    return {
        "status": "ok",
        "datasource": "upanel-telemetry",
        "endpoints": ["metrics", "search", "query", "annotations"],
    }


@router.post("/api/grafana/search")
def grafana_datasource_search(
    _gcfg: dict[str, Any] = Depends(_require_grafana_bearer),
) -> list[str]:
    return list(_GRAFANA_TARGET_MAP.keys())


@router.post("/api/grafana/annotations")
def grafana_datasource_annotations(
    _gcfg: dict[str, Any] = Depends(_require_grafana_bearer),
) -> list[Any]:
    return []


@router.post("/api/grafana/query")
async def grafana_datasource_query(
    payload: GrafanaQueryRequest,
    _gcfg: dict[str, Any] = Depends(_require_grafana_bearer),
    worker: WorkerClient = Depends(get_worker),
) -> list[dict[str, Any]]:
    t_from = _parse_iso_ts(payload.range.from_) if payload.range else None
    t_to = _parse_iso_ts(payload.range.to) if payload.range else None
    span = (t_to - t_from) if (t_from and t_to and t_to > t_from) else 3600.0
    if span <= 300:
        win = "5m"
    elif span <= 900:
        win = "15m"
    elif span <= 3600:
        win = "1h"
    elif span <= 21600:
        win = "6h"
    else:
        win = "24h"

    cap = max(30, min(600, int(payload.maxDataPoints or 240)))
    try:
        snap = await worker.acall(
            "metrics.snapshot", {"window": win, "max_points": cap}, timeout=10.0
        )
    except WorkerError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    series = snap.get("series") or {}
    ts_list: list[float] = series.get("ts") or []

    results: list[dict[str, Any]] = []
    req_targets = [t.target for t in payload.targets if t.target] or ["cpu.total"]
    for tgt in req_targets:
        internal_key = _GRAFANA_TARGET_MAP.get(tgt)
        if not internal_key:
            results.append({"target": tgt, "datapoints": []})
            continue
        vals = series.get(internal_key) or []
        datapoints: list[list[float | int]] = []
        for ts_val, v in zip(ts_list, vals):
            if t_from is not None and ts_val < t_from:
                continue
            if t_to is not None and ts_val > t_to:
                continue
            datapoints.append([v, int(ts_val * 1000)])
        results.append({"target": tgt, "datapoints": datapoints})
    return results


@router.get("/api/grafana/metrics", response_class=PlainTextResponse)
async def grafana_prometheus_exposition(
    _gcfg: dict[str, Any] = Depends(_require_grafana_bearer),
    worker: WorkerClient = Depends(get_worker),
) -> PlainTextResponse:
    try:
        snap = await worker.acall(
            "metrics.snapshot", {"window": "5m", "max_points": 20}, timeout=10.0
        )
    except WorkerError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    cur = snap.get("current") or {}
    cpu = cur.get("cpu") or {}
    mem = cur.get("memory") or {}
    swp = cur.get("swap") or {}
    net = cur.get("network") or {}
    ld = cur.get("load") or {}
    disks = cur.get("disks") or {}

    lines = [
        "# HELP upanel_cpu_usage_percent Total non-idle CPU usage percentage.",
        "# TYPE upanel_cpu_usage_percent gauge",
        f"upanel_cpu_usage_percent {float(cpu.get('total') or 0):.2f}",
        "# HELP upanel_cpu_mode_percent CPU percentage split by mode.",
        "# TYPE upanel_cpu_mode_percent gauge",
        f'upanel_cpu_mode_percent{{mode="user"}} {float(cpu.get("user") or 0):.2f}',
        f'upanel_cpu_mode_percent{{mode="system"}} {float(cpu.get("system") or 0):.2f}',
        f'upanel_cpu_mode_percent{{mode="iowait"}} {float(cpu.get("iowait") or 0):.2f}',
        f'upanel_cpu_mode_percent{{mode="idle"}} {float(cpu.get("idle") or 0):.2f}',
        "# HELP upanel_load_average System load average.",
        "# TYPE upanel_load_average gauge",
        f'upanel_load_average{{period="1m"}} {float(ld.get("load_1") or 0):.2f}',
        f'upanel_load_average{{period="5m"}} {float(ld.get("load_5") or 0):.2f}',
        f'upanel_load_average{{period="15m"}} {float(ld.get("load_15") or 0):.2f}',
        "# HELP upanel_memory_bytes Host memory breakdown in bytes.",
        "# TYPE upanel_memory_bytes gauge",
        f'upanel_memory_bytes{{state="total"}} {int(mem.get("total") or 0)}',
        f'upanel_memory_bytes{{state="used"}} {int(mem.get("used") or 0)}',
        f'upanel_memory_bytes{{state="available"}} {int(mem.get("available") or 0)}',
        f'upanel_memory_bytes{{state="reclaimable"}} {int(mem.get("reclaimable") or 0)}',
        f'upanel_memory_bytes{{state="swap_total"}} {int(swp.get("total") or 0)}',
        f'upanel_memory_bytes{{state="swap_used"}} {int(swp.get("used") or 0)}',
        "# HELP upanel_network_bytes_per_second Aggregate physical NIC throughput in bytes/sec.",
        "# TYPE upanel_network_bytes_per_second gauge",
        f'upanel_network_bytes_per_second{{direction="rx"}} {float(net.get("rx_bps") or 0):.1f}',
        f'upanel_network_bytes_per_second{{direction="tx"}} {float(net.get("tx_bps") or 0):.1f}',
        "# HELP upanel_network_device_bytes_total Cumulative bytes per network interface.",
        "# TYPE upanel_network_device_bytes_total counter",
    ]
    for nic in cur.get("interfaces") or []:
        dev = str(nic.get("name") or "").replace('"', "")
        if not dev:
            continue
        lines.append(
            f'upanel_network_device_bytes_total{{device="{dev}",direction="rx"}} {int(nic.get("rx_bytes") or 0)}'
        )
        lines.append(
            f'upanel_network_device_bytes_total{{device="{dev}",direction="tx"}} {int(nic.get("tx_bytes") or 0)}'
        )

    lines.append("# HELP upanel_disk_bytes Filesystem capacity and usage in bytes.")
    lines.append("# TYPE upanel_disk_bytes gauge")
    for label in ("root", "data"):
        d = disks.get(label)
        if isinstance(d, dict):
            mnt = str(d.get("path") or label).replace('"', "")
            lines.append(f'upanel_disk_bytes{{mount="{mnt}",state="total"}} {int(d.get("total") or 0)}')
            lines.append(f'upanel_disk_bytes{{mount="{mnt}",state="used"}} {int(d.get("used") or 0)}')
            lines.append(f'upanel_disk_bytes{{mount="{mnt}",state="free"}} {int(d.get("free") or 0)}')

    return PlainTextResponse(
        "\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
