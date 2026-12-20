"""Per-user Docker-network-native database instances and in-DB management API."""

from __future__ import annotations

import asyncio
import secrets
import sqlite3
import string
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from shared.validators import (
    ALLOWED_DB_STATUSES,
    DB_DEFAULT_ADMIN_USERS,
    DB_DEFAULT_PORTS,
    DB_DEFAULT_TAGS,
    DB_ENGINE_PRESETS,
    ValidationError,
    build_db_image_ref,
    validate_db_charset,
    validate_db_collation,
    validate_db_engine,
    validate_db_hostname,
    validate_db_instance_op,
    validate_db_mysql_host,
    validate_db_name,
    validate_db_network,
    validate_db_password,
    validate_db_privileges,
    validate_db_restart_policy,
    validate_db_tag,
    validate_db_username,
    validate_display_name,
    validate_port,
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
from web.app.services import create_job, run_job_async
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(prefix="/api/users/{target}/databases", tags=["databases"])

_PW_ALPHABET = string.ascii_letters + string.digits


class CreateDbInstanceRequest(BaseModel):
    engine: str
    tag: str = ""
    docker_network: str
    hostname: str
    name: str = ""
    initial_db: str = ""
    admin_password: str = ""
    expose_host_port: bool = False
    host_port: int | None = None
    restart_policy: str = "unless-stopped"


class DbInstanceActionRequest(BaseModel):
    op: str


class CreateDatabaseRequest(BaseModel):
    database: str
    charset: str = "utf8mb4"
    collation: str = "utf8mb4_unicode_ci"


class CreateDbUserRequest(BaseModel):
    db_user: str
    db_password: str
    host: str = "%"
    auth_db: str = "admin"
    database: str = ""
    privileges: list[str] | str = "read_write"


class GrantDbUserRequest(BaseModel):
    db_user: str
    host: str = "%"
    auth_db: str = "admin"
    database: str
    privileges: list[str] | str
    op: str = "grant"


class ResetDbPasswordRequest(BaseModel):
    db_user: str
    host: str = "%"
    auth_db: str = "admin"
    new_password: str


def _ensure_not_suspended(user: sqlite3.Row) -> None:
    if user["status"] == "suspended":
        raise HTTPException(status_code=400, detail="当前账号已冻结，无法操作数据库资源")


def _generate_admin_password(length: int = 20) -> str:
    return "".join(secrets.choice(_PW_ALPHABET) for _ in range(length))


def _container_ref(row: sqlite3.Row) -> str:
    cid = str(row["container_id"] or "").strip()
    return cid if cid else str(row["container_name"])


def _get_instance_or_404(
    conn: sqlite3.Connection, user: sqlite3.Row, instance_id: int
) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM db_instances WHERE id = ? AND user_id = ?",
        (instance_id, user["id"]),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="找不到该数据库实例")
    return row


def _has_active_create_job(conn: sqlite3.Connection, user_id: int) -> bool:
    row = conn.execute(
        """
        SELECT id FROM jobs
        WHERE target_user_id = ? AND action = 'db.instance.create'
          AND status IN ('queued', 'running')
        LIMIT 1
        """,
        (user_id,),
    ).fetchone()
    return row is not None


def _serialize_instance(
    row: sqlite3.Row,
    *,
    network_ip: str = "",
    status_override: str | None = None,
) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "user_id": int(row["user_id"]),
        "name": str(row["name"]),
        "container_name": str(row["container_name"]),
        "container_id": str(row["container_id"] or ""),
        "engine": str(row["engine"]),
        "tag": str(row["tag"]),
        "image": str(row["image"]),
        "docker_network": str(row["docker_network"]),
        "hostname": str(row["hostname"]),
        "container_port": int(row["container_port"]),
        "host_port": int(row["host_port"]) if row["host_port"] is not None else None,
        "bind_ip": str(row["bind_ip"] or "127.0.0.1"),
        "data_subdir": str(row["data_subdir"]),
        "data_path": str(row["data_path"] or ""),
        "admin_user": str(row["admin_user"]),
        "initial_db": str(row["initial_db"] or ""),
        "status": status_override if status_override is not None else str(row["status"]),
        "network_ip": network_ip,
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
    }


def _used_user_ports(conn: sqlite3.Connection, user_id: int) -> set[int]:
    used = {
        int(r["host_port"])
        for r in conn.execute(
            "SELECT host_port FROM db_instances WHERE user_id = ? AND host_port IS NOT NULL",
            (user_id,),
        ).fetchall()
    }
    used |= {
        int(r["port"])
        for r in conn.execute(
            "SELECT port FROM node_apps WHERE user_id = ? AND port IS NOT NULL",
            (user_id,),
        ).fetchall()
    }
    used |= {
        int(r["target_port"])
        for r in conn.execute(
            "SELECT target_port FROM proxy_routes WHERE user_id = ?",
            (user_id,),
        ).fetchall()
    }
    return used


def _suggest_next_port(conn: sqlite3.Connection, user: sqlite3.Row) -> int | None:
    ps, pe = user["port_start"], user["port_end"]
    if ps is None or pe is None:
        return None
    used = _used_user_ports(conn, int(user["id"]))
    for cand in range(int(ps), int(pe) + 1):
        if cand not in used:
            return cand
    return None


def _validate_db_host_port(
    conn: sqlite3.Connection, user: sqlite3.Row, port: int
) -> int:
    try:
        p = validate_port(port, low=1024, high=65535)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ps, pe = user["port_start"], user["port_end"]
    if ps is None or pe is None:
        raise HTTPException(
            status_code=400, detail="当前账号尚未分配端口范围，请先联系管理员分配端口"
        )
    if not (int(ps) <= p <= int(pe)):
        raise HTTPException(
            status_code=400, detail=f"端口 {p} 超出当前账号专属端口范围 ({ps}–{pe})"
        )

    uid = int(user["id"])
    db_dup = conn.execute(
        "SELECT name FROM db_instances WHERE user_id = ? AND host_port = ? LIMIT 1",
        (uid, p),
    ).fetchone()
    if db_dup:
        raise HTTPException(
            status_code=409, detail=f"端口 {p} 已被数据库实例 '{db_dup['name']}' 占用"
        )
    node_dup = conn.execute(
        "SELECT name FROM node_apps WHERE user_id = ? AND port = ? LIMIT 1",
        (uid, p),
    ).fetchone()
    if node_dup:
        raise HTTPException(
            status_code=409, detail=f"端口 {p} 已被托管应用 '{node_dup['name']}' 占用"
        )
    route_dup = conn.execute(
        "SELECT fqdn FROM proxy_routes WHERE user_id = ? AND target_port = ? LIMIT 1",
        (uid, p),
    ).fetchone()
    if route_dup:
        raise HTTPException(
            status_code=409, detail=f"端口 {p} 已被反向代理路由 '{route_dup['fqdn']}' 占用"
        )
    return p


def _build_catalog() -> dict[str, Any]:
    return {
        engine: {
            "engine": engine,
            "default_tag": DB_DEFAULT_TAGS[engine],
            "presets": list(DB_ENGINE_PRESETS[engine]),
            "default_port": DB_DEFAULT_PORTS[engine],
            "default_admin_user": DB_DEFAULT_ADMIN_USERS[engine],
        }
        for engine in ("mysql", "postgres", "mongo")
    }


def _extract_network_ip(entry: Any, docker_network: str) -> str:
    if not isinstance(entry, dict):
        return ""
    direct = entry.get("network_ip")
    if isinstance(direct, str) and direct:
        return direct
    nets = entry.get("networks")
    if isinstance(nets, dict):
        net_obj = nets.get(docker_network)
        if isinstance(net_obj, dict):
            return str(net_obj.get("ipv4") or net_obj.get("IPAddress") or "")
    elif isinstance(nets, list):
        for n in nets:
            if isinstance(n, dict) and n.get("name") == docker_network:
                return str(n.get("ipv4") or n.get("IPAddress") or "")
    return ""


def _build_uris_and_cli(
    *,
    engine: str,
    admin_user: str,
    admin_password: str,
    host: str,
    port: int,
    initial_db: str,
) -> tuple[str, str]:
    u_enc = quote(admin_user, safe="")
    p_enc = quote(admin_password, safe="")
    if engine == "mysql":
        db_suffix = f"/{initial_db}" if initial_db else ""
        uri = f"mysql://{u_enc}:{p_enc}@{host}:{port}{db_suffix}"
        cli = f"mysql -h {host} -P {port} -u {admin_user} -p"
        return uri, cli
    if engine == "postgres":
        db_name = initial_db or "postgres"
        uri = f"postgresql://{u_enc}:{p_enc}@{host}:{port}/{db_name}"
        cli = f"psql -h {host} -p {port} -U {admin_user} -d {db_name}"
        return uri, cli
    db_path = initial_db if initial_db else ""
    uri = f"mongodb://{u_enc}:{p_enc}@{host}:{port}/{db_path}?authSource=admin"
    cli = f"mongosh 'mongodb://{u_enc}@{host}:{port}/{db_path}?authSource=admin'"
    return uri, cli


@router.get("")
async def list_db_instances(
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    uname = str(user["username"])
    user_id = int(user["id"])

    try:
        docker_status = await worker.acall(
            "docker.status", {"username": uname}, timeout=15.0
        )
        if not isinstance(docker_status, dict):
            docker_status = {"username": uname, "status": str(user["docker_status"])}
    except WorkerError as exc:
        docker_status = {
            "username": uname,
            "status": str(user["docker_status"]),
            "error": str(exc),
        }

    docker_ready = docker_status.get("status") == "ready"
    networks: list[dict[str, Any]] = []
    if docker_ready:
        try:
            net_res = await worker.acall(
                "docker.networks.list", {"username": uname}, timeout=20.0
            )
            if isinstance(net_res, dict):
                networks = list(net_res.get("networks") or [])
        except WorkerError:
            networks = []

    if not _has_active_create_job(conn, user_id):
        conn.execute(
            """
            UPDATE db_instances
            SET status = 'error', updated_at = ?
            WHERE user_id = ? AND status = 'creating'
            """,
            (utc_now(), user_id),
        )
        conn.commit()

    rows = conn.execute(
        "SELECT * FROM db_instances WHERE user_id = ? ORDER BY id DESC",
        (user_id,),
    ).fetchall()

    suspended = user["status"] == "suspended"
    if not docker_ready or suspended:
        stale_ids = [
            int(r["id"]) for r in rows if r["status"] in ("running", "starting")
        ]
        if stale_ids:
            now = utc_now()
            conn.executemany(
                "UPDATE db_instances SET status = 'stopped', updated_at = ? WHERE id = ?",
                [(now, iid) for iid in stale_ids],
            )
            conn.commit()
            rows = conn.execute(
                "SELECT * FROM db_instances WHERE user_id = ? ORDER BY id DESC",
                (user_id,),
            ).fetchall()
        instances = [
            _serialize_instance(
                r,
                status_override=(
                    "stopped" if r["status"] in ("running", "starting") else None
                ),
            )
            for r in rows
        ]
    else:
        query_targets = [
            _container_ref(r)
            for r in rows
            if r["status"] != "creating" and not (r["status"] == "error" and not r["container_id"])
        ]
        batch_map: dict[str, Any] = {}
        if query_targets:
            try:
                batch_res = await worker.acall(
                    "db.instances.status_batch",
                    {"username": uname, "containers": query_targets},
                    timeout=20.0,
                )
                if isinstance(batch_res, dict):
                    if isinstance(batch_res.get("statuses"), dict):
                        batch_map = batch_res["statuses"]
                    elif isinstance(batch_res.get("instances"), dict):
                        batch_map = batch_res["instances"]
                    else:
                        batch_map = batch_res
            except WorkerError:
                batch_map = {}

        now = utc_now()
        dirty = False
        instances = []
        for r in rows:
            st = str(r["status"])
            net_ip = ""
            if st != "creating" and not (st == "error" and not r["container_id"]):
                info = (
                    batch_map.get(str(r["container_id"]))
                    or batch_map.get(str(r["container_name"]))
                    or {}
                )
                if isinstance(info, dict) and info:
                    net_ip = _extract_network_ip(info, str(r["docker_network"]))
                    live_st = str(info.get("status") or info.get("state") or "").lower()
                    live_cid = str(info.get("id") or info.get("container_id") or "")
                    if (
                        live_st in ALLOWED_DB_STATUSES
                        and live_st != st
                        and not (st == "error" and live_st == "missing")
                    ):
                        st = live_st
                        conn.execute(
                            "UPDATE db_instances SET status = ?, updated_at = ? WHERE id = ?",
                            (st, now, r["id"]),
                        )
                        dirty = True
                    if live_cid and not r["container_id"]:
                        conn.execute(
                            "UPDATE db_instances SET container_id = ?, updated_at = ? WHERE id = ?",
                            (live_cid, now, r["id"]),
                        )
                        dirty = True
            instances.append(
                _serialize_instance(r, network_ip=net_ip, status_override=st)
            )
        if dirty:
            conn.commit()

    return {
        "docker_status": docker_status,
        "networks": networks,
        "catalog": _build_catalog(),
        "port_start": user["port_start"],
        "port_end": user["port_end"],
        "suggested_port": _suggest_next_port(conn, user),
        "instances": instances,
    }


@router.post("")
async def create_db_instance(
    payload: CreateDbInstanceRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        engine = validate_db_engine(payload.engine)
        tag = validate_db_tag(payload.tag, engine=engine)
        image = build_db_image_ref(engine, tag)
        docker_network = validate_db_network(payload.docker_network)
        hostname = validate_db_hostname(payload.hostname)
        restart_policy = validate_db_restart_policy(payload.restart_policy)
        initial_db = validate_db_name(payload.initial_db, engine=engine, required=False)
        if payload.admin_password:
            admin_password = validate_db_password(payload.admin_password)
        else:
            admin_password = _generate_admin_password()
        display_name = validate_display_name(payload.name) or hostname
        if len(display_name) > 64:
            raise ValidationError("实例名称不能超过 64 个字符")
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    user_id = int(user["id"])
    username = str(user["username"])

    dup_host = conn.execute(
        """
        SELECT id FROM db_instances
        WHERE user_id = ? AND docker_network = ? AND hostname = ?
        LIMIT 1
        """,
        (user_id, docker_network, hostname),
    ).fetchone()
    if dup_host:
        raise HTTPException(
            status_code=409,
            detail=f"Docker 网络 '{docker_network}' 中已存在主机名 '{hostname}'",
        )

    host_port: int | None = None
    if payload.host_port is not None:
        host_port = _validate_db_host_port(conn, user, payload.host_port)
    elif payload.expose_host_port:
        if user["port_start"] is None or user["port_end"] is None:
            raise HTTPException(
                status_code=400,
                detail="当前账号尚未分配端口范围，请先联系管理员分配端口",
            )
        host_port = _suggest_next_port(conn, user)
        if host_port is None:
            raise HTTPException(status_code=409, detail="当前端口范围内无可用空闲端口")

    suffix = secrets.token_hex(3)
    container_name = f"upanel-db-{engine}-{hostname[:24]}-{suffix}"
    data_subdir = f"{engine}-{hostname[:24]}-{secrets.token_hex(3)}"
    container_port = DB_DEFAULT_PORTS[engine]
    admin_user = DB_DEFAULT_ADMIN_USERS[engine]
    bind_ip = "127.0.0.1"
    now = utc_now()

    try:
        cur = conn.execute(
            """
            INSERT INTO db_instances
                (user_id, name, container_name, container_id, engine, tag, image,
                 docker_network, hostname, container_port, host_port, bind_ip,
                 data_subdir, data_path, admin_user, admin_password, initial_db,
                 status, created_at, updated_at)
            VALUES (?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, 'creating', ?, ?)
            """,
            (
                user_id,
                display_name,
                container_name,
                engine,
                tag,
                image,
                docker_network,
                hostname,
                container_port,
                host_port,
                bind_ip,
                data_subdir,
                admin_user,
                admin_password,
                initial_db,
                now,
                now,
            ),
        )
        instance_id = int(cur.lastrowid)
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        raise HTTPException(status_code=409, detail="数据库实例主机名、容器名或端口冲突") from exc

    job_id = create_job(
        conn,
        action="db.instance.create",
        target_user_id=user_id,
        actor_user_id=int(auth.user["id"]),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="db.instance.create",
        target=f"{username}:{docker_network}/{hostname}",
        detail={
            "engine": engine,
            "tag": tag,
            "image": image,
            "docker_network": docker_network,
            "hostname": hostname,
            "host_port": host_port,
            "job_id": job_id,
        },
        ip_address=get_client_ip(request),
    )
    conn.commit()
    created_row = conn.execute(
        "SELECT * FROM db_instances WHERE id = ?", (instance_id,)
    ).fetchone()
    assert created_row is not None

    worker_params = {
        "username": username,
        "engine": engine,
        "tag": tag,
        "image": image,
        "docker_network": docker_network,
        "hostname": hostname,
        "container_name": container_name,
        "data_subdir": data_subdir,
        "admin_user": admin_user,
        "admin_password": admin_password,
        "initial_db": initial_db,
        "host_port": host_port,
        "bind_ip": bind_ip,
        "restart_policy": restart_policy,
    }

    def _work() -> dict[str, Any]:
        return worker.call("db.instances.create", worker_params, timeout=300.0)

    def _on_success(c: sqlite3.Connection, res: dict[str, Any]) -> None:
        st = str(res.get("status") or "running")
        if st not in ALLOWED_DB_STATUSES:
            st = "running"
        c.execute(
            """
            UPDATE db_instances
            SET container_id = ?, data_path = ?, status = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                str(res.get("container_id") or ""),
                str(res.get("data_path") or ""),
                st,
                utc_now(),
                instance_id,
            ),
        )

    def _on_error(c: sqlite3.Connection, _err: str) -> None:
        c.execute("DELETE FROM db_instances WHERE id = ?", (instance_id,))

    asyncio.create_task(
        run_job_async(
            settings.db_path,
            job_id,
            _work,
            on_success=_on_success,
            on_error=_on_error,
        )
    )
    return {
        "job_id": job_id,
        "status": "queued",
        "instance": _serialize_instance(created_row),
    }


@router.post("/{instance_id}/action")
async def action_db_instance(
    instance_id: int,
    payload: DbInstanceActionRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    row = _get_instance_or_404(conn, user, instance_id)
    try:
        op = validate_db_instance_op(payload.op)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if op in ("start", "restart"):
        _ensure_not_suspended(user)

    if row["status"] == "creating" and _has_active_create_job(conn, int(user["id"])):
        raise HTTPException(status_code=409, detail="实例正在创建中，请稍后再试")

    uname = str(user["username"])
    try:
        res = await worker.acall(
            "db.instances.action",
            {"username": uname, "container": _container_ref(row), "op": op},
            timeout=65.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    new_status = ""
    net_ip = ""
    if isinstance(res, dict):
        cand = str(res.get("status") or "").lower()
        if cand in ALLOWED_DB_STATUSES:
            new_status = cand
        net_ip = _extract_network_ip(res, str(row["docker_network"]))
    if not new_status:
        new_status = "stopped" if op == "stop" else "running"

    conn.execute(
        "UPDATE db_instances SET status = ?, updated_at = ? WHERE id = ?",
        (new_status, utc_now(), instance_id),
    )
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action=f"db.instance.{op}",
        target=f"{uname}:{row['docker_network']}/{row['hostname']}",
        detail={"instance_id": instance_id},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    updated = _get_instance_or_404(conn, user, instance_id)
    return {"instance": _serialize_instance(updated, network_ip=net_ip)}


@router.delete("/{instance_id}")
async def delete_db_instance(
    instance_id: int,
    request: Request,
    delete_data: bool = Query(False),
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    row = _get_instance_or_404(conn, user, instance_id)
    user_id = int(user["id"])
    if row["status"] == "creating" and _has_active_create_job(conn, user_id):
        raise HTTPException(
            status_code=409,
            detail="实例正在创建中，请等待创建任务完成后再删除",
        )

    uname = str(user["username"])
    try:
        await worker.acall(
            "db.instances.delete",
            {
                "username": uname,
                "container": _container_ref(row),
                "data_subdir": str(row["data_subdir"]),
                "delete_data": bool(delete_data),
            },
            timeout=65.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn.execute("DELETE FROM db_instances WHERE id = ?", (instance_id,))
    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="db.instance.delete",
        target=f"{uname}:{row['docker_network']}/{row['hostname']}",
        detail={
            "instance_id": instance_id,
            "engine": str(row["engine"]),
            "delete_data": bool(delete_data),
        },
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"deleted": True, "delete_data": bool(delete_data)}


@router.get("/{instance_id}/logs")
async def get_db_instance_logs(
    instance_id: int,
    tail: int = Query(200, ge=10, le=2000),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    row = _get_instance_or_404(conn, user, instance_id)
    uname = str(user["username"])
    cref = _container_ref(row)
    try:
        res = await worker.acall(
            "db.instances.logs",
            {"username": uname, "container": cref, "tail": tail},
            timeout=25.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if isinstance(res, dict):
        return {
            "container": str(res.get("container") or cref),
            "tail": int(res.get("tail") or tail),
            "logs": str(res.get("logs") or ""),
        }
    return {"container": cref, "tail": tail, "logs": ""}


@router.get("/{instance_id}/connection")
async def get_db_instance_connection(
    instance_id: int,
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    row = _get_instance_or_404(conn, user, instance_id)
    uname = str(user["username"])
    container_ip = ""
    try:
        insp = await worker.acall(
            "db.instances.inspect",
            {"username": uname, "container": _container_ref(row)},
            timeout=15.0,
        )
        container_ip = _extract_network_ip(insp, str(row["docker_network"]))
    except WorkerError:
        container_ip = ""

    engine = str(row["engine"])
    admin_user = str(row["admin_user"])
    admin_password = str(row["admin_password"])
    hostname = str(row["hostname"])
    container_port = int(row["container_port"])
    initial_db = str(row["initial_db"] or "")
    docker_network = str(row["docker_network"])

    int_uri, int_cli = _build_uris_and_cli(
        engine=engine,
        admin_user=admin_user,
        admin_password=admin_password,
        host=hostname,
        port=container_port,
        initial_db=initial_db,
    )
    internal = {
        "host": hostname,
        "container_ip": container_ip,
        "port": container_port,
        "network": docker_network,
        "uri": int_uri,
        "cli": int_cli,
    }

    external: dict[str, Any] | None = None
    if row["host_port"] is not None:
        ext_port = int(row["host_port"])
        ext_uri, ext_cli = _build_uris_and_cli(
            engine=engine,
            admin_user=admin_user,
            admin_password=admin_password,
            host="127.0.0.1",
            port=ext_port,
            initial_db=initial_db,
        )
        external = {
            "host": "127.0.0.1",
            "port": ext_port,
            "uri": ext_uri,
            "cli": ext_cli,
            "ssh_tunnel": f"ssh -N -L {ext_port}:127.0.0.1:{ext_port} {uname}@<server>",
        }

    return {
        "instance_id": int(row["id"]),
        "engine": engine,
        "image": str(row["image"]),
        "admin_user": admin_user,
        "admin_password": admin_password,
        "internal": internal,
        "external": external,
    }


@router.get("/{instance_id}/dbs")
async def list_in_db_databases(
    instance_id: int,
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    row = _get_instance_or_404(conn, user, instance_id)
    try:
        res = await worker.acall(
            "db.databases.list",
            {
                "username": str(user["username"]),
                "container": _container_ref(row),
                "engine": str(row["engine"]),
                "admin_user": str(row["admin_user"]),
                "admin_password": str(row["admin_password"]),
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    dbs = list(res.get("databases") or []) if isinstance(res, dict) else []
    return {"databases": dbs}


@router.post("/{instance_id}/dbs")
async def create_in_db_database(
    instance_id: int,
    payload: CreateDatabaseRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_instance_or_404(conn, user, instance_id)
    engine = str(row["engine"])
    try:
        database = validate_db_name(payload.database, engine=engine)
        charset = validate_db_charset(payload.charset)
        collation = validate_db_collation(payload.collation)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    uname = str(user["username"])
    try:
        await worker.acall(
            "db.databases.create",
            {
                "username": uname,
                "container": _container_ref(row),
                "engine": engine,
                "admin_user": str(row["admin_user"]),
                "admin_password": str(row["admin_password"]),
                "database": database,
                "charset": charset,
                "collation": collation,
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="db.database.create",
        target=f"{uname}:{row['hostname']}/{database}",
        detail={"instance_id": instance_id, "engine": engine},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"ok": True, "database": database}


@router.delete("/{instance_id}/dbs/{db_name}")
async def delete_in_db_database(
    instance_id: int,
    db_name: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_instance_or_404(conn, user, instance_id)
    engine = str(row["engine"])
    try:
        database = validate_db_name(db_name, engine=engine)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    uname = str(user["username"])
    try:
        await worker.acall(
            "db.databases.delete",
            {
                "username": uname,
                "container": _container_ref(row),
                "engine": engine,
                "admin_user": str(row["admin_user"]),
                "admin_password": str(row["admin_password"]),
                "database": database,
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="db.database.delete",
        target=f"{uname}:{row['hostname']}/{database}",
        detail={"instance_id": instance_id, "engine": engine},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"deleted": True, "database": database}


@router.get("/{instance_id}/users")
async def list_in_db_users(
    instance_id: int,
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    row = _get_instance_or_404(conn, user, instance_id)
    try:
        res = await worker.acall(
            "db.users.list",
            {
                "username": str(user["username"]),
                "container": _container_ref(row),
                "engine": str(row["engine"]),
                "admin_user": str(row["admin_user"]),
                "admin_password": str(row["admin_password"]),
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    users = list(res.get("users") or []) if isinstance(res, dict) else []
    return {"users": users}


@router.post("/{instance_id}/users")
async def create_in_db_user(
    instance_id: int,
    payload: CreateDbUserRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_instance_or_404(conn, user, instance_id)
    engine = str(row["engine"])
    try:
        db_user = validate_db_username(payload.db_user, engine=engine, allow_admin=False)
        db_password = validate_db_password(payload.db_password)
        host = validate_db_mysql_host(payload.host) if engine == "mysql" else "%"
        auth_db = (
            validate_db_name(payload.auth_db or "admin", engine=engine, allow_reserved=True)
            if engine == "mongo"
            else "admin"
        )
        database = validate_db_name(
            payload.database, engine=engine, allow_wildcard=True, required=False
        )
        privileges = validate_db_privileges(payload.privileges, engine=engine)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    uname = str(user["username"])
    try:
        await worker.acall(
            "db.users.create",
            {
                "username": uname,
                "container": _container_ref(row),
                "engine": engine,
                "admin_user": str(row["admin_user"]),
                "admin_password": str(row["admin_password"]),
                "db_user": db_user,
                "db_password": db_password,
                "host": host,
                "auth_db": auth_db,
                "database": database,
                "privileges": privileges,
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="db.user.create",
        target=f"{uname}:{row['hostname']}/{db_user}",
        detail={
            "instance_id": instance_id,
            "engine": engine,
            "host": host,
            "auth_db": auth_db,
            "database": database,
        },
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"ok": True, "db_user": db_user}


@router.delete("/{instance_id}/users/{db_user}")
async def delete_in_db_user(
    instance_id: int,
    db_user: str,
    request: Request,
    host: str = Query("%"),
    auth_db: str = Query("admin"),
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_instance_or_404(conn, user, instance_id)
    engine = str(row["engine"])
    try:
        clean_user = validate_db_username(db_user, engine=engine, allow_admin=False)
        clean_host = validate_db_mysql_host(host) if engine == "mysql" else "%"
        clean_auth_db = (
            validate_db_name(auth_db or "admin", engine=engine, allow_reserved=True)
            if engine == "mongo"
            else "admin"
        )
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    uname = str(user["username"])
    try:
        await worker.acall(
            "db.users.delete",
            {
                "username": uname,
                "container": _container_ref(row),
                "engine": engine,
                "admin_user": str(row["admin_user"]),
                "admin_password": str(row["admin_password"]),
                "db_user": clean_user,
                "host": clean_host,
                "auth_db": clean_auth_db,
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="db.user.delete",
        target=f"{uname}:{row['hostname']}/{clean_user}",
        detail={
            "instance_id": instance_id,
            "engine": engine,
            "host": clean_host,
            "auth_db": clean_auth_db,
        },
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"deleted": True, "db_user": clean_user}


@router.post("/{instance_id}/users/grants")
async def grant_in_db_user(
    instance_id: int,
    payload: GrantDbUserRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_instance_or_404(conn, user, instance_id)
    engine = str(row["engine"])
    op = payload.op.strip().lower()
    if op not in ("grant", "revoke"):
        raise HTTPException(status_code=400, detail="op must be 'grant' or 'revoke'")
    try:
        db_user = validate_db_username(payload.db_user, engine=engine, allow_admin=False)
        host = validate_db_mysql_host(payload.host) if engine == "mysql" else "%"
        auth_db = (
            validate_db_name(payload.auth_db or "admin", engine=engine, allow_reserved=True)
            if engine == "mongo"
            else "admin"
        )
        database = validate_db_name(
            payload.database, engine=engine, allow_wildcard=True, required=True
        )
        privileges = validate_db_privileges(payload.privileges, engine=engine)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    uname = str(user["username"])
    try:
        await worker.acall(
            "db.users.grant",
            {
                "username": uname,
                "container": _container_ref(row),
                "engine": engine,
                "admin_user": str(row["admin_user"]),
                "admin_password": str(row["admin_password"]),
                "db_user": db_user,
                "host": host,
                "auth_db": auth_db,
                "database": database,
                "privileges": privileges,
                "op": op,
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action=f"db.user.{op}",
        target=f"{uname}:{row['hostname']}/{db_user}",
        detail={
            "instance_id": instance_id,
            "engine": engine,
            "host": host,
            "auth_db": auth_db,
            "database": database,
            "privileges": privileges,
        },
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"ok": True}


@router.post("/{instance_id}/users/reset-password")
async def reset_in_db_user_password(
    instance_id: int,
    payload: ResetDbPasswordRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    row = _get_instance_or_404(conn, user, instance_id)
    engine = str(row["engine"])
    try:
        db_user = validate_db_username(payload.db_user, engine=engine, allow_admin=True)
        host = validate_db_mysql_host(payload.host) if engine == "mysql" else "%"
        auth_db = (
            validate_db_name(payload.auth_db or "admin", engine=engine, allow_reserved=True)
            if engine == "mongo"
            else "admin"
        )
        new_password = validate_db_password(payload.new_password)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    uname = str(user["username"])
    try:
        await worker.acall(
            "db.users.reset_password",
            {
                "username": uname,
                "container": _container_ref(row),
                "engine": engine,
                "admin_user": str(row["admin_user"]),
                "admin_password": str(row["admin_password"]),
                "db_user": db_user,
                "host": host,
                "auth_db": auth_db,
                "new_password": new_password,
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    synced_admin = (
        (engine == "mysql" and db_user == str(row["admin_user"]) and host == "%")
        or (engine == "postgres" and db_user == str(row["admin_user"]))
        or (
            engine == "mongo"
            and db_user == str(row["admin_user"])
            and auth_db == "admin"
        )
    )
    if synced_admin:
        conn.execute(
            "UPDATE db_instances SET admin_password = ?, updated_at = ? WHERE id = ?",
            (new_password, utc_now(), instance_id),
        )

    record_audit(
        conn,
        actor_user_id=int(auth.user["id"]),
        actor_username=str(auth.user["username"]),
        action="db.user.reset_password",
        target=f"{uname}:{row['hostname']}/{db_user}",
        detail={
            "instance_id": instance_id,
            "engine": engine,
            "host": host,
            "auth_db": auth_db,
            "synced_admin": synced_admin,
        },
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"ok": True, "synced_admin": synced_admin}
