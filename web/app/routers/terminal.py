"""Per-user GNU screen persistent session manager and WebSocket PTY terminal."""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import sqlite3
import struct
import time
import uuid
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from pydantic import BaseModel

from shared.protocol import (
    HEADER_FMT,
    HEADER_SIZE,
    MAX_FRAME_BYTES,
    ProtocolError,
    encode_frame,
)
from shared.validators import (
    ValidationError,
    validate_screen_command,
    validate_screen_name,
    validate_screen_send_text,
    validate_screen_session_id,
    validate_terminal_size,
)
from web.app.config import Settings
from web.app.db import connect, get_app_setting, record_audit
from web.app.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_db,
    get_settings,
    get_worker,
    resolve_target_user,
)
from web.app.security import sha256_hex
from web.app.worker_client import WorkerClient, WorkerError

router = APIRouter(prefix="/api/users/{target}/terminal", tags=["terminal"])

_TICKET_TTL_SEC = 30.0
_MAX_PENDING_TICKETS = 256


class CreateSessionRequest(BaseModel):
    name: str
    cwd: str = ""
    command: str = ""
    keep_open: bool = True
    scrollback: int = 10000


class SendInputRequest(BaseModel):
    text: str
    append_enter: bool = True


class WsTicketRequest(BaseModel):
    session: str


def _ensure_not_suspended(user: sqlite3.Row) -> None:
    if user["status"] == "suspended":
        raise HTTPException(status_code=400, detail="当前账号已冻结，无法操作终端会话")


def _prune_tickets(store: dict[str, dict[str, Any]]) -> None:
    now = time.monotonic()
    expired = [k for k, v in store.items() if v.get("expires_at", 0) <= now]
    for k in expired:
        store.pop(k, None)
    if len(store) > _MAX_PENDING_TICKETS:
        oldest = sorted(store.items(), key=lambda kv: kv[1].get("expires_at", 0))
        for k, _ in oldest[: len(store) - _MAX_PENDING_TICKETS]:
            store.pop(k, None)


def _ticket_store(app: Any) -> dict[str, dict[str, Any]]:
    store = getattr(app.state, "terminal_tickets", None)
    if store is None:
        store = {}
        app.state.terminal_tickets = store
    return store


@router.get("/sessions")
def list_sessions(
    user: sqlite3.Row = Depends(resolve_target_user),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    try:
        res = worker.call("screen.list", {"username": str(user["username"])}, timeout=20.0)
    except WorkerError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    ssh_host = get_app_setting(conn, "ssh_host", settings.ssh_host) or settings.ssh_host
    if isinstance(res, dict):
        res["ssh_host"] = ssh_host
    return res


@router.post("/sessions")
def create_session(
    payload: CreateSessionRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        name = validate_screen_name(payload.name)
        command = validate_screen_command(payload.command)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "screen.create",
            {
                "username": str(user["username"]),
                "name": name,
                "cwd": payload.cwd,
                "command": command,
                "keep_open": bool(payload.keep_open),
                "scrollback": int(payload.scrollback),
            },
            timeout=30.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="screen.create",
        target=f"screen:{user['username']}:{name}",
        detail={"cwd": payload.cwd, "has_command": bool(command)},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@router.delete("/sessions/{session_id}")
def kill_session(
    session_id: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        sess = validate_screen_session_id(session_id)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "screen.kill",
            {"username": str(user["username"]), "session": sess},
            timeout=20.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="screen.kill",
        target=f"screen:{user['username']}:{sess}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@router.post("/sessions/{session_id}/detach")
def detach_session(
    session_id: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        sess = validate_screen_session_id(session_id)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "screen.detach",
            {"username": str(user["username"]), "session": sess},
            timeout=20.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="screen.detach",
        target=f"screen:{user['username']}:{sess}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@router.post("/sessions/{session_id}/send")
def send_session_input(
    session_id: str,
    payload: SendInputRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        sess = validate_screen_session_id(session_id)
        text = validate_screen_send_text(payload.text)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = worker.call(
            "screen.send",
            {
                "username": str(user["username"]),
                "session": sess,
                "text": text,
                "append_enter": bool(payload.append_enter),
            },
            timeout=20.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="screen.send",
        target=f"screen:{user['username']}:{sess}",
        detail={"length": len(text), "append_enter": bool(payload.append_enter)},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@router.get("/sessions/{session_id}/capture")
def capture_session_output(
    session_id: str,
    lines: int = Query(200, ge=10, le=2000),
    user: sqlite3.Row = Depends(resolve_target_user),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        sess = validate_screen_session_id(session_id)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        return worker.call(
            "screen.capture",
            {"username": str(user["username"]), "session": sess, "lines": lines},
            timeout=20.0,
        )
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/wipe")
def wipe_dead_sessions(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
    worker: WorkerClient = Depends(get_worker),
) -> dict[str, Any]:
    _ensure_not_suspended(user)
    try:
        res = worker.call("screen.wipe", {"username": str(user["username"])}, timeout=20.0)
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="screen.wipe",
        target=f"screen:{user['username']}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return res


@router.post("/ws-ticket")
def issue_ws_ticket(
    payload: WsTicketRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    user: sqlite3.Row = Depends(resolve_target_user),
    conn: sqlite3.Connection = Depends(get_db),
) -> dict[str, Any]:
    """Issue a short-lived single-use CSRF-verified ticket for WebSocket PTY attach."""
    _ensure_not_suspended(user)
    try:
        sess = validate_screen_session_id(payload.session)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    store = _ticket_store(request.app)
    _prune_tickets(store)
    ticket = secrets.token_urlsafe(32)
    store[ticket] = {
        "session_id": auth.session_id,
        "username": str(user["username"]),
        "screen_session": sess,
        "expires_at": time.monotonic() + _TICKET_TTL_SEC,
    }

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action="terminal.attach",
        target=f"screen:{user['username']}:{sess}",
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return {"ticket": ticket, "expires_in": int(_TICKET_TTL_SEC), "session": sess}


async def _async_recv_frame(reader: asyncio.StreamReader) -> dict[str, Any]:
    header = await reader.readexactly(HEADER_SIZE)
    (length,) = struct.unpack(HEADER_FMT, header)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ProtocolError(f"Invalid frame length: {length}")
    raw = await reader.readexactly(length)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ProtocolError("Frame payload must be a JSON object")
    return data


def _authenticate_ws(
    websocket: WebSocket, target: str, ticket: str
) -> tuple[str, str]:
    settings: Settings = websocket.app.state.settings
    raw_token = websocket.cookies.get(settings.cookie_name)
    if not raw_token:
        raise PermissionError("Not authenticated")
    sid = sha256_hex(raw_token)

    conn = connect(settings.db_path)
    try:
        row = conn.execute(
            """
            SELECT s.id AS session_id, s.expires_at, u.*
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.id = ?
            """,
            (sid,),
        ).fetchone()
        if row is None or row["status"] != "active":
            raise PermissionError("Session invalid")
        from datetime import datetime, timezone

        try:
            expires = datetime.fromisoformat(row["expires_at"])
        except ValueError:
            expires = datetime.min.replace(tzinfo=timezone.utc)
        if expires <= datetime.now(timezone.utc):
            raise PermissionError("Session expired")

        if target == "me" or target == row["username"]:
            target_username = str(row["username"])
        else:
            if row["role"] not in ("superadmin", "admin"):
                raise PermissionError("Forbidden")
            trow = conn.execute(
                "SELECT username, status FROM users WHERE username = ? AND status = 'active'",
                (target,),
            ).fetchone()
            if trow is None:
                raise PermissionError("Target user not available")
            target_username = str(trow["username"])
    finally:
        conn.close()

    store = _ticket_store(websocket.app)
    _prune_tickets(store)
    entry = store.pop(ticket, None)
    if (
        entry is None
        or entry.get("session_id") != sid
        or entry.get("username") != target_username
        or entry.get("expires_at", 0) < time.monotonic()
    ):
        raise PermissionError("Invalid or expired terminal ticket")
    return target_username, str(entry["screen_session"])


@router.websocket("/ws")
async def terminal_ws(
    websocket: WebSocket,
    target: str,
    ticket: str = Query(...),
    cols: int = Query(120),
    rows: int = Query(36),
) -> None:
    try:
        c, r = validate_terminal_size(cols, rows)
        uname, screen_session = _authenticate_ws(websocket, target, ticket)
    except (PermissionError, ValidationError):
        await websocket.close(code=4403)
        return

    await websocket.accept()
    worker: WorkerClient = websocket.app.state.worker

    try:
        reader, writer = await asyncio.open_unix_connection(worker.socket_path)
    except OSError as exc:
        await websocket.send_json({"type": "error", "message": f"无法连接主机守护进程：{exc}"})
        await websocket.close(code=4502)
        return

    try:
        req_id = uuid.uuid4().hex
        writer.write(
            encode_frame(
                {
                    "id": req_id,
                    "token": worker.token,
                    "action": "terminal.attach",
                    "params": {
                        "username": uname,
                        "session": screen_session,
                        "cols": c,
                        "rows": r,
                    },
                }
            )
        )
        await writer.drain()

        ack = await asyncio.wait_for(_async_recv_frame(reader), timeout=15.0)
        if not ack.get("ok"):
            await websocket.send_json(
                {
                    "type": "error",
                    "message": str(ack.get("error") or "终端会话连接失败"),
                }
            )
            await websocket.close(code=4400)
            return

        await websocket.send_json({"type": "ready", **(ack.get("result") or {})})

        async def worker_to_ws() -> None:
            while True:
                msg = await _async_recv_frame(reader)
                mtype = msg.get("type")
                if mtype == "output":
                    await websocket.send_json({"type": "output", "data": msg.get("data", "")})
                elif mtype == "pong":
                    await websocket.send_json({"type": "pong"})
                elif mtype == "exit":
                    await websocket.send_json({"type": "exit", "code": msg.get("code")})
                    return

        async def ws_to_worker() -> None:
            while True:
                raw_text = await websocket.receive_text()
                try:
                    msg = json.loads(raw_text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue
                mtype = msg.get("type")
                if mtype == "input":
                    data_str = msg.get("data")
                    if isinstance(data_str, str) and data_str:
                        b64 = base64.b64encode(data_str.encode("utf-8")).decode("ascii")
                        writer.write(encode_frame({"type": "input", "data": b64}))
                        await writer.drain()
                elif mtype == "input_b64":
                    b64 = msg.get("data")
                    if isinstance(b64, str) and b64:
                        writer.write(encode_frame({"type": "input", "data": b64}))
                        await writer.drain()
                elif mtype == "resize":
                    try:
                        nc, nr = validate_terminal_size(msg.get("cols"), msg.get("rows"))
                        writer.write(encode_frame({"type": "resize", "cols": nc, "rows": nr}))
                        await writer.drain()
                    except ValidationError:
                        pass
                elif mtype == "ping":
                    writer.write(encode_frame({"type": "ping"}))
                    await writer.drain()
                elif mtype == "detach":
                    writer.write(encode_frame({"type": "detach"}))
                    await writer.drain()

        t_out = asyncio.create_task(worker_to_ws())
        t_in = asyncio.create_task(ws_to_worker())
        done, pending = await asyncio.wait(
            {t_out, t_in}, return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        for task in done:
            try:
                task.result()
            except (
                WebSocketDisconnect,
                asyncio.IncompleteReadError,
                ProtocolError,
                OSError,
            ):
                pass
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ProtocolError, OSError):
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        try:
            await websocket.close()
        except Exception:
            pass
