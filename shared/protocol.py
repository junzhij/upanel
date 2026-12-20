"""Length-prefixed JSON-RPC framing and allowlist for Web <-> Worker IPC."""

from __future__ import annotations

import hmac
import json
import socket
import struct
from typing import Any

HEADER_FMT = "!I"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
MAX_FRAME_BYTES = 1_048_576  # 1 MiB

ALLOWED_ACTIONS = frozenset(
    {
        "ping",
        "metrics.snapshot",
        "user.create",
        "user.inspect_existing",
        "user.suspend",
        "user.resume",
        "user.delete",
        "ssh.validate",
        "ssh.sync",
        "ssh.generate",
        "nginx.write_cert",
        "nginx.sync_route",
        "nginx.delete_route",
        "nginx.sync_portal",
        "nginx.issue_custom_cert",
        "docker.status",
        "docker.init",
        "docker.control",
        "docker.containers.list",
        "docker.containers.create",
        "docker.containers.recreate",
        "docker.containers.action",
        "docker.containers.logs",
        "docker.containers.inspect",
        "docker.images.list",
        "docker.images.pull",
        "docker.images.remove",
        "docker.images.prune",
        "docker.networks.list",
        "docker.networks.create",
        "docker.networks.remove",
        "docker.networks.connect",
        "docker.networks.prune",
        "agy.status",
        "agy.install",
        "agy.read_settings",
        "agy.write_settings",
        "agy.login_start",
        "agy.login_complete",
        "agy.login_cancel",
        "agy.logout",
        "agy.remote_control",
        "agy.set_auto_update",
        "agy.changelog",
        "agy.versions.list",
        "agy.versions.pull",
        "agy.versions.set_default",
        "agy.versions.remove",
        "screen.list",
        "screen.create",
        "screen.kill",
        "screen.detach",
        "screen.send",
        "screen.capture",
        "screen.wipe",
        "terminal.attach",
        "systemd.list",
        "systemd.inspect",
        "systemd.action",
        "systemd.logs",
        "systemd.save_unit",
        "systemd.delete_unit",
        "systemd.linger",
        "node.versions.list",
        "node.versions.install",
        "node.versions.remove",
        "node.user.status",
        "node.user.set_default",
        "node.inspect_dir",
        "node.app.sync",
        "node.app.status_batch",
        "node.app.action",
        "node.app.logs",
        "node.app.run_cmd",
        "node.app.delete",
        "files.list",
        "files.search",
        "files.stat",
        "files.read",
        "files.write",
        "files.mkdir",
        "files.touch",
        "files.rename",
        "files.copy",
        "files.delete",
        "files.chmod",
        "files.compress",
        "files.extract",
        "files.upload_begin",
        "files.upload_chunk",
        "files.upload_finish",
        "files.upload_abort",
        "files.read_chunk",
        "db.instances.status_batch",
        "db.instances.create",
        "db.instances.action",
        "db.instances.delete",
        "db.instances.logs",
        "db.instances.inspect",
        "db.databases.list",
        "db.databases.create",
        "db.databases.delete",
        "db.users.list",
        "db.users.create",
        "db.users.delete",
        "db.users.grant",
        "db.users.reset_password",
        "db.user.cleanup_data",
    }
)


class ProtocolError(ValueError):
    """Raised when an IPC frame is malformed or exceeds size limits."""


def verify_token(provided: Any, expected: str) -> bool:
    if not expected or not isinstance(provided, str) or not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def encode_frame(payload: dict[str, Any], *, max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(body) > max_bytes:
        raise ProtocolError(f"Frame exceeds maximum size of {max_bytes} bytes")
    return struct.pack(HEADER_FMT, len(body)) + body


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ProtocolError("Unexpected EOF while reading frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(
    sock: socket.socket, payload: dict[str, Any], *, max_bytes: int = MAX_FRAME_BYTES
) -> None:
    sock.sendall(encode_frame(payload, max_bytes=max_bytes))


def recv_frame(sock: socket.socket, *, max_bytes: int = MAX_FRAME_BYTES) -> dict[str, Any]:
    header = _recv_exact(sock, HEADER_SIZE)
    (length,) = struct.unpack(HEADER_FMT, header)
    if length == 0 or length > max_bytes:
        raise ProtocolError(f"Invalid frame length: {length}")
    raw = _recv_exact(sock, length)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Malformed JSON frame: {exc}") from exc
    if not isinstance(data, dict):
        raise ProtocolError("Frame payload must be a JSON object")
    return data
