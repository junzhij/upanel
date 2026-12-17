"""Unix-socket client used by upanel-web to call the privileged host worker."""

from __future__ import annotations

import asyncio
import socket
import uuid
from typing import Any

from shared.protocol import ProtocolError, recv_frame, send_frame


class WorkerError(RuntimeError):
    """Raised when the host worker rejects or fails an operation."""


class WorkerClient:
    def __init__(self, socket_path: str, token: str) -> None:
        self.socket_path = socket_path
        self.token = token

    def call(
        self,
        action: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 30.0,
    ) -> Any:
        req_id = uuid.uuid4().hex
        payload = {
            "id": req_id,
            "token": self.token,
            "action": action,
            "params": params or {},
        }
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect(self.socket_path)
                send_frame(sock, payload)
                resp = recv_frame(sock)
        except (OSError, ProtocolError) as exc:
            raise WorkerError(f"Worker IPC error ({action}): {exc}") from exc

        if not resp.get("ok"):
            raise WorkerError(str(resp.get("error") or f"Worker failed on {action}"))
        return resp.get("result")

    async def acall(
        self,
        action: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 30.0,
    ) -> Any:
        return await asyncio.to_thread(self.call, action, params, timeout=timeout)
