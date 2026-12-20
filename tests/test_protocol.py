import socket
import struct
import pytest

from shared.protocol import (
    ALLOWED_ACTIONS,
    ProtocolError,
    encode_frame,
    recv_frame,
    send_frame,
    verify_token,
)
from worker.config import WorkerConfig
from worker.main import dispatch_request


def test_token_verification():
    assert verify_token("secret-token-123", "secret-token-123")
    assert not verify_token("secret-token-124", "secret-token-123")
    assert not verify_token("", "secret-token-123")
    assert not verify_token("", "")
    assert not verify_token(None, "secret-token-123")


def test_framing_roundtrip_and_oversize():
    s1, s2 = socket.socketpair()
    try:
        payload = {"id": "1", "ok": True, "result": {"hello": "世界"}, "error": None}
        send_frame(s1, payload)
        assert recv_frame(s2) == payload

        # Oversized frame header
        s1.sendall(struct.pack("!I", 2_000_000))
        with pytest.raises(ProtocolError):
            recv_frame(s2, max_bytes=1024)

        with pytest.raises(ProtocolError):
            encode_frame({"big": "x" * 2000}, max_bytes=1024)
    finally:
        s1.close()
        s2.close()


def test_dispatch_rejects_bad_token_and_unknown_action(tmp_path):
    cfg = WorkerConfig(
        socket_path=str(tmp_path / "w.sock"),
        worker_token="super-secret-worker-token",
    )
    r_unauth = dispatch_request(cfg, {"id": "1", "token": "wrong", "action": "ping"})
    assert not r_unauth["ok"] and r_unauth["error"] == "Unauthorized"

    r_missing = dispatch_request(cfg, {"id": "2", "action": "ping"})
    assert not r_missing["ok"] and r_missing["error"] == "Unauthorized"

    r_unknown = dispatch_request(
        cfg,
        {"id": "3", "token": "super-secret-worker-token", "action": "shell.exec"},
    )
    assert not r_unknown["ok"] and r_unknown["error"] == "Unknown action"
    assert "shell.exec" not in ALLOWED_ACTIONS


DB_PROTOCOL_ACTIONS = (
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
)


def test_db_actions_in_allowlist():
    for action in DB_PROTOCOL_ACTIONS:
        assert action in ALLOWED_ACTIONS


@pytest.mark.parametrize("action", DB_PROTOCOL_ACTIONS)
def test_dispatch_routes_db_actions(tmp_path, action):
    cfg = WorkerConfig(
        socket_path=str(tmp_path / "w.sock"),
        worker_token="super-secret-worker-token",
    )
    resp = dispatch_request(
        cfg,
        {
            "id": f"req-{action}",
            "token": "super-secret-worker-token",
            "action": action,
            "params": {"username": "root"},
        },
    )
    # Must be routed past the allowlist & dispatch_request switch (not "Unknown action"),
    # and rejected safely by validation rather than executing anything as root.
    assert resp["ok"] is False
    assert resp["error"] not in ("Unknown action", "Unauthorized", "params must be an object")
    assert resp["error"]
