import asyncio
import base64
import hashlib
import time
from typing import Any

import pytest
from fastapi.testclient import TestClient

from shared.validators import validate_ssh_pubkey_line
from web.app.config import Settings
from web.app.db import get_conn, utc_now
from web.app.main import create_app
from web.app.security import hash_password


class MockWorker:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.synced_keys: dict[str, list[str]] = {}
        self.routes: dict[int, dict[str, Any]] = {}
        self.agy_settings: dict[str, dict[str, Any]] = {}
        self.agy_installed: set[str] = set()
        self.docker_ready: set[str] = set()

    def call(self, action: str, params: dict[str, Any] | None = None, *, timeout: float = 30.0) -> Any:
        p = dict(params or {})
        self.calls.append((action, p))
        if action == "ping":
            return {"version": "0.1.0", "nginx_running": True, "agy_seed_present": True}
        if action == "user.create":
            return {"username": p["username"], "uid": 2001, "gid": 2001, "home_dir": p["home_dir"]}
        if action == "user.suspend":
            self.synced_keys[p["username"]] = []
            return {"username": p["username"], "suspended": True}
        if action == "user.resume":
            return {"username": p["username"], "resumed": True}
        if action == "user.delete":
            self.synced_keys.pop(p["username"], None)
            return {
                "username": p["username"],
                "deleted": True,
                "archive_path": f"/mnt/data/upanel-archives/{p['username']}.tar.gz"
                if p.get("archive")
                else None,
            }
        if action == "ssh.validate":
            ktype, norm, comment = validate_ssh_pubkey_line(p["raw_key"])
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(norm.encode()).digest()).decode().rstrip("=")
            return {"key_type": ktype, "public_key": norm, "fingerprint": fp, "comment": comment}
        if action == "ssh.sync":
            self.synced_keys[p["username"]] = list(p["keys"])
            return {"username": p["username"], "count": len(p["keys"])}
        if action == "ssh.generate":
            ktype = p.get("key_type", "ed25519")
            pub = _pubkey(f"gen-{ktype}")
            ssh_type, norm, _ = validate_ssh_pubkey_line(pub)
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(norm.encode()).digest()).decode().rstrip("=")
            return {
                "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nMOCK-PRIVATE-KEY-SECRET\n-----END OPENSSH PRIVATE KEY-----\n",
                "public_key": norm,
                "key_type": ssh_type,
                "fingerprint": fp,
                "bits": "256",
                "comment": p.get("comment", ""),
            }
        if action == "nginx.sync_route":
            r = p["route"]
            self.routes[r["id"]] = r
            return {"active": True}
        if action == "nginx.delete_route":
            self.routes.pop(p["route_id"], None)
            return {"active": False}
        if action == "nginx.sync_portal":
            return {"active": True, "tls_active": bool(p.get("base_domain"))}
        if action == "nginx.write_cert":
            dom = p["domain"]
            return {
                "domain": dom,
                "cert_path": f"/etc/upanel/certs/{dom}/fullchain.pem",
                "key_path": f"/etc/upanel/certs/{dom}/privkey.pem",
                "expires_at": "2041-12-17T00:00:00+00:00",
            }
        if action == "nginx.issue_custom_cert":
            dom = p["fqdn"]
            return {
                "fqdn": dom,
                "cert_path": f"/etc/letsencrypt/live/{dom}/fullchain.pem",
                "key_path": f"/etc/letsencrypt/live/{dom}/privkey.pem",
                "expires_at": "2027-03-17T00:00:00+00:00",
                "log": "Successfully received certificate.",
            }
        if action == "docker.status":
            st = "ready" if p["username"] in self.docker_ready else "not_initialized"
            return {"username": p["username"], "status": st, "installed": st == "ready", "linger": st == "ready"}
        if action == "docker.init":
            self.docker_ready.add(p["username"])
            return {"username": p["username"], "status": "ready", "log": "Docker initialized"}
        if action == "docker.control":
            return {"username": p["username"], "status": "stopped" if p["op"] == "stop" else "ready"}
        if action == "agy.status":
            inst = p["username"] in self.agy_installed
            logged = p["username"] in getattr(self, "agy_logged_in", set())
            rc_on = p["username"] in getattr(self, "agy_rc_active", set())
            return {
                "username": p["username"],
                "status": "ready" if inst else "not_installed",
                "installed": inst,
                "version": "1.5.31" if inst else "",
                "logged_in": logged,
                "account_info": f"Signed in as {p['username']}@example.com" if logged else "",
                "remote_control": {
                    "status": "active" if rc_on else "inactive",
                    "active": rc_on,
                    "instance_name": f"{p['username']}-box" if rc_on else "",
                    "url": "https://antigravity.google.com",
                },
            }
        if action == "agy.login_start":
            return {"session_id": "sess-123", "auth_url": "https://accounts.google.com/o/oauth2/auth?state=abc", "expires_in": 600}
        if action == "agy.login_complete":
            self.agy_logged_in = getattr(self, "agy_logged_in", set())
            self.agy_logged_in.add(p["username"])
            return {"ok": True, "message": "Signed in", "status": self.call("agy.status", {"username": p["username"]})}
        if action == "agy.login_cancel":
            return {"cancelled": True}
        if action == "agy.logout":
            getattr(self, "agy_logged_in", set()).discard(p["username"])
            return self.call("agy.status", {"username": p["username"]})
        if action == "agy.remote_control":
            from web.app.worker_client import WorkerError
            if p["op"] == "start":
                if p["username"] not in getattr(self, "agy_logged_in", set()):
                    raise WorkerError("not logged in")
                self.agy_rc_active = getattr(self, "agy_rc_active", set())
                self.agy_rc_active.add(p["username"])
            else:
                getattr(self, "agy_rc_active", set()).discard(p["username"])
            return self.call("agy.status", {"username": p["username"]})
        if action == "agy.install":
            self.agy_installed.add(p["username"])
            return {"username": p["username"], "status": "ready", "log": "Installed"}
        if action == "agy.read_settings":
            obj = self.agy_settings.get(p["username"], {})
            import json
            return {"username": p["username"], "settings": obj, "raw": json.dumps(obj, indent=2) + "\n"}
        if action == "agy.write_settings":
            import json
            obj = json.loads(p["content_json"])
            self.agy_settings[p["username"]] = obj
            return {"username": p["username"], "settings": obj, "raw": json.dumps(obj, indent=2) + "\n"}
        raise AssertionError(f"Unhandled mock action: {action}")

    async def acall(self, action: str, params: dict[str, Any] | None = None, *, timeout: float = 30.0) -> Any:
        return await asyncio.to_thread(self.call, action, params, timeout=timeout)


def _pubkey(tag: str) -> str:
    blob = base64.b64encode(f"ssh-test-payload-{tag}-0123456789abcdef".encode()).decode()
    return f"ssh-ed25519 {blob} {tag}@test"


@pytest.fixture()
def env(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "upanel.db"),
        worker_sock=str(tmp_path / "worker.sock"),
        worker_token="unit-test-token-1234567890",
        base_domain="example.com",
        portal_fqdn="portal.example.com",
        admin_user="opsadmin",
        certbot_email="ops@example.com",
        cookie_secure=False,
    )
    worker = MockWorker()
    app = create_app(settings=settings, worker=worker)
    now = utc_now()
    with get_conn(settings.db_path) as conn:
        conn.execute(
            """
            INSERT INTO users
                (username, display_name, email, role, status, is_existing_os,
                 home_dir, port_start, port_end, password_hash, created_at, updated_at)
            VALUES ('opsadmin', 'Ops Admin', 'ops@example.com', 'superadmin', 'active', 1,
                    '/home/opsadmin', 20000, 20099, ?, ?, ?)
            """,
            (hash_password("AdminPass123!"), now, now),
        )
        conn.execute(
            """
            INSERT INTO base_domains (domain, tls_mode, enabled, created_at)
            VALUES ('example.com', 'http_only', 1, ?)
            """,
            (now,),
        )
        conn.commit()
    return app, worker, settings


def _login(app, username: str, password: str) -> tuple[TestClient, dict[str, str]]:
    client = TestClient(app)
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    csrf = r.json()["csrf_token"]
    return client, {"X-CSRF-Token": csrf}


def test_full_onboarding_isolation_and_offboarding_flow(env):
    app, worker, _settings = env
    admin, ah = _login(app, "opsadmin", "AdminPass123!")

    # CSRF is required for state-changing requests
    assert admin.post("/api/admin/users", json={"username": "nocsrf"}).status_code == 403

    # Upload Cloudflare Origin Cert to base domain
    dom_id = admin.get("/api/domains").json()["domains"][0]["id"]
    rc = admin.post(
        f"/api/admin/domains/{dom_id}/cert",
        headers=ah,
        json={
            "cert_pem": "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----",
            "key_pem": "-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----",
        },
    )
    assert rc.status_code == 200
    assert rc.json()["domain"]["tls_mode"] == "cf_origin"

    # Admin creates alice (gets ports 20100-20199)
    cr = admin.post("/api/admin/users", headers=ah, json={"username": "alice", "display_name": "Alice"})
    assert cr.status_code == 200, cr.text
    created = cr.json()
    assert created["user"]["port_start"] == 20100
    assert created["user"]["port_end"] == 20199
    token = created["activation_token"]

    # Preview and activate alice with initial SSH key
    alice = TestClient(app)
    assert alice.get(f"/api/auth/activate/{token}").status_code == 200
    act = alice.post(
        "/api/auth/activate",
        json={
            "token": token,
            "password": "AlicePassword99!",
            "ssh_key_title": "Laptop",
            "ssh_public_key": _pubkey("alice-1"),
        },
    )
    assert act.status_code == 200, act.text
    alh = {"X-CSRF-Token": act.json()["csrf_token"]}
    assert len(worker.synced_keys["alice"]) == 1

    # Reusing the one-time activation token fails
    assert (
        alice.post("/api/auth/activate", json={"token": token, "password": "AnotherPassword99!"}).status_code
        == 404
    )

    # Authorization checks: alice cannot call admin routes or impersonate opsadmin
    assert alice.get("/api/admin/users").status_code == 403
    assert alice.get("/api/users/opsadmin/ssh-keys").status_code == 403

    # Admin adds a locked SSH key to alice; alice cannot delete it
    lk = admin.post(
        "/api/users/alice/ssh-keys",
        headers=ah,
        json={"title": "Ops Key", "public_key": _pubkey("ops-lock"), "locked_by_admin": True},
    )
    assert lk.status_code == 200
    locked_id = lk.json()["key"]["id"]
    assert alice.delete(f"/api/users/alice/ssh-keys/{locked_id}", headers=alh).status_code == 403
    # Admin can delete it
    assert admin.delete(f"/api/users/alice/ssh-keys/{locked_id}", headers=ah).status_code == 200

    # Route validation: port outside block, reserved label, multi-level label, custom domain bypassing managed domain
    assert (
        alice.post(
            "/api/users/me/routes",
            headers=alh,
            json={"kind": "subdomain", "base_domain_id": dom_id, "subdomain_label": "blog", "target_port": 20050},
        ).status_code
        == 400
    )
    assert (
        alice.post(
            "/api/users/me/routes",
            headers=alh,
            json={"kind": "subdomain", "base_domain_id": dom_id, "subdomain_label": "admin", "target_port": 20101},
        ).status_code
        == 400
    )
    assert (
        alice.post(
            "/api/users/me/routes",
            headers=alh,
            json={"kind": "subdomain", "base_domain_id": dom_id, "subdomain_label": "a.b", "target_port": 20101},
        ).status_code
        == 400
    )
    assert (
        alice.post(
            "/api/users/me/routes",
            headers=alh,
            json={"kind": "custom", "custom_domain": "evil.example.com", "target_port": 20101},
        ).status_code
        == 400
    )

    # Valid subdomain route
    rt = alice.post(
        "/api/users/me/routes",
        headers=alh,
        json={"kind": "subdomain", "base_domain_id": dom_id, "subdomain_label": "blog", "target_port": 20101},
    )
    assert rt.status_code == 200, rt.text
    route_id = rt.json()["route"]["id"]
    assert rt.json()["route"]["cert_status"] == "inherited"
    assert route_id in worker.routes

    # Duplicate subdomain fails with 409
    assert (
        admin.post(
            "/api/users/me/routes",
            headers=ah,
            json={"kind": "subdomain", "base_domain_id": dom_id, "subdomain_label": "blog", "target_port": 20001},
        ).status_code
        == 409
    )

    # agy-cli template merge vs replace
    assert (
        admin.put(
            "/api/admin/settings",
            headers=ah,
            json={"agy_default_settings_json": '{"verbosity":"low","nested":{"a":1,"b":2}}'},
        ).status_code
        == 200
    )
    assert (
        alice.put(
            "/api/users/me/agy/settings",
            headers=alh,
            json={"raw": '{"nested":{"b":99},"custom":true}'},
        ).status_code
        == 200
    )
    merged = alice.post(
        "/api/users/me/agy/settings/apply-template",
        headers=alh,
        json={"mode": "merge"},
    )
    assert merged.status_code == 200
    assert merged.json()["settings"] == {"verbosity": "low", "nested": {"a": 1, "b": 99}, "custom": True}

    # Async docker init job completes
    dj = alice.post("/api/users/me/docker/init", headers=alh)
    assert dj.status_code == 200
    job_id = dj.json()["job_id"]
    for _ in range(30):
        jr = alice.get(f"/api/jobs/{job_id}").json()["job"]
        if jr["status"] in ("succeeded", "failed"):
            break
        time.sleep(0.05)
    assert jr["status"] == "succeeded"

    # Two-stage offboarding: cannot delete active user directly
    assert admin.delete("/api/admin/users/alice?confirm=alice", headers=ah).status_code == 400
    # Cannot suspend protected superadmin
    assert admin.post("/api/admin/users/opsadmin/suspend", headers=ah).status_code in (400, 403)

    # Stage 1: suspend clears keys, routes, and invalidates alice's session
    assert admin.post("/api/admin/users/alice/suspend", headers=ah).status_code == 200
    assert worker.synced_keys["alice"] == []
    assert route_id not in worker.routes
    assert alice.get("/api/auth/me").status_code == 401

    # Resume restores keys and route
    assert admin.post("/api/admin/users/alice/resume", headers=ah).status_code == 200
    assert len(worker.synced_keys["alice"]) == 1
    assert route_id in worker.routes

    # Suspend again and stage 2 delete with archive
    assert admin.post("/api/admin/users/alice/suspend", headers=ah).status_code == 200
    dl = admin.delete("/api/admin/users/alice?confirm=alice&archive=true", headers=ah)
    assert dl.status_code == 200
    assert dl.json()["archive_path"].endswith(".tar.gz")

    # Freed port block (20100-20199) is reused by next user
    bob = admin.post("/api/admin/users", headers=ah, json={"username": "bob"}).json()
    assert bob["user"]["port_start"] == 20100
    assert bob["user"]["port_end"] == 20199

    # Audit log recorded actions
    logs = admin.get("/api/admin/audit").json()["logs"]
    actions = {entry["action"] for entry in logs}
    assert {"user.create", "user.suspend", "user.resume", "user.delete", "route.create"}.issubset(actions)


def test_custom_domain_cert_issuance_and_worker_ipc_roundtrip(env, tmp_path):
    app, worker, _settings = env
    admin, ah = _login(app, "opsadmin", "AdminPass123!")

    rt = admin.post(
        "/api/users/me/routes",
        headers=ah,
        json={"kind": "custom", "custom_domain": "app.custom.test", "target_port": 20010},
    )
    assert rt.status_code == 200, rt.text
    rid = rt.json()["route"]["id"]
    assert rt.json()["route"]["cert_status"] == "none"

    cj = admin.post(f"/api/users/me/routes/{rid}/issue-cert", headers=ah)
    assert cj.status_code == 200, cj.text
    jid = cj.json()["job_id"]
    for _ in range(30):
        jr = admin.get(f"/api/jobs/{jid}").json()["job"]
        if jr["status"] in ("succeeded", "failed"):
            break
        time.sleep(0.05)
    assert jr["status"] == "succeeded", jr
    routes = admin.get("/api/users/me/routes").json()["routes"]
    assert routes[0]["cert_status"] == "issued"


def test_ssh_keygen_endpoint_never_persists_private_key(env):
    app, worker, settings = env
    admin, ah = _login(app, "opsadmin", "AdminPass123!")

    r = admin.post(
        "/api/users/me/ssh-keys/generate",
        headers=ah,
        json={
            "title": "Work Laptop",
            "key_type": "ed25519",
            "host_alias": "mybox",
            "passphrase": "super-secret-passphrase",
        },
    )
    assert r.status_code == 200, r.text
    assert "no-store" in r.headers.get("cache-control", "")
    body = r.json()
    assert "MOCK-PRIVATE-KEY-SECRET" in body["private_key"]
    assert body["filename"] == "id_ed25519_mybox"
    assert "Host mybox\n" in body["ssh_config"]
    assert "IdentityFile ~/.ssh/id_ed25519_mybox\n" in body["ssh_config"]
    assert "IdentitiesOnly yes\n" in body["ssh_config"]
    assert len(worker.synced_keys["opsadmin"]) == 1

    # Private key and passphrase must NEVER be stored in SQLite
    raw_db = open(settings.db_path, "rb").read()
    assert b"MOCK-PRIVATE-KEY-SECRET" not in raw_db
    assert b"super-secret-passphrase" not in raw_db


def test_agy_login_and_remote_control_flow(env):
    app, worker, settings = env
    worker.agy_installed.add("opsadmin")
    admin, ah = _login(app, "opsadmin", "AdminPass123!")

    # Cannot start remote control before login
    assert admin.post("/api/users/me/agy/remote-control/start", headers=ah).status_code == 400

    # Start OAuth login
    st = admin.post("/api/users/me/agy/login/start", headers=ah)
    assert st.status_code == 200, st.text
    assert "no-store" in st.headers.get("cache-control", "")
    assert st.json()["auth_url"].startswith("https://accounts.google.com/")

    # Complete login (code must never be stored in SQLite)
    comp = admin.post(
        "/api/users/me/agy/login/complete",
        headers=ah,
        json={"session_id": "sess-123", "code": "4/0A-super-secret-oauth-code"},
    )
    assert comp.status_code == 200, comp.text
    assert comp.json()["status"]["logged_in"] is True
    assert b"4/0A-super-secret-oauth-code" not in open(settings.db_path, "rb").read()

    # Start and stop remote control
    rc_on = admin.post(
        "/api/users/me/agy/remote-control/start",
        headers=ah,
        json={"name": "opsadmin-box"},
    )
    assert rc_on.status_code == 200, rc_on.text
    assert rc_on.json()["remote_control"]["active"] is True

    rc_off = admin.post("/api/users/me/agy/remote-control/stop", headers=ah)
    assert rc_off.status_code == 200
    assert rc_off.json()["remote_control"]["active"] is False
