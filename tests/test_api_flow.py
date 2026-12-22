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
        self.agy_user_versions: dict[str, str] = {}
        self.agy_auto_update: dict[str, bool] = {}
        self.agy_cached_versions: list[str] = ["1.5.31"]
        self.agy_default_version: str = "1.5.31"
        self.agy_upstream_version: str = "1.5.32"
        self.docker_ready: set[str] = set()
        self.containers: dict[str, list[dict[str, Any]]] = {}
        self.images: dict[str, list[dict[str, Any]]] = {}
        self.networks: dict[str, list[dict[str, Any]]] = {}

    def call(self, action: str, params: dict[str, Any] | None = None, *, timeout: float = 30.0) -> Any:
        p = dict(params or {})
        self.calls.append((action, p))
        if action == "ping":
            return {"version": "0.1.0", "nginx_running": True, "agy_seed_present": True}
        if action == "metrics.snapshot":
            now = round(time.time(), 1)
            return {
                "window": p.get("window", "15m"),
                "horizon_sec": 900,
                "source": "grafana_api",
                "host": {
                    "hostname": "test-node",
                    "arch": "aarch64",
                    "kernel": "6.12.0",
                    "cpu_model": "ARM Neoverse-V2",
                    "cpu_cores": 8,
                },
                "current": {
                    "ts": now,
                    "cpu": {"total": 12.5, "user": 8.0, "system": 3.5, "iowait": 1.0, "steal": 0.0, "idle": 87.5, "cores": [10.0] * 8},
                    "memory": {"total": 34359738368, "used": 4294967296, "available": 30064771072, "reclaimable": 6442450944, "unused": 23622320128, "buffers": 0, "cached": 6442450944, "pct": 12.5},
                    "swap": {"total": 0, "used": 0, "free": 0, "pct": 0.0},
                    "network": {"rx_bps": 1048576.0, "tx_bps": 524288.0, "rx_pps": 900.0, "tx_pps": 700.0, "rx_total": 1073741824, "tx_total": 536870912},
                    "load": {"load_1": 0.25, "load_5": 0.20, "load_15": 0.15, "procs_running": 1, "procs_total": 250},
                    "uptime_sec": 86400,
                    "disks": {"root": {"path": "/", "total": 26843545600, "used": 6442450944, "free": 20401094656, "pct": 24.0}, "data": None},
                    "interfaces": [{"name": "enp0s0", "virtual": False, "rx_bps": 1048576.0, "tx_bps": 524288.0, "rx_bytes": 1073741824, "tx_bytes": 536870912, "rx_packets": 1000, "tx_packets": 900}],
                },
                "series": {
                    "ts": [now - 10.0, now - 5.0, now],
                    "cpu_total": [10.0, 11.2, 12.5],
                    "cpu_user": [6.5, 7.2, 8.0],
                    "cpu_system": [2.5, 3.0, 3.5],
                    "cpu_iowait": [1.0, 1.0, 1.0],
                    "mem_used": [4000000000, 4100000000, 4294967296],
                    "mem_cache": [6000000000, 6200000000, 6442450944],
                    "mem_pct": [11.6, 11.9, 12.5],
                    "net_rx_bps": [512000.0, 768000.0, 1048576.0],
                    "net_tx_bps": [256000.0, 384000.0, 524288.0],
                    "load_1": [0.2, 0.22, 0.25],
                },
            }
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
        if action == "docker.containers.list":
            return {"containers": list(self.containers.get(p["username"], []))}
        if action == "docker.containers.create":
            uname = p["username"]
            cid = f"c{len(self.containers.get(uname, [])) + 1:011d}abcdef"
            bindings = [
                {
                    "host_port": pm["host_port"],
                    "container_port": pm["container_port"],
                    "protocol": pm["protocol"],
                }
                for pm in p.get("ports", [])
            ]
            item = {
                "id": cid,
                "short_id": cid[:12],
                "name": p.get("name") or f"ct-{cid[:6]}",
                "hostname": p.get("hostname") or cid[:12],
                "image": p["image"],
                "command": p.get("command") or "",
                "state": "running",
                "status": "Up 1 second",
                "ports": "",
                "port_bindings": bindings,
                "host_ports": [b["host_port"] for b in bindings if b["protocol"] == "tcp"],
                "networks": [p.get("network") or "bridge"],
                "created_at": "2026-12-17",
                "running_for": "1 second ago",
            }
            self.containers.setdefault(uname, []).append(item)
            return {"container_id": cid, "short_id": cid[:12], "hostname": item["hostname"], "log": f"Started {cid[:12]}"}
        if action == "docker.containers.recreate":
            uname = p["username"]
            new_cid = "crecreated0001abcdef"
            return {
                "recreated": True,
                "old_id": p["container"],
                "container_id": new_cid,
                "short_id": new_cid[:12],
                "name": p.get("name") or "web",
                "hostname": p.get("hostname") or "",
                "log": f"Recreated {new_cid[:12]}",
            }
        if action == "docker.containers.action":
            uname = p["username"]
            target = p["container"]
            items = self.containers.setdefault(uname, [])
            if p["op"] == "remove":
                self.containers[uname] = [
                    c for c in items if target not in (c["id"], c["short_id"], c["name"])
                ]
            else:
                for c in items:
                    if target in (c["id"], c["short_id"], c["name"]):
                        c["state"] = "exited" if p["op"] == "stop" else "running"
            return {"container": target, "action": p["op"], "ok": True}
        if action == "docker.containers.logs":
            return {"container": p["container"], "tail": p.get("tail", 200), "logs": "2026-12-17T00:00:00Z ready"}
        if action == "docker.containers.inspect":
            return {
                "id": p["container"],
                "name": "web",
                "image": "nginx:1.27-alpine",
                "created": "2026-12-17T00:00:00Z",
                "state": {"status": "running", "running": True, "pid": 1234, "exit_code": 0},
                "restart_policy": "unless-stopped",
                "entrypoint": [],
                "cmd": ["nginx"],
                "workdir": "/",
                "env": ["PATH=/usr/bin"],
                "mounts": [],
                "networks": [{"name": "bridge", "ipv4": "172.17.0.2", "ipv6": "", "gateway": "172.17.0.1", "mac": ""}],
            }
        if action == "docker.images.list":
            return {"images": list(self.images.get(p["username"], []))}
        if action == "docker.images.pull":
            uname = p["username"]
            ref = p["image"]
            repo, _, tag = ref.partition(":")
            tag = tag or "latest"
            self.images.setdefault(uname, []).append(
                {
                    "id": f"sha256:{hashlib.sha256(ref.encode()).hexdigest()}",
                    "short_id": hashlib.sha256(ref.encode()).hexdigest()[:12],
                    "repository": repo,
                    "tag": tag,
                    "ref": f"{repo}:{tag}",
                    "dangling": False,
                    "size": "32MB",
                    "created_since": "just now",
                    "created_at": "2026-12-17",
                }
            )
            return {"image": ref, "log": f"Status: Downloaded newer image for {ref}"}
        if action == "docker.images.remove":
            uname = p["username"]
            ref = p["image"]
            self.images[uname] = [
                im for im in self.images.get(uname, []) if ref not in (im["ref"], im["short_id"], im["id"])
            ]
            return {"image": ref, "removed": True, "log": f"Untagged: {ref}"}
        if action == "docker.images.prune":
            return {"pruned": True, "log": "Total reclaimed space: 0B"}
        if action == "docker.networks.list":
            uname = p["username"]
            base = [
                {
                    "id": "net000000000001",
                    "short_id": "net000000000",
                    "name": "bridge",
                    "driver": "bridge",
                    "scope": "local",
                    "internal": False,
                    "ipv6": False,
                    "subnet": "172.17.0.0/16",
                    "gateway": "172.17.0.1",
                    "containers": [],
                    "builtin": True,
                    "created_at": "2026-12-17",
                }
            ]
            return {"networks": base + list(self.networks.get(uname, []))}
        if action == "docker.networks.create":
            uname = p["username"]
            nid = f"net{len(self.networks.get(uname, [])) + 10:012d}"
            self.networks.setdefault(uname, []).append(
                {
                    "id": nid,
                    "short_id": nid[:12],
                    "name": p["name"],
                    "driver": p.get("driver") or "bridge",
                    "scope": "local",
                    "internal": bool(p.get("internal")),
                    "ipv6": bool(p.get("ipv6")),
                    "subnet": p.get("subnet") or "172.29.0.0/24",
                    "gateway": p.get("gateway") or "172.29.0.1",
                    "containers": [],
                    "builtin": False,
                    "created_at": "2026-12-17",
                }
            )
            return {"id": nid, "short_id": nid[:12], "name": p["name"]}
        if action == "docker.networks.connect":
            return {"network": p["network"], "container": p["container"], "op": p["op"], "ok": True}
        if action == "docker.networks.remove":
            uname = p["username"]
            target = p["network"]
            self.networks[uname] = [
                n for n in self.networks.get(uname, []) if target not in (n["id"], n["short_id"], n["name"])
            ]
            return {"network": target, "removed": True}
        if action == "docker.networks.prune":
            return {"pruned": True, "log": ""}
        if action == "agy.status":
            from shared.validators import parse_agy_version_key
            uname = p["username"]
            inst = uname in self.agy_installed
            logged = uname in getattr(self, "agy_logged_in", set())
            rc_on = uname in getattr(self, "agy_rc_active", set())
            uver = self.agy_user_versions.get(uname, self.agy_default_version) if inst else ""
            best = max([self.agy_upstream_version, *self.agy_cached_versions], key=parse_agy_version_key)
            return {
                "username": uname,
                "status": "ready" if inst else "not_installed",
                "installed": inst,
                "version": uver,
                "default_version": self.agy_default_version,
                "latest_version": best,
                "upstream_version": self.agy_upstream_version,
                "available_versions": sorted(
                    self.agy_cached_versions, key=parse_agy_version_key, reverse=True
                ),
                "update_available": bool(
                    inst and uver and parse_agy_version_key(best) > parse_agy_version_key(uver)
                ),
                "auto_update": self.agy_auto_update.get(uname, True),
                "logged_in": logged,
                "account_info": f"Signed in as {uname}@example.com" if logged else "",
                "remote_control": {
                    "status": "active" if rc_on else "inactive",
                    "active": rc_on,
                    "instance_name": f"{uname}-box" if rc_on else "",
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
            uname = p["username"]
            req_ver = p.get("version") or ""
            if req_ver == "latest":
                if self.agy_upstream_version not in self.agy_cached_versions:
                    self.agy_cached_versions.append(self.agy_upstream_version)
                chosen = self.agy_upstream_version
            elif req_ver:
                from web.app.worker_client import WorkerError
                if req_ver not in self.agy_cached_versions and req_ver != self.agy_upstream_version:
                    raise WorkerError(f"Version {req_ver} not cached")
                if req_ver not in self.agy_cached_versions:
                    self.agy_cached_versions.append(req_ver)
                chosen = req_ver
            else:
                chosen = self.agy_default_version
            if uname not in self.agy_installed or p.get("overwrite"):
                self.agy_user_versions[uname] = chosen
            self.agy_installed.add(uname)
            if p.get("pin_version") is not None:
                self.agy_auto_update[uname] = not bool(p["pin_version"])
            st = self.call("agy.status", {"username": uname})
            st["log"] = f"Installed {self.agy_user_versions[uname]}"
            return st
        if action == "agy.set_auto_update":
            self.agy_auto_update[p["username"]] = bool(p.get("enabled", True))
            return self.call("agy.status", {"username": p["username"]})
        if action == "agy.changelog":
            return {
                "entries": [
                    {"version": "1.5.32", "notes": "· Remote Control improvements"},
                    {"version": "1.5.31", "notes": "· Stability fixes"},
                ]
            }
        if action == "agy.versions.list":
            from shared.validators import parse_agy_version_key
            ordered = sorted(self.agy_cached_versions, key=parse_agy_version_key, reverse=True)
            uvers = []
            for u in p.get("usernames") or []:
                inst = u in self.agy_installed
                uvers.append(
                    {
                        "username": u,
                        "installed": inst,
                        "version": self.agy_user_versions.get(u, self.agy_default_version) if inst else "",
                        "auto_update": self.agy_auto_update.get(u, True),
                    }
                )
            return {
                "default_version": self.agy_default_version,
                "seed_present": True,
                "versions": [
                    {
                        "version": v,
                        "is_default": v == self.agy_default_version,
                        "size": 331_633_640,
                        "source": "upstream" if v == "1.5.32" else "seed",
                        "installed_at": "2026-12-17T00:00:00+00:00",
                    }
                    for v in ordered
                ],
                "upstream": {
                    "ok": True,
                    "platform": "linux_arm64",
                    "latest_version": self.agy_upstream_version,
                    "cached": self.agy_upstream_version in self.agy_cached_versions,
                    "update_available": parse_agy_version_key(self.agy_upstream_version)
                    > parse_agy_version_key(self.agy_default_version),
                    "checked_at": "2026-12-17T00:00:00+00:00",
                    "error": "",
                },
                "user_versions": uvers,
            }
        if action == "agy.versions.pull":
            if self.agy_upstream_version not in self.agy_cached_versions:
                self.agy_cached_versions.append(self.agy_upstream_version)
            if p.get("set_default", True):
                self.agy_default_version = self.agy_upstream_version
            res = self.call("agy.versions.list", {})
            res["pulled_version"] = self.agy_upstream_version
            res["log"] = f"Pulled {self.agy_upstream_version}"
            return res
        if action == "agy.versions.set_default":
            from web.app.worker_client import WorkerError
            ver = p["version"]
            if ver not in self.agy_cached_versions:
                raise WorkerError("Version not cached")
            self.agy_default_version = ver
            return self.call("agy.versions.list", {})
        if action == "agy.versions.remove":
            from web.app.worker_client import WorkerError
            ver = p["version"]
            if ver == self.agy_default_version:
                raise WorkerError("Cannot remove active default version")
            self.agy_cached_versions = [v for v in self.agy_cached_versions if v != ver]
            return self.call("agy.versions.list", {})
        if action == "agy.read_settings":
            obj = self.agy_settings.get(p["username"], {})
            import json
            return {"username": p["username"], "settings": obj, "raw": json.dumps(obj, indent=2) + "\n"}
        if action == "agy.write_settings":
            import json
            obj = json.loads(p["content_json"])
            self.agy_settings[p["username"]] = obj
            return {"username": p["username"], "settings": obj, "raw": json.dumps(obj, indent=2) + "\n"}
        if action == "screen.list":
            uname = p["username"]
            sess = list(getattr(self, "screen_sessions", {}).get(uname, []))
            return {
                "username": uname,
                "installed": True,
                "linger": True,
                "home_dir": f"/mnt/data/home/{uname}",
                "sessions": sess,
            }
        if action == "screen.create":
            uname = p["username"]
            name = p["name"]
            store = getattr(self, "screen_sessions", None)
            if store is None:
                store = {}
                self.screen_sessions = store
            items = store.setdefault(uname, [])
            item = {
                "id": f"{5000 + len(items)}.{name}",
                "pid": 5000 + len(items),
                "name": name,
                "state": "detached",
                "state_label": "Detached",
                "created_at": "12/20/26 10:00:00",
                "uptime_sec": 1,
                "rss_bytes": 4096000,
                "cwd": p.get("cwd") or f"/mnt/data/home/{uname}",
                "foreground_cmd": p.get("command") or "/bin/bash -l",
                "child_count": 1,
            }
            items.append(item)
            return {"created": True, "name": name, "session": item, "sessions": list(items)}
        if action == "screen.kill":
            uname = p["username"]
            sid = p["session"]
            store = getattr(self, "screen_sessions", {})
            store[uname] = [s for s in store.get(uname, []) if sid not in (s["id"], s["name"])]
            return {"killed": True, "session": sid}
        if action == "screen.detach":
            return {"detached": True, "session": p["session"]}
        if action == "screen.send":
            return {"sent": True, "session": p["session"], "bytes": len(p["text"])}
        if action == "screen.capture":
            return {"session": p["session"], "lines": p.get("lines", 200), "content": "mock screen output"}
        if action == "screen.wipe":
            return {"wiped": True, "output": "", "sessions": []}
        if action == "systemd.list":
            sc = p["scope"]
            key = ("user", p.get("username")) if sc == "user" else ("system", None)
            store = getattr(self, "sd_units", {})
            units = list(store.get(key, []))
            return {
                "scope": sc,
                "username": p.get("username"),
                "linger": True,
                "bus_active": True,
                "custom_dir": "/etc/systemd/system" if sc == "system" else f"/mnt/data/home/{p.get('username')}/.config/systemd/user",
                "summary": {"total": len(units), "active": sum(1 for u in units if u["active_state"] == "active"), "failed": 0, "inactive": 0, "custom": len(units), "enabled": len(units)},
                "units": units,
            }
        if action == "systemd.save_unit":
            sc = p["scope"]
            key = ("user", p.get("username")) if sc == "user" else ("system", None)
            store = getattr(self, "sd_units", None)
            if store is None:
                store = {}
                self.sd_units = store
            rec = {
                "unit": p["unit"],
                "description": "Custom",
                "load_state": "loaded",
                "active_state": "active" if p.get("start") else "inactive",
                "sub_state": "running" if p.get("start") else "dead",
                "unit_file_state": "enabled" if p.get("enable") else "disabled",
                "main_pid": 7777 if p.get("start") else None,
                "memory_bytes": 2048000 if p.get("start") else None,
                "active_since": "",
                "fragment_path": f"/custom/{p['unit']}",
                "transient": False,
                "is_custom": True,
                "editable": True,
                "deletable": True,
                "is_critical": False,
                "is_self_locked": False,
                "_content": p["content"],
            }
            cur = [u for u in store.get(key, []) if u["unit"] != p["unit"]]
            cur.append(rec)
            store[key] = cur
            return {"saved": True, "scope": sc, "unit": p["unit"], "path": rec["fragment_path"], "applied": []}
        if action == "systemd.inspect":
            sc = p["scope"]
            key = ("user", p.get("username")) if sc == "user" else ("system", None)
            cur = getattr(self, "sd_units", {}).get(key, [])
            rec = next((u for u in cur if u["unit"] == p["unit"]), None)
            return {
                "scope": sc,
                "unit": p["unit"],
                "record": rec or {"unit": p["unit"], "active_state": "inactive"},
                "properties": {},
                "content": rec.get("_content", "") if rec else "",
                "is_custom": bool(rec),
                "editable": bool(rec),
                "deletable": bool(rec),
                "is_critical": False,
                "is_self_locked": False,
            }
        if action == "systemd.action":
            return {"ok": True, "scope": p["scope"], "op": p["op"], "unit": p.get("unit")}
        if action == "systemd.logs":
            return {"scope": p["scope"], "unit": p["unit"], "lines": p.get("lines", 200), "content": "log line 1"}
        if action == "systemd.delete_unit":
            sc = p["scope"]
            key = ("user", p.get("username")) if sc == "user" else ("system", None)
            store = getattr(self, "sd_units", {})
            store[key] = [u for u in store.get(key, []) if u["unit"] != p["unit"]]
            return {"deleted": True, "scope": sc, "unit": p["unit"]}
        if action == "systemd.linger":
            return {"username": p["username"], "enabled": bool(p["enabled"]), "linger": bool(p["enabled"]), "bus_active": True}
        if action == "node.versions.list":
            vers = list(getattr(self, "node_vers", ["22.14.0"]))
            return {
                "arch": "arm64",
                "versions_dir": "/mnt/data/upanel-node-versions",
                "system_node": {"installed": True, "version": "20.19.2", "npm_version": "9.2.0", "bin_dir": "/usr/bin", "path": "/usr/bin/node"},
                "installed": [{"version": v, "bin_dir": f"/mnt/data/upanel-node-versions/{v}/bin", "node_path": f"/mnt/data/upanel-node-versions/{v}/bin/node", "has_npm": True, "installed_at": "2026-12-20T00:00:00+00:00"} for v in vers],
                "upstream": {"ok": True, "arch": "arm64", "releases": [{"version": "22.14.0", "major": 22, "lts": "Jod", "installed": "22.14.0" in vers}], "error": ""},
            }
        if action == "node.versions.install":
            vers = getattr(self, "node_vers", None)
            if vers is None:
                vers = ["22.14.0"]
                self.node_vers = vers
            if p["version"] not in vers:
                vers.append(p["version"])
            return {"installed": True, "version": p["version"], "log": f"Installed Node v{p['version']}"}
        if action == "node.versions.remove":
            self.node_vers = [v for v in getattr(self, "node_vers", ["22.14.0"]) if v != p["version"]]
            return {"removed": True, "version": p["version"], "installed": []}
        if action == "node.user.status":
            uname = p["username"]
            defv = getattr(self, "node_user_def", {}).get(uname, "system")
            vers = list(getattr(self, "node_vers", ["22.14.0"]))
            return {
                "username": uname,
                "home_dir": f"/mnt/data/home/{uname}",
                "default_version": defv,
                "effective_version": "20.19.2" if defv == "system" else defv,
                "effective_bin_dir": "/usr/bin",
                "system_node": {"installed": True, "version": "20.19.2", "npm_version": "9.2.0", "bin_dir": "/usr/bin", "path": "/usr/bin/node"},
                "installed_versions": [{"version": v, "bin_dir": f"/mnt/data/upanel-node-versions/{v}/bin"} for v in vers],
            }
        if action == "node.user.set_default":
            d = getattr(self, "node_user_def", None)
            if d is None:
                d = {}
                self.node_user_def = d
            d[p["username"]] = p["version"]
            return self.call("node.user.status", {"username": p["username"]})
        if action == "node.inspect_dir":
            return {
                "cwd": p["cwd"] or f"/mnt/data/home/{p['username']}",
                "exists": True,
                "has_package_json": True,
                "package_name": "demo-api",
                "scripts": {"start": "node server.js", "build": "npm run compile"},
                "detected_pm": "npm",
                "suggested_name": "demo-api",
                "suggested_start_cmd": "npm run start",
                "suggested_build_cmd": "npm run build",
            }
        if action == "node.app.sync":
            unit = f"upanel-node-{p['name']}.service"
            return {
                "synced": True,
                "unit_name": unit,
                "cwd": p["cwd"],
                "node_version": p["node_version"],
                "record": {"active_state": "active" if p.get("start_now") else "inactive", "sub_state": "running", "main_pid": 8800, "memory_bytes": 12345678},
            }
        if action == "node.app.status_batch":
            return {
                "username": p["username"],
                "statuses": {
                    u: {"unit": u, "active_state": "active", "sub_state": "running", "main_pid": 8800, "memory_bytes": 12345678, "active_since": ""}
                    for u in (p.get("unit_names") or [])
                },
            }
        if action == "node.app.action":
            return {"ok": True, "op": p["op"], "unit": p["unit_name"]}
        if action == "node.app.logs":
            return {"unit": p["unit_name"], "lines": p.get("lines", 200), "content": "node app listening"}
        if action == "node.app.run_cmd":
            return {"ok": True, "exit_code": 0, "log": f"$ {p['command']}\ndone"}
        if action == "node.app.delete":
            return {"deleted": True, "unit": p["unit_name"]}
        if action == "files.list":
            sc = p["scope"]
            root = "/" if sc == "system" else f"/mnt/data/home/{p['username']}"
            cur = p.get("path") or root
            fmap = getattr(self, "mock_files", {})
            entries = [
                {"name": name, "path": f"{cur.rstrip('/')}/{name}", "rel_path": f"/{name}", "kind": "file", "size": len(data), "mtime": "2026-12-20T00:00:00+00:00", "mode_octal": "0644", "mode_rwx": "-rw-r--r--", "owner": p.get("username") or "root", "group": p.get("username") or "root", "is_symlink": False, "link_target": "", "is_text": True, "is_image": False, "is_archive": False}
                for (k_sc, name), data in fmap.items()
                if k_sc == (sc, p.get("username"))
            ]
            return {"scope": sc, "root": root, "path": cur, "rel_path": "/", "parent_path": None, "breadcrumbs": [{"label": "~" if sc == "user" else "/", "path": root}], "has_package_json": False, "disk": {"total": 1000, "used": 100, "free": 900}, "total": len(entries), "entries": entries}
        if action == "files.touch":
            fmap = getattr(self, "mock_files", None)
            if fmap is None:
                fmap = {}
                self.mock_files = fmap
            fmap[(p["scope"], p.get("username")), p["name"]] = (p.get("content") or "").encode("utf-8")
            return {"created": True, "path": f"/mnt/data/home/{p.get('username')}/{p['name']}"}
        if action == "files.write":
            fmap = getattr(self, "mock_files", None)
            if fmap is None:
                fmap = {}
                self.mock_files = fmap
            fname = p["path"].split("/")[-1]
            fmap[(p["scope"], p.get("username")), fname] = p["content"].encode("utf-8")
            return {"saved": True, "path": p["path"], "size": len(p["content"])}
        if action == "files.read":
            fname = p["path"].split("/")[-1]
            data = getattr(self, "mock_files", {}).get(((p["scope"], p.get("username")), fname), b"")
            return {"path": p["path"], "name": fname, "size": len(data), "is_binary": False, "content": data.decode("utf-8"), "mode_octal": "0644"}
        if action == "files.stat":
            fname = p["path"].split("/")[-1]
            data = getattr(self, "mock_files", {}).get(((p["scope"], p.get("username")), fname), b"")
            return {"name": fname, "path": p["path"], "kind": "file", "size": len(data)}
        if action == "files.read_chunk":
            fname = p["path"].split("/")[-1]
            data = getattr(self, "mock_files", {}).get(((p["scope"], p.get("username")), fname), b"")
            off = int(p.get("offset", 0))
            chunk = data[off : off + int(p.get("length", 524288))]
            return {"data_b64": base64.b64encode(chunk).decode("ascii"), "bytes_read": len(chunk), "offset": off, "total_size": len(data), "eof": (off + len(chunk)) >= len(data)}
        if action == "files.upload_begin":
            up = getattr(self, "mock_uploads", None)
            if up is None:
                up = {}
                self.mock_uploads = up
            uid = f"up-{len(up) + 1}"
            up[uid] = {"scope": p["scope"], "username": p.get("username"), "name": p["filename"], "buf": bytearray()}
            return {"upload_id": uid, "dest_path": f"/{p['filename']}"}
        if action == "files.upload_chunk":
            self.mock_uploads[p["upload_id"]]["buf"].extend(base64.b64decode(p["data_b64"]))
            return {"ok": True, "size": len(self.mock_uploads[p["upload_id"]]["buf"])}
        if action == "files.upload_finish":
            item = self.mock_uploads.pop(p["upload_id"])
            fmap = getattr(self, "mock_files", None)
            if fmap is None:
                fmap = {}
                self.mock_files = fmap
            fmap[(item["scope"], item["username"]), item["name"]] = bytes(item["buf"])
            return {"uploaded": True, "path": f"/{item['name']}", "size": len(item["buf"])}
        if action == "files.delete":
            return {"deleted": list(p["paths"]), "count": len(p["paths"])}
        if action == "db.instances.status_batch":
            uname = p["username"]
            store = getattr(self, "db_instances", {}).get(uname, {})
            statuses = {}
            for cname in p.get("containers") or []:
                rec = store.get(cname)
                if rec is None:
                    statuses[cname] = {"id": "", "status": "missing", "running": False, "network_ip": ""}
                else:
                    statuses[cname] = {
                        "id": rec["container_id"],
                        "status": rec["status"],
                        "running": rec["status"] == "running",
                        "network_ip": rec["network_ip"],
                    }
            return {"statuses": statuses}
        if action == "db.instances.create":
            from web.app.worker_client import WorkerError
            if getattr(self, "db_create_fail", False):
                raise WorkerError("mock db create failure")
            uname = p["username"]
            cname = p["container_name"]
            store = getattr(self, "db_instances", None)
            if store is None:
                store = {}
                self.db_instances = store
            ustore = store.setdefault(uname, {})
            cid = f"db{len(ustore) + 1:010d}abcdef"
            ustore[cname] = {
                "container_id": cid,
                "status": "running",
                "network_ip": f"172.30.0.{10 + len(ustore)}",
            }
            return {
                "container_id": cid,
                "container_name": cname,
                "data_path": f"/mnt/data/upanel-databases/{uname}/{p['data_subdir']}",
                "status": "running",
                "ready": True,
                "network_ip": ustore[cname]["network_ip"],
                "log": "database ready",
            }
        if action == "db.instances.action":
            uname = p["username"]
            cname = p["container"]
            op = p["op"]
            rec = getattr(self, "db_instances", {}).get(uname, {}).get(cname)
            new_status = "exited" if op == "stop" else "running"
            if rec is not None:
                rec["status"] = new_status
            return {
                "container": cname,
                "op": op,
                "status": new_status,
                "network_ip": rec["network_ip"] if rec else "",
            }
        if action == "db.instances.delete":
            uname = p["username"]
            cname = p["container"]
            getattr(self, "db_instances", {}).get(uname, {}).pop(cname, None)
            return {"deleted": True, "delete_data": bool(p.get("delete_data", False))}
        if action == "db.instances.logs":
            return {"container": p["container"], "tail": p.get("tail", 200), "logs": "2026-12-20T00:00:00Z db ready"}
        if action == "db.instances.inspect":
            return {"id": p["container"], "name": p["container"], "state": {"status": "running", "running": True}, "env": ["PATH=/usr/bin"]}
        if action == "db.databases.list":
            cname = p["container"]
            store = getattr(self, "db_databases", {})
            return {"databases": list(store.get(cname, [{"name": "appdb", "charset": "utf8mb4", "collation": "utf8mb4_unicode_ci", "owner": p["admin_user"], "size_bytes": 8192, "system": False}]))}
        if action == "db.databases.create":
            cname = p["container"]
            store = getattr(self, "db_databases", None)
            if store is None:
                store = {}
                self.db_databases = store
            items = store.setdefault(cname, [])
            items.append({"name": p["database"], "charset": p.get("charset", "utf8mb4"), "collation": p.get("collation", "utf8mb4_unicode_ci"), "owner": p["admin_user"], "size_bytes": 8192, "system": False})
            return {"ok": True, "database": p["database"]}
        if action == "db.databases.delete":
            cname = p["container"]
            store = getattr(self, "db_databases", {})
            store[cname] = [d for d in store.get(cname, []) if d["name"] != p["database"]]
            return {"deleted": True, "database": p["database"]}
        if action == "db.users.list":
            cname = p["container"]
            store = getattr(self, "db_users", {})
            return {"users": list(store.get(cname, [{"user": p["admin_user"], "host": "%", "auth_db": "admin", "roles": [], "grants": [], "system": True}]))}
        if action == "db.users.create":
            cname = p["container"]
            store = getattr(self, "db_users", None)
            if store is None:
                store = {}
                self.db_users = store
            items = store.setdefault(cname, [])
            items.append({"user": p["db_user"], "host": p.get("host", "%"), "auth_db": p.get("auth_db", "admin"), "roles": [], "grants": [], "system": False})
            return {"ok": True, "db_user": p["db_user"]}
        if action == "db.users.delete":
            cname = p["container"]
            store = getattr(self, "db_users", {})
            store[cname] = [u for u in store.get(cname, []) if u["user"] != p["db_user"]]
            return {"deleted": True, "db_user": p["db_user"]}
        if action == "db.users.grant":
            return {"ok": True}
        if action == "db.users.reset_password":
            return {"ok": True}
        if action == "db.user.cleanup_data":
            cleanups = getattr(self, "db_user_cleanups", None)
            if cleanups is None:
                cleanups = []
                self.db_user_cleanups = cleanups
            cleanups.append(p["username"])
            return {"cleaned": True, "username": p["username"]}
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


def test_docker_resources_management_flow(env):
    app, worker, _settings = env
    admin, ah = _login(app, "opsadmin", "AdminPass123!")

    # Provision and activate alice (assigned port range 20100-20199)
    cr = admin.post("/api/admin/users", headers=ah, json={"username": "alice"}).json()
    alice = TestClient(app)
    act = alice.post(
        "/api/auth/activate",
        json={"token": cr["activation_token"], "password": "AlicePassword99!"},
    )
    assert act.status_code == 200
    alh = {"X-CSRF-Token": act.json()["csrf_token"]}
    worker.docker_ready.add("alice")

    # Reject host port outside alice's assigned port range (20100-20199)
    bad_port = alice.post(
        "/api/users/me/docker/containers",
        headers=alh,
        json={
            "name": "web-bad",
            "image": "nginx:1.27-alpine",
            "ports": [{"host_port": 20005, "container_port": 80}],
        },
    )
    assert bad_port.status_code == 400

    # Reject bind mount outside alice's home directory (/mnt/data/home/alice)
    bad_vol = alice.post(
        "/api/users/me/docker/containers",
        headers=alh,
        json={
            "name": "web-escape",
            "image": "nginx:1.27-alpine",
            "volumes": [{"source": "/etc", "target": "/host-etc"}],
        },
    )
    assert bad_vol.status_code == 400

    # Pull image async job
    pj = alice.post(
        "/api/users/me/docker/images/pull",
        headers=alh,
        json={"image": "nginx:1.27-alpine"},
    )
    assert pj.status_code == 200, pj.text
    for _ in range(30):
        jr = alice.get(f"/api/jobs/{pj.json()['job_id']}").json()["job"]
        if jr["status"] in ("succeeded", "failed"):
            break
        time.sleep(0.05)
    assert jr["status"] == "succeeded", jr
    imgs = alice.get("/api/users/me/docker/images").json()["images"]
    assert any(im["ref"] == "nginx:1.27-alpine" for im in imgs)

    # Create custom network
    cn = alice.post(
        "/api/users/me/docker/networks",
        headers=alh,
        json={"name": "app-net", "subnet": "172.30.0.0/24", "gateway": "172.30.0.1"},
    )
    assert cn.status_code == 200, cn.text
    nets = alice.get("/api/users/me/docker/networks").json()["networks"]
    assert {n["name"] for n in nets} == {"bridge", "app-net"}

    # Create container async job within assigned port range & home bind mount
    cc = alice.post(
        "/api/users/me/docker/containers",
        headers=alh,
        json={
            "name": "web",
            "image": "nginx:1.27-alpine",
            "ports": [{"host_port": 20105, "container_port": 80, "protocol": "tcp"}],
            "env": {"APP_MODE": "demo"},
            "volumes": [{"source": "~/html", "target": "/usr/share/nginx/html", "readonly": True}],
            "network": "app-net",
            "restart_policy": "unless-stopped",
        },
    )
    assert cc.status_code == 200, cc.text
    for _ in range(30):
        jr = alice.get(f"/api/jobs/{cc.json()['job_id']}").json()["job"]
        if jr["status"] in ("succeeded", "failed"):
            break
        time.sleep(0.05)
    assert jr["status"] == "succeeded", jr

    containers = alice.get("/api/users/me/docker/containers").json()["containers"]
    assert len(containers) == 1
    cid = containers[0]["short_id"]
    assert containers[0]["host_ports"] == [20105]

    # Container lifecycle, logs, inspect, and network attachment
    assert alice.post(f"/api/users/me/docker/containers/{cid}/stop", headers=alh).status_code == 200
    assert alice.post(f"/api/users/me/docker/containers/{cid}/start", headers=alh).status_code == 200
    assert alice.post(f"/api/users/me/docker/containers/{cid}/restart", headers=alh).status_code == 200
    logs_res = alice.get(f"/api/users/me/docker/containers/{cid}/logs?tail=100")
    assert logs_res.status_code == 200 and "ready" in logs_res.json()["logs"]
    insp_res = alice.get(f"/api/users/me/docker/containers/{cid}/inspect")
    assert insp_res.status_code == 200 and insp_res.json()["state"]["running"] is True

    assert (
        alice.post(
            "/api/users/me/docker/networks/app-net/attachments",
            headers=alh,
            json={"container": cid, "op": "connect"},
        ).status_code
        == 200
    )
    assert (
        alice.post(
            "/api/users/me/docker/networks/app-net/attachments",
            headers=alh,
            json={"container": cid, "op": "disconnect"},
        ).status_code
        == 200
    )

    # Isolation: alice cannot view opsadmin's containers, but opsadmin can view alice's
    assert alice.get("/api/users/opsadmin/docker/containers").status_code == 403
    assert admin.get("/api/users/alice/docker/containers").status_code == 200

    # Cleanup container, network, and image
    assert alice.delete(f"/api/users/me/docker/containers/{cid}?force=true", headers=alh).status_code == 200
    assert alice.get("/api/users/me/docker/containers").json()["containers"] == []

    assert alice.post("/api/users/me/docker/networks/prune", headers=alh).status_code == 200
    assert alice.delete("/api/users/me/docker/networks/app-net", headers=alh).status_code == 200

    assert alice.post("/api/users/me/docker/images/prune", headers=alh).status_code == 200
    assert (
        alice.delete("/api/users/me/docker/images?ref=nginx:1.27-alpine&force=true", headers=alh).status_code
        == 200
    )
    assert alice.get("/api/users/me/docker/images").json()["images"] == []


def test_agy_version_management_and_rollout_flow(env):
    app, _worker, _settings = env
    admin, ah = _login(app, "opsadmin", "AdminPass123!")

    # Provision and activate alice
    cr = admin.post("/api/admin/users", headers=ah, json={"username": "alice"}).json()
    alice = TestClient(app)
    act = alice.post(
        "/api/auth/activate",
        json={"token": cr["activation_token"], "password": "AlicePassword99!"},
    )
    assert act.status_code == 200
    alh = {"X-CSRF-Token": act.json()["csrf_token"]}

    # Regular user cannot access admin version catalog
    assert alice.get("/api/admin/agy/versions").status_code == 403

    # Admin inspects host version catalog (1.5.31 default, 1.5.32 upstream update available)
    cat = admin.get("/api/admin/agy/versions?check_upstream=true").json()
    assert cat["default_version"] == "1.5.31"
    assert cat["upstream"]["latest_version"] == "1.5.32"
    assert cat["upstream"]["update_available"] is True

    # Alice installs default 1.5.31 with version lock enabled
    ij = alice.post(
        "/api/users/me/agy/install",
        headers=alh,
        json={"overwrite": True, "version": "1.5.31", "pin_version": True},
    )
    assert ij.status_code == 200, ij.text
    for _ in range(30):
        jr = alice.get(f"/api/jobs/{ij.json()['job_id']}").json()["job"]
        if jr["status"] in ("succeeded", "failed"):
            break
        time.sleep(0.05)
    assert jr["status"] == "succeeded", jr

    st1 = alice.get("/api/users/me/agy?check_upstream=true").json()
    assert st1["version"] == "1.5.31"
    assert st1["auto_update"] is False
    assert st1["update_available"] is True

    # Toggle auto_update back on and read changelog
    au = alice.put("/api/users/me/agy/auto-update", headers=alh, json={"enabled": True})
    assert au.status_code == 200 and au.json()["auto_update"] is True
    chg = alice.get("/api/users/me/agy/changelog?limit=5")
    assert chg.status_code == 200 and chg.json()["entries"][0]["version"] == "1.5.32"

    # Reject malformed version string
    assert (
        alice.post(
            "/api/users/me/agy/install",
            headers=alh,
            json={"version": "../evil"},
        ).status_code
        == 400
    )

    # Alice upgrades to latest (1.5.32)
    uj = alice.post(
        "/api/users/me/agy/install",
        headers=alh,
        json={"overwrite": True, "version": "latest"},
    )
    assert uj.status_code == 200
    for _ in range(30):
        jr = alice.get(f"/api/jobs/{uj.json()['job_id']}").json()["job"]
        if jr["status"] in ("succeeded", "failed"):
            break
        time.sleep(0.05)
    assert jr["status"] == "succeeded", jr
    st2 = alice.get("/api/users/me/agy").json()
    assert st2["version"] == "1.5.32"
    assert st2["update_available"] is False

    # Admin pulls upstream 1.5.32 as default, then switches default back to 1.5.31 and rolls out to installed users
    pj = admin.post("/api/admin/agy/versions/pull", headers=ah, json={"set_default": True})
    assert pj.status_code == 200
    for _ in range(30):
        jr = admin.get(f"/api/jobs/{pj.json()['job_id']}").json()["job"]
        if jr["status"] in ("succeeded", "failed"):
            break
        time.sleep(0.05)
    assert jr["status"] == "succeeded", jr
    assert admin.get("/api/admin/agy/versions").json()["default_version"] == "1.5.32"

    assert (
        admin.post("/api/admin/agy/versions/default", headers=ah, json={"version": "1.5.31"}).status_code
        == 200
    )
    rj = admin.post(
        "/api/admin/agy/versions/rollout",
        headers=ah,
        json={"version": "1.5.31", "pin_version": True},
    )
    assert rj.status_code == 200
    for _ in range(30):
        jr = admin.get(f"/api/jobs/{rj.json()['job_id']}").json()["job"]
        if jr["status"] in ("succeeded", "failed"):
            break
        time.sleep(0.05)
    assert jr["status"] == "succeeded", jr
    st3 = alice.get("/api/users/me/agy").json()
    assert st3["version"] == "1.5.31"
    assert st3["auto_update"] is False

    # Admin deletes non-default cached version 1.5.32 (while deleting active default 1.5.31 fails)
    assert admin.delete("/api/admin/agy/versions/1.5.31", headers=ah).status_code == 400
    assert admin.delete("/api/admin/agy/versions/1.5.32", headers=ah).status_code == 200


def test_telemetry_dashboard_and_grafana_api_flow(env):
    app, _worker, _settings = env
    anon = TestClient(app)
    assert anon.get("/api/telemetry").status_code == 401
    assert anon.get("/api/auth/nginx-verify").status_code == 401

    admin, ah = _login(app, "opsadmin", "AdminPass123!")

    # Nginx auth_request SSO headers for Admin vs Viewer
    v_adm = admin.get("/api/auth/nginx-verify")
    assert v_adm.status_code == 204
    assert v_adm.headers["x-upanel-user"] == "opsadmin"
    assert v_adm.headers["x-upanel-grafana-role"] == "Admin"

    cr = admin.post("/api/admin/users", headers=ah, json={"username": "alice"}).json()
    alice = TestClient(app)
    alice.post(
        "/api/auth/activate",
        json={"token": cr["activation_token"], "password": "AlicePassword99!"},
    )
    v_usr = alice.get("/api/auth/nginx-verify")
    assert v_usr.status_code == 204
    assert v_usr.headers["x-upanel-user"] == "alice"
    assert v_usr.headers["x-upanel-grafana-role"] == "Viewer"

    # Dashboard telemetry endpoint
    tele = alice.get("/api/telemetry?window=15m")
    assert tele.status_code == 200, tele.text
    body = tele.json()
    assert body["more_data_url"] == "/grafana/d/upanel-host/host-telemetry"
    assert body["current"]["cpu"]["total"] == 12.5
    assert len(body["series"]["ts"]) == 3

    # Built-in Grafana / Prometheus external API with Bearer token & rotation
    assert anon.get("/api/grafana").status_code == 401
    assert anon.get("/api/grafana/metrics").status_code == 401

    gf_cfg = admin.get("/api/admin/grafana").json()
    tok1 = gf_cfg["export_token"]
    bh = {"Authorization": f"Bearer {tok1}"}

    assert anon.get("/api/grafana", headers=bh).status_code == 200
    targets = anon.post("/api/grafana/search", headers=bh).json()
    assert "cpu.total" in targets and "network.rx_bps" in targets

    qres = anon.post(
        "/api/grafana/query",
        headers=bh,
        json={"targets": [{"target": "cpu.total"}, {"target": "network.rx_bps"}]},
    )
    assert qres.status_code == 200
    assert len(qres.json()[0]["datapoints"]) == 3

    prom = anon.get("/api/grafana/metrics", headers=bh)
    assert prom.status_code == 200
    assert "upanel_cpu_usage_percent 12.50" in prom.text

    rot = admin.post("/api/admin/grafana/rotate-token", headers=ah).json()
    assert rot["export_token"] != tok1
    assert anon.get("/api/grafana", headers=bh).status_code == 401
    assert anon.get("/api/grafana", headers={"Authorization": f"Bearer {rot['export_token']}"}).status_code == 200


def test_terminal_screen_and_dual_scope_systemd_api(env):
    app, _worker, _settings = env
    admin, ah = _login(app, "opsadmin", "AdminPass123!")

    cr = admin.post("/api/admin/users", headers=ah, json={"username": "alice"}).json()
    alice = TestClient(app)
    act = alice.post(
        "/api/auth/activate",
        json={"token": cr["activation_token"], "password": "AlicePassword99!"},
    ).json()
    al_h = {"X-CSRF-Token": act["csrf_token"]}

    # Screen persistent session lifecycle for alice
    s_init = alice.get("/api/users/me/terminal/sessions")
    assert s_init.status_code == 200
    assert s_init.json()["sessions"] == []

    s_new = alice.post(
        "/api/users/me/terminal/sessions",
        headers=al_h,
        json={"name": "train", "cwd": "~", "command": "python3 train.py"},
    )
    assert s_new.status_code == 200, s_new.text
    sid = s_new.json()["session"]["id"]

    # CSRF-protected WS ticket
    t_no_csrf = alice.post("/api/users/me/terminal/ws-ticket", json={"session": sid})
    assert t_no_csrf.status_code == 403
    t_ok = alice.post("/api/users/me/terminal/ws-ticket", headers=al_h, json={"session": sid})
    assert t_ok.status_code == 200
    assert t_ok.json()["ticket"]

    # Capture, send, detach, kill
    assert "mock screen output" in alice.get(f"/api/users/me/terminal/sessions/{sid}/capture").json()["content"]
    assert alice.post(f"/api/users/me/terminal/sessions/{sid}/send", headers=al_h, json={"text": "ls"}).status_code == 200
    assert alice.post(f"/api/users/me/terminal/sessions/{sid}/detach", headers=al_h).status_code == 200
    assert alice.delete(f"/api/users/me/terminal/sessions/{sid}", headers=al_h).status_code == 200
    assert alice.get("/api/users/me/terminal/sessions").json()["sessions"] == []

    # Regular user cannot access another user's terminal or admin systemd
    assert alice.get("/api/users/opsadmin/terminal/sessions").status_code == 403
    assert alice.get("/api/admin/systemd").status_code == 403

    # User-level systemd lifecycle for alice
    u_save = alice.put(
        "/api/users/me/systemd/units/mybot",
        headers=al_h,
        json={
            "content": "[Unit]\nDescription=Bot\n[Service]\nExecStart=/usr/bin/python3 bot.py\n",
            "enable": True,
            "start": True,
        },
    )
    assert u_save.status_code == 200, u_save.text
    assert u_save.json()["unit"] == "mybot.service"
    assert len(alice.get("/api/users/me/systemd").json()["units"]) == 1
    assert alice.get("/api/users/me/systemd/units/mybot.service").json()["editable"] is True
    assert alice.post("/api/users/me/systemd/units/mybot.service/action", headers=al_h, json={"op": "restart"}).status_code == 200
    assert "log line 1" in alice.get("/api/users/me/systemd/units/mybot.service/logs").json()["content"]
    assert alice.post("/api/users/me/systemd/linger", headers=al_h, json={"enabled": True}).status_code == 200
    assert alice.post("/api/users/me/systemd/daemon-reload", headers=al_h).status_code == 200
    assert alice.delete("/api/users/me/systemd/units/mybot.service", headers=al_h).status_code == 200

    # Admin system-level systemd lifecycle
    a_save = admin.put(
        "/api/admin/systemd/units/custom-daemon.service",
        headers=ah,
        json={
            "content": "[Unit]\nDescription=Daemon\n[Service]\nExecStart=/usr/local/bin/daemon\n",
            "enable": True,
            "start": True,
        },
    )
    assert a_save.status_code == 200, a_save.text
    assert len(admin.get("/api/admin/systemd").json()["units"]) == 1
    assert admin.post("/api/admin/systemd/units/custom-daemon.service/action", headers=ah, json={"op": "reload"}).status_code == 200
    assert admin.get("/api/admin/systemd/units/custom-daemon.service/logs").status_code == 200
    assert admin.delete("/api/admin/systemd/units/custom-daemon.service", headers=ah).status_code == 200


def test_terminal_websocket_bridge_roundtrip(tmp_path):
    import base64
    import socket
    import threading
    from shared.protocol import recv_frame, send_frame

    sock_path = str(tmp_path / "stream_worker.sock")
    token = "stream-test-token-0123456789"
    received_frames = []

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(2)

    def _serve_one():
        conn, _ = srv.accept()
        with conn:
            req = recv_frame(conn)
            received_frames.append(req)
            assert req["action"] == "terminal.attach"
            assert req["token"] == token
            send_frame(
                conn,
                {
                    "id": req["id"],
                    "ok": True,
                    "result": {
                        "attached": True,
                        "session": req["params"]["session"],
                        "name": "dev",
                        "cols": req["params"]["cols"],
                        "rows": req["params"]["rows"],
                    },
                    "error": None,
                },
            )
            send_frame(
                conn,
                {
                    "type": "output",
                    "data": base64.b64encode("你好 screen\r\n".encode("utf-8")).decode("ascii"),
                },
            )
            while True:
                msg = recv_frame(conn)
                received_frames.append(msg)
                if msg.get("type") == "ping":
                    send_frame(conn, {"type": "pong"})
                elif msg.get("type") == "input":
                    send_frame(conn, {"type": "output", "data": msg["data"]})
                elif msg.get("type") == "detach":
                    send_frame(conn, {"type": "exit", "code": 0})
                    break

    t = threading.Thread(target=_serve_one, daemon=True)
    t.start()
    try:
        settings = Settings(
            db_path=str(tmp_path / "ws.db"),
            worker_sock=sock_path,
            worker_token=token,
            base_domain="example.com",
            portal_fqdn="portal.example.com",
            admin_user="opsadmin",
            certbot_email="ops@example.com",
            cookie_secure=False,
        )
        worker = MockWorker()
        worker.socket_path = sock_path
        worker.token = token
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
            conn.commit()

        admin, ah = _login(app, "opsadmin", "AdminPass123!")
        ticket = admin.post(
            "/api/users/me/terminal/ws-ticket",
            headers=ah,
            json={"session": "4242.dev"},
        ).json()["ticket"]

        with admin.websocket_connect(
            f"/api/users/me/terminal/ws?ticket={ticket}&cols=100&rows=30"
        ) as ws:
            ready = ws.receive_json()
            assert ready["type"] == "ready"
            assert ready["session"] == "4242.dev"

            banner = ws.receive_json()
            assert banner["type"] == "output"
            assert base64.b64decode(banner["data"]).decode("utf-8") == "你好 screen\r\n"

            ws.send_json({"type": "ping"})
            assert ws.receive_json() == {"type": "pong"}

            ws.send_json({"type": "resize", "cols": 140, "rows": 42})
            ws.send_json({"type": "input", "data": "uname -a\r"})
            echoed = ws.receive_json()
            assert base64.b64decode(echoed["data"]).decode("utf-8") == "uname -a\r"

            ws.send_json({"type": "detach"})
            done = ws.receive_json()
            assert done["type"] == "exit"

        # Single-use ticket cannot be replayed
        with pytest.raises(Exception):
            with admin.websocket_connect(
                f"/api/users/me/terminal/ws?ticket={ticket}&cols=100&rows=30"
            ):
                pass
        assert any(f.get("type") == "resize" and f.get("cols") == 140 for f in received_frames)
    finally:
        srv.close()
        t.join(timeout=2.0)


def test_node_hosting_and_file_manager_api_flow(env):
    app, _worker, _settings = env
    admin, ah = _login(app, "opsadmin", "AdminPass123!")

    cr = admin.post("/api/admin/users", headers=ah, json={"username": "alice"}).json()
    alice = TestClient(app)
    act = alice.post(
        "/api/auth/activate",
        json={"token": cr["activation_token"], "password": "AlicePassword99!"},
    ).json()
    al_h = {"X-CSRF-Token": act["csrf_token"]}
    port_start = act["user"]["port_start"]

    # Non-admin cannot access admin node versions or admin system files
    assert alice.get("/api/admin/node/versions").status_code == 403
    assert alice.get("/api/admin/files/list").status_code == 403

    # Admin can inspect versions & browse system files
    assert admin.get("/api/admin/node/versions").status_code == 200
    assert admin.get("/api/admin/files/list?path=/").status_code == 200

    # User Node hosting flow: out-of-range port rejected, valid port created
    bad_port = alice.post(
        "/api/users/me/node/apps",
        headers=al_h,
        json={
            "name": "api",
            "cwd": "/mnt/data/home/alice/api",
            "node_version": "22.14.0",
            "start_cmd": "npm run start",
            "port": 9999,
        },
    )
    assert bad_port.status_code == 400

    created = alice.post(
        "/api/users/me/node/apps",
        headers=al_h,
        json={
            "name": "api",
            "cwd": "/mnt/data/home/alice/api",
            "node_version": "22.14.0",
            "package_manager": "npm",
            "start_cmd": "npm run start",
            "build_cmd": "npm run build",
            "port": port_start,
            "env": {"FOO": "bar"},
        },
    )
    assert created.status_code == 200, created.text
    app_id = created.json()["app"]["id"]

    # Admin cannot delete Node v22.14.0 while alice's app pins it
    rm_busy = admin.delete("/api/admin/node/versions/22.14.0", headers=ah)
    assert rm_busy.status_code == 400

    # Overview, action, logs, install/build jobs, and delete
    ov = alice.get("/api/users/me/node").json()
    assert len(ov["apps"]) == 1
    assert ov["apps"][0]["active_state"] == "active"
    assert alice.post(f"/api/users/me/node/apps/{app_id}/action", headers=al_h, json={"op": "restart"}).status_code == 200
    assert "listening" in alice.get(f"/api/users/me/node/apps/{app_id}/logs").json()["content"]
    assert alice.post(f"/api/users/me/node/apps/{app_id}/install", headers=al_h).json()["job_id"]
    assert alice.post(f"/api/users/me/node/apps/{app_id}/build", headers=al_h, json={}).json()["job_id"]
    assert alice.delete(f"/api/users/me/node/apps/{app_id}", headers=al_h).status_code == 200

    # Now version can be removed cleanly
    assert admin.delete("/api/admin/node/versions/22.14.0", headers=ah).status_code == 200

    # File Manager API flow: touch, write, read, upload, download, delete
    assert alice.post("/api/users/me/files/touch", headers=al_h, json={"parent_path": "", "name": "hello.txt"}).status_code == 200
    assert alice.put("/api/users/me/files/write", headers=al_h, json={"path": "/mnt/data/home/alice/hello.txt", "content": "你好文件管理器"}).status_code == 200
    assert alice.get("/api/users/me/files/read?path=/mnt/data/home/alice/hello.txt").json()["content"] == "你好文件管理器"

    up_resp = alice.post(
        "/api/users/me/files/upload",
        headers=al_h,
        data={"dir_path": "", "overwrite": "true"},
        files={"file": ("demo.bin", b"upanel-stream-bytes", "application/octet-stream")},
    )
    assert up_resp.status_code == 200, up_resp.text
    dl_resp = alice.get("/api/users/me/files/download?path=/demo.bin")
    assert dl_resp.status_code == 200
    assert dl_resp.content == b"upanel-stream-bytes"
    assert alice.post("/api/users/me/files/delete", headers=al_h, json={"paths": ["/demo.bin"]}).status_code == 200


def _wait_job(client: TestClient, job_id: str) -> dict[str, Any]:
    jr: dict[str, Any] = {}
    for _ in range(40):
        jr = client.get(f"/api/jobs/{job_id}").json()["job"]
        if jr["status"] in ("succeeded", "failed"):
            return jr
        time.sleep(0.05)
    return jr


def test_database_isolation_network_hostname_and_port_pool(env):
    app, worker, settings = env
    admin, ah = _login(app, "opsadmin", "AdminPass123!")

    # Provision alice (ports 20100-20199) and bob (ports 20200-20299)
    cr_a = admin.post("/api/admin/users", headers=ah, json={"username": "alice"}).json()
    alice = TestClient(app)
    act_a = alice.post(
        "/api/auth/activate",
        json={"token": cr_a["activation_token"], "password": "AlicePassword99!"},
    ).json()
    al_h = {"X-CSRF-Token": act_a["csrf_token"]}

    cr_b = admin.post("/api/admin/users", headers=ah, json={"username": "bob"}).json()
    bob = TestClient(app)
    bob.post("/api/auth/activate", json={"token": cr_b["activation_token"], "password": "BobPassword99!"})

    worker.docker_ready.update({"alice", "bob"})
    worker.networks["alice"] = [
        {"id": "neta1", "short_id": "neta1", "name": "net-a", "driver": "bridge", "builtin": False, "containers": []},
        {"id": "netb1", "short_id": "netb1", "name": "net-b", "driver": "bridge", "builtin": False, "containers": []},
    ]

    # Isolation: alice cannot access bob's databases; admin can delegate for alice
    assert alice.get("/api/users/bob/databases").status_code == 403
    assert admin.get("/api/users/alice/databases").status_code == 200

    # Reject default bridge/host/none networks and localhost hostname
    for bad_net in ("bridge", "host", "none"):
        assert (
            alice.post(
                "/api/users/me/databases",
                headers=al_h,
                json={"engine": "mysql", "docker_network": bad_net, "hostname": "db-main"},
            ).status_code
            == 400
        )
    assert (
        alice.post(
            "/api/users/me/databases",
            headers=al_h,
            json={"engine": "mysql", "docker_network": "net-a", "hostname": "localhost"},
        ).status_code
        == 400
    )

    # Reject out-of-range host port
    assert (
        alice.post(
            "/api/users/me/databases",
            headers=al_h,
            json={
                "engine": "mysql",
                "docker_network": "net-a",
                "hostname": "db-main",
                "expose_host_port": True,
                "host_port": 20050,
            },
        ).status_code
        == 400
    )

    # Create MySQL on net-a with exposed host port 20105
    r1 = alice.post(
        "/api/users/me/databases",
        headers=al_h,
        json={
            "engine": "mysql",
            "tag": "8.4",
            "docker_network": "net-a",
            "hostname": "db-main",
            "name": "Primary MySQL",
            "expose_host_port": True,
            "host_port": 20105,
        },
    )
    assert r1.status_code == 200, r1.text
    db1_id = r1.json()["instance"]["id"]
    assert _wait_job(alice, r1.json()["job_id"])["status"] == "succeeded"

    # Same hostname on same Docker network -> 409
    r_dup_host = alice.post(
        "/api/users/me/databases",
        headers=al_h,
        json={"engine": "postgres", "docker_network": "net-a", "hostname": "db-main"},
    )
    assert r_dup_host.status_code == 409

    # Same hostname on DIFFERENT Docker network -> 200
    r2 = alice.post(
        "/api/users/me/databases",
        headers=al_h,
        json={"engine": "postgres", "docker_network": "net-b", "hostname": "db-main"},
    )
    assert r2.status_code == 200, r2.text
    db2_id = r2.json()["instance"]["id"]
    assert _wait_job(alice, r2.json()["job_id"])["status"] == "succeeded"

    # Cross-module port collision: DB port 20105 cannot be reused by DB, node_apps, or proxy_routes
    assert (
        alice.post(
            "/api/users/me/databases",
            headers=al_h,
            json={
                "engine": "mongo",
                "docker_network": "net-a",
                "hostname": "mongo-1",
                "expose_host_port": True,
                "host_port": 20105,
            },
        ).status_code
        == 409
    )
    assert (
        alice.post(
            "/api/users/me/node/apps",
            headers=al_h,
            json={
                "name": "api-clash",
                "cwd": "/mnt/data/home/alice/api",
                "node_version": "22.14.0",
                "start_cmd": "npm start",
                "port": 20105,
            },
        ).status_code
        == 400
    )

    dom_id = admin.get("/api/domains").json()["domains"][0]["id"]
    assert (
        alice.post(
            "/api/users/me/routes",
            headers=al_h,
            json={"kind": "subdomain", "base_domain_id": dom_id, "subdomain_label": "web1", "target_port": 20106},
        ).status_code
        == 200
    )
    assert (
        alice.post(
            "/api/users/me/databases",
            headers=al_h,
            json={
                "engine": "mongo",
                "docker_network": "net-a",
                "hostname": "mongo-clash",
                "expose_host_port": True,
                "host_port": 20106,
            },
        ).status_code
        == 409
    )

    # Admin cannot shrink alice's port range below active DB host_port (20105)
    shrink = admin.patch(
        "/api/admin/users/alice",
        headers=ah,
        json={"port_start": 20110, "port_end": 20199},
    )
    assert shrink.status_code == 400

    # Delete db1 frees port 20105 for reuse
    assert alice.delete(f"/api/users/me/databases/{db1_id}?delete_data=false", headers=al_h).status_code == 200
    r_reuse = alice.post(
        "/api/users/me/databases",
        headers=al_h,
        json={
            "engine": "mongo",
            "docker_network": "net-a",
            "hostname": "mongo-reused",
            "expose_host_port": True,
            "host_port": 20105,
        },
    )
    assert r_reuse.status_code == 200, r_reuse.text
    assert _wait_job(alice, r_reuse.json()["job_id"])["status"] == "succeeded"

    # Suspend marks running DBs stopped and blocks mutations; delete user cleans DB rows & host data
    assert admin.post("/api/admin/users/alice/suspend", headers=ah).status_code == 200
    with get_conn(settings.db_path) as conn:
        statuses = {
            r["status"]
            for r in conn.execute("SELECT status FROM db_instances WHERE user_id = ?", (act_a["user"]["id"],)).fetchall()
        }
    assert statuses == {"stopped"}
    assert admin.post(f"/api/users/alice/databases/{db2_id}/action", headers=ah, json={"op": "start"}).status_code == 400

    assert admin.delete("/api/admin/users/alice?confirm=alice", headers=ah).status_code == 200
    assert "alice" in getattr(worker, "db_user_cleanups", [])
    with get_conn(settings.db_path) as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM db_instances WHERE user_id = ?", (act_a["user"]["id"],)).fetchone()[0]
        assert cnt == 0


def test_database_creating_reconciliation_credentials_and_in_db_ops(env):
    app, worker, settings = env
    admin, ah = _login(app, "opsadmin", "AdminPass123!")
    worker.docker_ready.add("opsadmin")
    worker.networks["opsadmin"] = [
        {"id": "net01", "short_id": "net01", "name": "db-net", "driver": "bridge", "builtin": False, "containers": []}
    ]

    # Create MySQL, Postgres, and Mongo instances
    created_ids = {}
    for engine, host, port in [
        ("mysql", "mysql-host", 20011),
        ("postgres", "pg-host", None),
        ("mongo", "mongo-host", 20012),
    ]:
        body: dict[str, Any] = {
            "engine": engine,
            "docker_network": "db-net",
            "hostname": host,
            "admin_password": f"Fake{engine.title()}Pass123!",
        }
        if port is not None:
            body["expose_host_port"] = True
            body["host_port"] = port
        resp = admin.post("/api/users/me/databases", headers=ah, json=body)
        assert resp.status_code == 200, resp.text
        inst = resp.json()["instance"]
        created_ids[engine] = inst["id"]
        assert _wait_job(admin, resp.json()["job_id"])["status"] == "succeeded"

    # List endpoint omits admin_password; connection endpoint reveals URIs and external SSH tunnel
    lst = admin.get("/api/users/me/databases").json()
    assert len(lst["instances"]) == 3
    for item in lst["instances"]:
        assert "admin_password" not in item

    conn_pg = admin.get(f"/api/users/me/databases/{created_ids['postgres']}/connection").json()
    assert conn_pg["admin_password"] == "FakePostgresPass123!"
    assert conn_pg["internal"]["host"] == "pg-host"
    assert conn_pg["internal"]["port"] == 5432
    assert conn_pg["external"] is None

    conn_my = admin.get(f"/api/users/me/databases/{created_ids['mysql']}/connection").json()
    assert conn_my["external"]["host"] == "127.0.0.1"
    assert conn_my["external"]["port"] == 20011
    assert "-L 20011:127.0.0.1:20011" in conn_my["external"]["ssh_tunnel"]

    # Lifecycle & logs
    assert admin.post(f"/api/users/me/databases/{created_ids['mysql']}/action", headers=ah, json={"op": "stop"}).status_code == 200
    assert admin.post(f"/api/users/me/databases/{created_ids['mysql']}/action", headers=ah, json={"op": "start"}).status_code == 200
    assert "db ready" in admin.get(f"/api/users/me/databases/{created_ids['mysql']}/logs?tail=50").json()["logs"]

    # In-DB operations: databases, users, grants, reset-password
    mid = created_ids["mysql"]
    pid = created_ids["postgres"]
    mgid = created_ids["mongo"]

    assert admin.post(f"/api/users/me/databases/{mid}/dbs", headers=ah, json={"database": "orders"}).status_code == 200
    assert any(d["name"] == "orders" for d in admin.get(f"/api/users/me/databases/{mid}/dbs").json()["databases"])
    assert admin.delete(f"/api/users/me/databases/{mid}/dbs/orders", headers=ah).status_code == 200

    assert (
        admin.post(
            f"/api/users/me/databases/{mid}/users",
            headers=ah,
            json={"db_user": "svc_app", "db_password": "FakeSvcPassword123!", "host": "%", "database": "appdb", "privileges": "read_write"},
        ).status_code
        == 200
    )
    assert any(u["user"] == "svc_app" for u in admin.get(f"/api/users/me/databases/{mid}/users").json()["users"])
    assert (
        admin.post(
            f"/api/users/me/databases/{mid}/users/grants",
            headers=ah,
            json={"db_user": "svc_app", "host": "%", "database": "*", "privileges": "read", "op": "grant"},
        ).status_code
        == 200
    )
    assert admin.delete(f"/api/users/me/databases/{mid}/users/svc_app?host=%25", headers=ah).status_code == 200

    # Password reset syncs admin_password ONLY for root@% (mysql), postgres (postgres), root@admin (mongo)
    r_my_local = admin.post(
        f"/api/users/me/databases/{mid}/users/reset-password",
        headers=ah,
        json={"db_user": "root", "host": "127.0.0.1", "new_password": "FakeLocalOnlyPw123!"},
    )
    assert r_my_local.status_code == 200 and r_my_local.json()["synced_admin"] is False
    assert admin.get(f"/api/users/me/databases/{mid}/connection").json()["admin_password"] == "FakeMysqlPass123!"

    r_my_adm = admin.post(
        f"/api/users/me/databases/{mid}/users/reset-password",
        headers=ah,
        json={"db_user": "root", "host": "%", "new_password": "FakeSyncedMysql123!"},
    )
    assert r_my_adm.status_code == 200 and r_my_adm.json()["synced_admin"] is True
    assert admin.get(f"/api/users/me/databases/{mid}/connection").json()["admin_password"] == "FakeSyncedMysql123!"

    r_pg_adm = admin.post(
        f"/api/users/me/databases/{pid}/users/reset-password",
        headers=ah,
        json={"db_user": "postgres", "new_password": "FakeSyncedPg123!"},
    )
    assert r_pg_adm.status_code == 200 and r_pg_adm.json()["synced_admin"] is True
    assert admin.get(f"/api/users/me/databases/{pid}/connection").json()["admin_password"] == "FakeSyncedPg123!"

    r_mg_app = admin.post(
        f"/api/users/me/databases/{mgid}/users/reset-password",
        headers=ah,
        json={"db_user": "root", "auth_db": "appdb", "new_password": "FakeNonAdminMongo123!"},
    )
    assert r_mg_app.status_code == 200 and r_mg_app.json()["synced_admin"] is False
    assert admin.get(f"/api/users/me/databases/{mgid}/connection").json()["admin_password"] == "FakeMongoPass123!"

    r_mg_adm = admin.post(
        f"/api/users/me/databases/{mgid}/users/reset-password",
        headers=ah,
        json={"db_user": "root", "auth_db": "admin", "new_password": "FakeSyncedMongo123!"},
    )
    assert r_mg_adm.status_code == 200 and r_mg_adm.json()["synced_admin"] is True
    assert admin.get(f"/api/users/me/databases/{mgid}/connection").json()["admin_password"] == "FakeSyncedMongo123!"

    # Audit logs must never store DB passwords
    audit_blob = str(admin.get("/api/admin/audit").json()["logs"])
    for secret in (
        "FakeMysqlPass123!",
        "FakeSyncedMysql123!",
        "FakeSvcPassword123!",
        "FakeSyncedPg123!",
        "FakeSyncedMongo123!",
    ):
        assert secret not in audit_blob

    # Stuck "creating" reconciliation & active-create deletion protection
    now = utc_now()
    with get_conn(settings.db_path) as conn:
        uid = conn.execute("SELECT id FROM users WHERE username = 'opsadmin'").fetchone()["id"]
        conn.execute(
            """
            INSERT INTO db_instances
                (user_id, name, container_name, container_id, engine, tag, image,
                 docker_network, hostname, container_port, host_port, bind_ip,
                 data_subdir, data_path, admin_user, admin_password, initial_db,
                 status, created_at, updated_at)
            VALUES (?, 'stuck', 'upanel-db-mysql-stuck-000111', '', 'mysql', '8.4', 'mysql:8.4',
                    'db-net', 'stuck-db', 3306, NULL, '127.0.0.1',
                    'mysql-stuck-000111', '/mnt/data/upanel-databases/opsadmin/mysql-stuck-000111',
                    'root', 'FakeStuckPass123!', '', 'creating', ?, ?)
            """,
            (uid, now, now),
        )
        stuck_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute(
            """
            INSERT INTO db_instances
                (user_id, name, container_name, container_id, engine, tag, image,
                 docker_network, hostname, container_port, host_port, bind_ip,
                 data_subdir, data_path, admin_user, admin_password, initial_db,
                 status, created_at, updated_at)
            VALUES (?, 'active-create', 'upanel-db-mysql-act-000222', '', 'mysql', '8.4', 'mysql:8.4',
                    'db-net', 'active-db', 3306, NULL, '127.0.0.1',
                    'mysql-act-000222', '/mnt/data/upanel-databases/opsadmin/mysql-act-000222',
                    'root', 'FakeActivePass123!', '', 'creating', ?, ?)
            """,
            (uid, now, now),
        )
        active_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute(
            """
            INSERT INTO jobs (id, target_user_id, actor_user_id, action, status, created_at)
            VALUES ('job-active-db-create', ?, ?, 'db.instance.create', 'running', ?)
            """,
            (uid, uid, now),
        )
        conn.commit()

    # Delete while active create job is running -> 409
    assert admin.delete(f"/api/users/me/databases/{active_id}", headers=ah).status_code == 409

    # Finish active job and verify stuck row reconciles to 'error' on GET ""
    with get_conn(settings.db_path) as conn:
        conn.execute("UPDATE jobs SET status = 'failed' WHERE id = 'job-active-db-create'")
        conn.commit()

    by_id = {it["id"]: it for it in admin.get("/api/users/me/databases").json()["instances"]}
    assert by_id[stuck_id]["status"] == "error"
    assert admin.delete(f"/api/users/me/databases/{stuck_id}?delete_data=true", headers=ah).status_code == 200


def test_static_assets_v12_no_cdn_and_hygiene():
    from pathlib import Path
    import re

    root = Path(__file__).resolve().parent.parent
    index_html = (root / "web" / "static" / "index.html").read_text(encoding="utf-8")
    m_css = re.search(r"/static/app\.css\?v=(\d+)", index_html)
    m_js = re.search(r"/static/app\.js\?v=(\d+)", index_html)
    assert m_css and int(m_css.group(1)) >= 13
    assert m_js and int(m_js.group(1)) >= 13
    assert "http://" not in index_html and "https://" not in index_html

    app_js = (root / "web" / "static" / "app.js").read_text(encoding="utf-8")
    assert "viewDatabases" in app_js
    assert '"databases"' in app_js or "'databases'" in app_js
    assert "/recreate" in app_js
    assert "dcc-hostname" in app_js


def test_docker_container_hostname_and_recreate_api(env):
    app, worker, _settings = env
    admin, ah = _login(app, "opsadmin", "AdminPass123!")
    cr = admin.post("/api/admin/users", headers=ah, json={"username": "bob"}).json()
    bob = TestClient(app)
    act = bob.post(
        "/api/auth/activate",
        json={"token": cr["activation_token"], "password": "BobPassword99!"},
    ).json()
    bh = {"X-CSRF-Token": act["csrf_token"]}
    p_start = act["user"]["port_start"]

    # Invalid hostname rejected
    bad_h = bob.post(
        "/api/users/me/docker/containers",
        headers=bh,
        json={"image": "nginx:1.27-alpine", "hostname": "localhost"},
    )
    assert bad_h.status_code == 400

    # Create with hostname
    ok_c = bob.post(
        "/api/users/me/docker/containers",
        headers=bh,
        json={
            "name": "web1",
            "hostname": "web-node-1",
            "image": "nginx:1.27-alpine",
            "network": "appnet",
            "ports": [{"bind_ip": "127.0.0.1", "host_port": p_start, "container_port": 80, "protocol": "tcp"}],
        },
    )
    assert ok_c.status_code == 200, ok_c.text

    # Recreate with updated hostname + pull_image
    rec = bob.post(
        "/api/users/me/docker/containers/web1/recreate",
        headers=bh,
        json={"hostname": "web-node-2", "pull_image": True},
    )
    assert rec.status_code == 200, rec.text
    assert rec.json()["job_id"]
    assert any(
        a == "docker.containers.recreate" and params.get("hostname") == "web-node-2"
        for a, params in worker.calls
    )


def test_reverse_proxy_sso_full_flow_and_migration(tmp_path):
    from urllib.parse import parse_qs, urlsplit
    import sqlite3
    from web.app.db import init_db

    # 1. Verify legacy DB without SSO columns migrates cleanly via init_db()
    legacy_db = str(tmp_path / "legacy.db")
    lconn = sqlite3.connect(legacy_db)
    lconn.executescript(
        """
        CREATE TABLE proxy_routes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            base_domain_id INTEGER,
            subdomain_label TEXT,
            fqdn TEXT NOT NULL UNIQUE,
            target_port INTEGER NOT NULL,
            websocket INTEGER NOT NULL DEFAULT 1,
            client_max_body TEXT NOT NULL DEFAULT '100m',
            tls_enabled INTEGER NOT NULL DEFAULT 1,
            cert_status TEXT NOT NULL DEFAULT 'none',
            cert_expires_at TEXT,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
    )
    lconn.commit()
    lconn.close()
    init_db(legacy_db)
    lconn2 = sqlite3.connect(legacy_db)
    cols = {r[1] for r in lconn2.execute("PRAGMA table_info(proxy_routes)").fetchall()}
    lconn2.close()
    assert {"sso_enabled", "sso_mode", "sso_allowed_users", "sso_bypass_paths"} <= cols

    # 2. Spin up full app with admin + alice + bob
    db_path = str(tmp_path / "sso.db")
    settings = Settings(
        db_path=db_path,
        worker_sock=str(tmp_path / "w.sock"),
        worker_token="tok",
        base_domain="example.com",
        portal_fqdn="portal.example.com",
        admin_user="opsadmin",
        cookie_secure=False,
    )
    worker = MockWorker()
    app = create_app(settings=settings, worker=worker)
    now = utc_now()
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO users
                (username, display_name, email, role, status, is_existing_os,
                 home_dir, port_start, port_end, password_hash, created_at, updated_at)
            VALUES ('opsadmin', 'Ops Admin', 'ops@example.com', 'superadmin', 'active', 1,
                    '/mnt/data/home/opsadmin', 20000, 20099, ?, ?, ?)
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

    admin, ah = _login(app, "opsadmin", "AdminPass123!")
    d_list = admin.get("/api/domains").json()["domains"]
    bd_id = d_list[0]["id"]

    # Create alice and bob
    c_alice = admin.post(
        "/api/admin/users",
        headers=ah,
        json={"username": "alice", "email": "alice@example.com"},
    ).json()
    alice = TestClient(app)
    a_act = alice.post(
        "/api/auth/activate",
        json={"token": c_alice["activation_token"], "password": "AlicePass123!"},
    ).json()
    a_hdr = {"X-CSRF-Token": a_act["csrf_token"]}
    alice_port = a_act["user"]["port_start"]

    c_bob = admin.post(
        "/api/admin/users",
        headers=ah,
        json={"username": "bob", "email": "bob@example.com"},
    ).json()
    bob = TestClient(app)
    bob.post(
        "/api/auth/activate",
        json={"token": c_bob["activation_token"], "password": "BobPassword123!"},
    )

    # Alice creates an SSO-protected route on example.com
    r1_resp = alice.post(
        "/api/users/me/routes",
        headers=a_hdr,
        json={
            "kind": "subdomain",
            "base_domain_id": bd_id,
            "subdomain_label": "app1",
            "target_port": alice_port,
            "sso_enabled": True,
            "sso_mode": "owner_or_admin",
            "sso_bypass_paths": ["/health", "/api/webhook"],
        },
    )
    assert r1_resp.status_code == 200, r1_resp.text
    r1 = r1_resp.json()["route"]
    assert r1["sso_enabled"] is True
    assert r1["sso_mode"] == "owner_or_admin"
    assert r1["sso_bypass_paths"] == ["/health", "/api/webhook"]
    assert worker.routes[r1["id"]]["sso_enabled"] is True

    # Alice creates a SECOND SSO-protected route on a custom domain (cross-domain SSO test)
    r2_resp = alice.post(
        "/api/users/me/routes",
        headers=a_hdr,
        json={
            "kind": "custom",
            "custom_domain": "other-app.custom.test",
            "target_port": alice_port + 1,
            "sso_enabled": True,
            "sso_mode": "all_users",
        },
    )
    assert r2_resp.status_code == 200, r2_resp.text
    r2 = r2_resp.json()["route"]

    # 3. Unauthenticated Nginx auth_request verify + bypass paths
    anon = TestClient(app)
    v_unauth = anon.get(
        "/api/sso/verify",
        headers={
            "X-Upanel-Route-Id": str(r1["id"]),
            "X-Original-Host": "app1.example.com",
            "X-Original-URI": "/dashboard?tab=1",
            "X-Original-Method": "GET",
        },
    )
    assert v_unauth.status_code == 401
    assert v_unauth.headers["x-upanel-orig-method"] == "GET"

    # Bypass path passes WITHOUT identity headers
    v_bypass = anon.get(
        "/api/sso/verify",
        headers={
            "X-Upanel-Route-Id": str(r1["id"]),
            "X-Original-Host": "app1.example.com",
            "X-Original-URI": "/api/webhook/stripe?ok=1",
            "X-Original-Method": "POST",
        },
    )
    assert v_bypass.status_code == 204
    assert "x-upanel-user" not in v_bypass.headers

    # Path traversal must NEVER bypass
    for evil_uri in ("/health/../admin", "/health/%2e%2e/admin", "/health//sub"):
        v_evil = anon.get(
            "/api/sso/verify",
            headers={
                "X-Upanel-Route-Id": str(r1["id"]),
                "X-Original-Host": "app1.example.com",
                "X-Original-URI": evil_uri,
                "X-Original-Method": "GET",
            },
        )
        assert v_evil.status_code == 401

    # 4. Gate behavior: browser navigation -> 302 to /sso/authorize; API/XHR/POST -> 401 JSON
    g_html = anon.get(
        "/api/sso/gate",
        headers={
            "X-Upanel-Route-Id": str(r1["id"]),
            "X-Original-Host": "app1.example.com",
            "X-Original-Proto": "http",
            "X-Original-URI": "/dashboard?tab=1",
            "X-Original-Method": "GET",
            "Accept": "text/html,application/xhtml+xml",
            "Sec-Fetch-Mode": "navigate",
        },
        follow_redirects=False,
    )
    assert g_html.status_code == 302
    auth_loc = g_html.headers["location"]
    assert "/sso/authorize?" in auth_loc
    assert f"route_id={r1['id']}" in auth_loc

    g_api = anon.get(
        "/api/sso/gate",
        headers={
            "X-Upanel-Route-Id": str(r1["id"]),
            "X-Original-Host": "app1.example.com",
            "X-Original-Proto": "http",
            "X-Original-URI": "/api/items",
            "X-Original-Method": "POST",
            "Accept": "application/json",
        },
        follow_redirects=False,
    )
    assert g_api.status_code == 401
    assert "sso_login_url" in g_api.json()

    # 5. Auto-injected SSO Login Page served when unauthenticated
    parsed_auth = urlsplit(auth_loc)
    login_page = anon.get(f"{parsed_auth.path}?{parsed_auth.query}")
    assert login_page.status_code == 200
    assert "app1.example.com" in login_page.text
    assert "/dashboard?tab=1" in login_page.text
    assert "http://" not in login_page.text.replace("http://portal.example.com", "")
    assert "https://cdn" not in login_page.text

    # Wrong password rejected
    bad_login = anon.post(
        "/sso/authorize",
        json={
            "route_id": r1["id"],
            "next": "/dashboard?tab=1",
            "proto": "http",
            "username": "alice",
            "password": "WrongPassword!",
        },
    )
    assert bad_login.status_code == 401

    # Valid login sets portal session cookie and issues single-use callback ticket
    ok_login = anon.post(
        "/sso/authorize",
        json={
            "route_id": r1["id"],
            "next": "/dashboard?tab=1",
            "proto": "http",
            "username": "alice",
            "password": "AlicePass123!",
        },
    )
    assert ok_login.status_code == 200, ok_login.text
    cb_url = ok_login.json()["redirect_url"]
    assert cb_url.startswith("http://app1.example.com/_upanel_sso/callback?ticket=")
    assert settings.cookie_name in anon.cookies

    ticket = parse_qs(urlsplit(cb_url).query)["ticket"][0]

    # Host mismatch on callback rejected (403)
    host_bad = TestClient(app).get(
        f"/api/sso/route/{r1['id']}/callback",
        params={"ticket": ticket},
        headers={"X-Original-Host": "evil.example.com", "X-Original-Proto": "http"},
        follow_redirects=False,
    )
    assert host_bad.status_code == 403

    # Valid callback sets host-only upanel_proxy_sso cookie and redirects to next URI
    app1_client = TestClient(app)
    cb_res = app1_client.get(
        f"/api/sso/route/{r1['id']}/callback",
        params={"ticket": ticket},
        headers={"X-Original-Host": "app1.example.com", "X-Original-Proto": "http"},
        follow_redirects=False,
    )
    assert cb_res.status_code == 302
    assert cb_res.headers["location"] == "/dashboard?tab=1"
    assert settings.sso_cookie_name in app1_client.cookies

    # Replaying the same one-time ticket does NOT grant a cookie
    replay = TestClient(app).get(
        f"/api/sso/route/{r1['id']}/callback",
        params={"ticket": ticket},
        headers={"X-Original-Host": "app1.example.com", "X-Original-Proto": "http"},
        follow_redirects=False,
    )
    assert replay.status_code == 302
    assert "/sso/authorize?" in replay.headers["location"]
    assert settings.sso_cookie_name not in replay.cookies

    # 6. Subsequent auth_request verify passes with identity headers + /me works
    v_ok = app1_client.get(
        "/api/sso/verify",
        headers={
            "X-Upanel-Route-Id": str(r1["id"]),
            "X-Original-Host": "app1.example.com",
            "X-Original-URI": "/dashboard?tab=1",
            "X-Original-Method": "GET",
        },
    )
    assert v_ok.status_code == 204
    assert v_ok.headers["x-upanel-user"] == "alice"
    assert v_ok.headers["x-upanel-role"] == "user"
    assert v_ok.headers["x-upanel-email"] == "alice@example.com"

    me_res = app1_client.get(
        f"/api/sso/route/{r1['id']}/me",
        headers={"X-Original-Host": "app1.example.com"},
    )
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "alice"
    assert me_res.json()["authenticated"] is True

    # 7. True Cross-Domain SSO: `anon` already has portal session -> visiting r2 (custom domain) auto-issues ticket!
    r2_silent = anon.get(
        "/sso/authorize",
        params={"route_id": r2["id"], "next": "/welcome", "proto": "http"},
        follow_redirects=False,
    )
    assert r2_silent.status_code == 302
    assert r2_silent.headers["location"].startswith(
        "http://other-app.custom.test/_upanel_sso/callback?ticket="
    )

    # 8. Policy enforcement: Bob is denied (403) on Alice's owner_or_admin route, allowed after allowlist update
    bob_auth = bob.get(
        "/sso/authorize",
        params={"route_id": r1["id"], "next": "/", "proto": "http"},
        follow_redirects=False,
    )
    assert bob_auth.status_code == 403
    assert "暂无访问权限" in bob_auth.text

    # Add bob to allowlist
    upd = alice.patch(
        f"/api/users/me/routes/{r1['id']}",
        headers=a_hdr,
        json={"sso_mode": "allowlist", "sso_allowed_users": ["bob"]},
    )
    assert upd.status_code == 200
    assert upd.json()["route"]["sso_allowed_users"] == ["bob"]

    bob_ok = bob.get(
        "/sso/authorize",
        params={"route_id": r1["id"], "next": "/shared", "proto": "http"},
        follow_redirects=False,
    )
    assert bob_ok.status_code == 302
    assert "ticket=" in bob_ok.headers["location"]

    # 9. Revoke route SSO sessions -> existing app1_client cookie immediately fails verify
    assert alice.get("/api/users/me/routes").json()["routes"][-1]["sso_active_sessions"] >= 1
    rev = alice.post(f"/api/users/me/routes/{r1['id']}/sso/revoke", headers=a_hdr)
    assert rev.status_code == 200
    assert rev.json()["revoked"] >= 1

    v_after_revoke = app1_client.get(
        "/api/sso/verify",
        headers={
            "X-Upanel-Route-Id": str(r1["id"]),
            "X-Original-Host": "app1.example.com",
            "X-Original-URI": "/dashboard",
            "X-Original-Method": "GET",
        },
    )
    assert v_after_revoke.status_code == 401

    # 10. Portal logout cascades and invalidates newly minted proxy grants too
    t2_res = anon.get(
        "/sso/authorize",
        params={"route_id": r1["id"], "next": "/", "proto": "http"},
        follow_redirects=False,
    )
    t2 = parse_qs(urlsplit(t2_res.headers["location"]).query)["ticket"][0]
    app1_c2 = TestClient(app)
    app1_c2.get(
        f"/api/sso/route/{r1['id']}/callback",
        params={"ticket": t2},
        headers={"X-Original-Host": "app1.example.com", "X-Original-Proto": "http"},
        follow_redirects=False,
    )
    assert app1_c2.get(
        "/api/sso/verify",
        headers={
            "X-Upanel-Route-Id": str(r1["id"]),
            "X-Original-Host": "app1.example.com",
            "X-Original-URI": "/",
            "X-Original-Method": "GET",
        },
    ).status_code == 204

    me_portal = anon.get("/api/auth/me").json()
    anon.post("/api/auth/logout", headers={"X-CSRF-Token": me_portal["csrf_token"]})
    assert app1_c2.get(
        "/api/sso/verify",
        headers={
            "X-Upanel-Route-Id": str(r1["id"]),
            "X-Original-Host": "app1.example.com",
            "X-Original-URI": "/",
            "X-Original-Method": "GET",
        },
    ).status_code == 401

    # 11. Route logout clears cookie and renders confirmation page
    lo = app1_c2.get(
        f"/api/sso/route/{r1['id']}/logout",
        headers={"X-Original-Host": "app1.example.com", "X-Original-Proto": "http"},
    )
    assert lo.status_code == 200
    assert "已退出" in lo.text

    # 12. Turning SSO off updates Nginx payload and removes SSO
    off = alice.patch(
        f"/api/users/me/routes/{r1['id']}",
        headers=a_hdr,
        json={"sso_enabled": False},
    )
    assert off.status_code == 200
    assert off.json()["route"]["sso_enabled"] is False
    assert worker.routes[r1["id"]]["sso_enabled"] is False
