import base64
import os
import subprocess
import pytest

from shared.validators import ValidationError
from worker.config import WorkerConfig
from worker import (
    handlers_agy,
    handlers_docker,
    handlers_metrics,
    handlers_nginx,
    handlers_ssh,
    handlers_user,
)


def _make_cfg(tmp_path, runner=None):
    return WorkerConfig(
        socket_path=str(tmp_path / "worker.sock"),
        worker_token="test-token-0123456789abcdef",
        base_home=str(tmp_path / "home"),
        archive_dir=str(tmp_path / "archives"),
        auth_keys_dir=str(tmp_path / "auth_keys.d"),
        nginx_conf_d=str(tmp_path / "nginx" / "conf.d"),
        certs_dir=str(tmp_path / "certs"),
        letsencrypt_dir=str(tmp_path / "letsencrypt"),
        certbot_webroot=str(tmp_path / "webroot"),
        protected_users=frozenset({"root", "opsadmin"}),
        cmd_runner=runner or (lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "", "")),
        chown_fn=lambda path, uid, gid: None,
    )


def test_ssh_sync_atomic_and_dedup(tmp_path):
    cfg = _make_cfg(tmp_path)
    k1 = f"ssh-ed25519 {base64.b64encode(b'key-one-0123456789abcdef').decode()} laptop"
    k2 = f"ssh-ed25519 {base64.b64encode(b'key-two-0123456789abcdef').decode()} desktop"

    res = handlers_ssh.sync_authorized_keys(cfg, "alice", [k1, k1, k2])
    assert res["count"] == 2
    p = os.path.join(cfg.auth_keys_dir, "alice")
    assert os.stat(p).st_mode & 0o777 == 0o644
    lines = open(p, "r", encoding="utf-8").read().splitlines()
    assert len(lines) == 2
    assert all("laptop" not in ln and "desktop" not in ln for ln in lines)

    # Empty list truncates to 0 bytes
    res_empty = handlers_ssh.sync_authorized_keys(cfg, "alice", [])
    assert res_empty["count"] == 0
    assert open(p, "r", encoding="utf-8").read() == ""


def test_nginx_render_and_rollback_on_test_failure(tmp_path):
    calls = []
    fail_test = {"flag": False}

    def fake_runner(argv, **kw):
        calls.append(list(argv))
        if argv[-2:] == ["nginx", "-t"] and fail_test["flag"]:
            return subprocess.CompletedProcess(argv, 1, "", "syntax error")
        return subprocess.CompletedProcess(argv, 0, "ok", "")

    cfg = _make_cfg(tmp_path, runner=fake_runner)

    # HTTP-only subdomain route
    route = {
        "id": 7,
        "kind": "subdomain",
        "base_domain": "example.com",
        "fqdn": "blog.example.com",
        "target_port": 20001,
        "websocket": True,
        "client_max_body": "50m",
        "tls_enabled": True,
        "enabled": True,
    }
    res = handlers_nginx.sync_route(cfg, {"route": route})
    assert res["active"] is True
    conf_path = os.path.join(cfg.nginx_conf_d, "route-7.conf")
    content_v1 = open(conf_path, "r", encoding="utf-8").read()
    assert "server_name blog.example.com;" in content_v1
    assert "proxy_pass http://127.0.0.1:20001;" in content_v1
    assert "listen 443 ssl;" not in content_v1  # no cert yet

    # Add cert files -> now TLS enabled
    cert_dir = tmp_path / "certs" / "example.com"
    cert_dir.mkdir(parents=True)
    (cert_dir / "fullchain.pem").write_text("CERT")
    (cert_dir / "privkey.pem").write_text("KEY")
    handlers_nginx.sync_route(cfg, {"route": route})
    content_v2 = open(conf_path, "r", encoding="utf-8").read()
    assert "listen 443 ssl;" in content_v2
    assert "/etc/upanel/certs/example.com/fullchain.pem" in content_v2

    # Failing nginx -t rolls back to content_v2
    fail_test["flag"] = True
    route_bad = dict(route, target_port=20002)
    with pytest.raises(RuntimeError, match="nginx configuration test failed"):
        handlers_nginx.sync_route(cfg, {"route": route_bad})
    assert open(conf_path, "r", encoding="utf-8").read() == content_v2

    # Custom domain with letsencrypt cert
    fail_test["flag"] = False
    le_dir = tmp_path / "letsencrypt" / "live" / "app.custom.test"
    le_dir.mkdir(parents=True)
    (le_dir / "fullchain.pem").write_text("LE_CERT")
    (le_dir / "privkey.pem").write_text("LE_KEY")
    custom_route = {
        "id": 9,
        "kind": "custom",
        "fqdn": "app.custom.test",
        "target_port": 20005,
        "websocket": False,
        "client_max_body": "10m",
        "tls_enabled": True,
        "enabled": True,
    }
    handlers_nginx.sync_route(cfg, {"route": custom_route})
    custom_conf = (tmp_path / "nginx" / "conf.d" / "route-9.conf").read_text()
    assert "/etc/letsencrypt/live/app.custom.test/fullchain.pem" in custom_conf
    assert 'proxy_set_header Connection "";' in custom_conf

    # Delete route
    handlers_nginx.delete_route(cfg, 9)
    assert not (tmp_path / "nginx" / "conf.d" / "route-9.conf").exists()


def test_protected_users_cannot_be_suspended_or_deleted(tmp_path):
    cfg = _make_cfg(tmp_path)
    with pytest.raises(ValidationError):
        handlers_user.suspend_user(cfg, "opsadmin")
    with pytest.raises(ValidationError):
        handlers_user.delete_user(cfg, "opsadmin")
    with pytest.raises(ValidationError):
        handlers_user.delete_user(cfg, "root")


def test_real_ssh_keygen_and_openssl_cert_validation(tmp_path):
    import shutil

    cfg = WorkerConfig(
        socket_path=str(tmp_path / "worker.sock"),
        worker_token="test-token-0123456789abcdef",
        certs_dir=str(tmp_path / "certs"),
        chown_fn=lambda path, uid, gid: None,
    )

    if shutil.which("ssh-keygen"):
        key_file = tmp_path / "id_ed25519"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "alice@laptop", "-f", str(key_file)],
            check=True,
            capture_output=True,
        )
        pub_raw = (tmp_path / "id_ed25519.pub").read_text(encoding="utf-8").strip()
        info = handlers_ssh.validate_pubkey(cfg, pub_raw)
        assert info["key_type"] == "ssh-ed25519"
        assert info["fingerprint"].startswith("SHA256:")
        assert info["comment"] == "alice@laptop"

    if shutil.which("openssl"):
        c1, k1 = tmp_path / "c1.pem", tmp_path / "k1.pem"
        k2 = tmp_path / "k2.pem"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", str(k1), "-out", str(c1),
                "-days", "30", "-subj", "/CN=*.example.com",
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(k2)],
            check=True,
            capture_output=True,
        )
        res = handlers_nginx.write_cert(cfg, "example.com", c1.read_text(), k1.read_text())
        assert res["domain"] == "example.com"
        assert res["expires_at"]
        assert os.stat(tmp_path / "certs" / "example.com" / "privkey.pem").st_mode & 0o777 == 0o600

        with pytest.raises(ValidationError, match="does not match"):
            handlers_nginx.write_cert(cfg, "example.com", c1.read_text(), k2.read_text())


def test_run_as_user_and_sbin_resolution():
    import os
    from worker.config import default_cmd_runner, run_as_user_argv

    argv = run_as_user_argv(
        "alice",
        ["systemctl", "--user", "is-active", "docker"],
        {"XDG_RUNTIME_DIR": "/run/user/2000", "PATH": "/usr/bin:/bin"},
    )
    assert os.path.basename(argv[0]) == "runuser"
    assert argv[1:4] == ["-u", "alice", "--"]
    assert os.path.basename(argv[4]) == "env"
    assert "XDG_RUNTIME_DIR=/run/user/2000" in argv
    assert argv[-4:] == ["systemctl", "--user", "is-active", "docker"]

    if os.path.isfile("/usr/sbin/runuser"):
        assert argv[0] == "/usr/sbin/runuser"
        proc = default_cmd_runner(
            ["runuser", "--version"],
            env={"PATH": "/usr/bin:/bin"},
        )
        assert proc.returncode == 0


def test_real_ssh_keygen_generate_keypair(tmp_path):
    import shutil

    if not shutil.which("ssh-keygen"):
        pytest.skip("ssh-keygen not installed")

    cfg = WorkerConfig(
        socket_path=str(tmp_path / "worker.sock"),
        worker_token="test-token-0123456789abcdef",
        chown_fn=lambda path, uid, gid: None,
    )
    res = handlers_ssh.generate_keypair(
        cfg, key_type="ed25519", comment="alice@example.com", passphrase=""
    )
    assert "-----BEGIN OPENSSH PRIVATE KEY-----" in res["private_key"]
    assert res["key_type"] == "ssh-ed25519"
    assert res["public_key"].startswith("ssh-ed25519 ")
    assert res["fingerprint"].startswith("SHA256:")

    with pytest.raises(ValidationError):
        handlers_ssh.generate_keypair(cfg, key_type="dsa")


def test_parse_remote_control_status():
    from worker.handlers_agy import parse_remote_control_status

    sample = (
        "\x1b[32mDaemon status: active\x1b[0m\n"
        "Instance name: dev-box-1 (find it at https://antigravity.google.com)\n"
    )
    parsed = parse_remote_control_status(sample, 0)
    assert parsed["status"] == "active"
    assert parsed["active"] is True
    assert parsed["instance_name"] == "dev-box-1"
    assert parsed["url"] == "https://antigravity.google.com"

    inactive = parse_remote_control_status(
        "Daemon status: inactive\nInstance name: not assigned yet; the daemon generates one on its first start.\n",
        0,
    )
    assert inactive["active"] is False
    assert inactive["status"] == "inactive"
    assert inactive["instance_name"] == ""


def test_docker_containers_images_networks_handlers(tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace

    home_alice = tmp_path / "home" / "alice"
    home_alice.mkdir(parents=True)
    fake_pw = SimpleNamespace(
        pw_name="alice",
        pw_uid=2001,
        pw_gid=2001,
        pw_dir=str(home_alice),
    )

    with pytest.raises(ValidationError):
        handlers_docker._require_user_daemon(_make_cfg(tmp_path), "root")

    monkeypatch.setattr(
        handlers_docker, "_require_user_daemon", lambda cfg, u: ("alice", fake_pw)
    )

    recorded_docker_args: list[list[str]] = []

    def fake_runner(argv, **kw):
        # Extract everything after "docker"
        idx = argv.index("docker")
        dargs = list(argv[idx + 1 :])
        recorded_docker_args.append(dargs)
        if dargs[:2] == ["ps", "-a"]:
            line = json.dumps(
                {
                    "ID": "abcdef0123456789abcdef0123456789",
                    "Names": "web-demo",
                    "Image": "nginx:1.27-alpine",
                    "Command": '"nginx -g \'daemon off;\'"',
                    "State": "running",
                    "Status": "Up 3 hours",
                    "Ports": "127.0.0.1:20101->80/tcp, 0.0.0.0:20102->53/udp",
                    "Networks": "bridge,app-net",
                    "CreatedAt": "2026-12-17 06:00:00 +0000 UTC",
                    "RunningFor": "3 hours ago",
                }
            )
            return subprocess.CompletedProcess(argv, 0, line + "\n", "")
        if dargs[:2] == ["image", "ls"]:
            lines = "\n".join(
                [
                    json.dumps(
                        {
                            "ID": "sha256:111122223333444455556666",
                            "Repository": "nginx",
                            "Tag": "1.27-alpine",
                            "Size": "47MB",
                            "CreatedSince": "2 weeks ago",
                            "CreatedAt": "2026-12-01",
                        }
                    ),
                    json.dumps(
                        {
                            "ID": "sha256:aaaabbbbccccddddeeeeffff",
                            "Repository": "<none>",
                            "Tag": "<none>",
                            "Size": "12MB",
                            "CreatedSince": "1 day ago",
                            "CreatedAt": "2026-12-16",
                        }
                    ),
                ]
            )
            return subprocess.CompletedProcess(argv, 0, lines + "\n", "")
        if dargs[:2] == ["network", "ls"]:
            lines = "\n".join(
                [
                    json.dumps(
                        {
                            "ID": "net1111111112222",
                            "Name": "bridge",
                            "Driver": "bridge",
                            "Scope": "local",
                            "Internal": "false",
                            "IPv6": "false",
                        }
                    ),
                    json.dumps(
                        {
                            "ID": "net9999999998888",
                            "Name": "app-net",
                            "Driver": "bridge",
                            "Scope": "local",
                            "Internal": "true",
                            "IPv6": "false",
                        }
                    ),
                ]
            )
            return subprocess.CompletedProcess(argv, 0, lines + "\n", "")
        if dargs[:2] == ["network", "inspect"]:
            insp = json.dumps(
                [
                    {
                        "Id": "net1111111112222",
                        "Internal": False,
                        "EnableIPv6": False,
                        "IPAM": {"Config": [{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}]},
                        "Containers": {},
                    },
                    {
                        "Id": "net9999999998888",
                        "Internal": True,
                        "EnableIPv6": False,
                        "IPAM": {"Config": [{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}]},
                        "Containers": {
                            "abcdef0123456789": {
                                "Name": "web-demo",
                                "IPv4Address": "172.30.0.2/24",
                                "IPv6Address": "",
                            }
                        },
                    },
                ]
            )
            return subprocess.CompletedProcess(argv, 0, insp, "")
        if dargs[0] == "run":
            return subprocess.CompletedProcess(argv, 0, "fedcba9876543210fedcba9876543210\n", "")
        return subprocess.CompletedProcess(argv, 0, "ok\n", "")

    cfg = _make_cfg(tmp_path, runner=fake_runner)

    # Containers list
    clist = handlers_docker.list_containers(cfg, "alice")["containers"]
    assert len(clist) == 1
    assert clist[0]["short_id"] == "abcdef012345"
    assert clist[0]["host_ports"] == [20101]
    assert len(clist[0]["port_bindings"]) == 2
    assert clist[0]["networks"] == ["bridge", "app-net"]

    # Create container with safe home bind mount & named volume
    created = handlers_docker.create_container(
        cfg,
        {
            "username": "alice",
            "name": "api-1",
            "image": "nginx:1.27-alpine",
            "ports": [{"host_port": 20105, "container_port": 80, "protocol": "tcp", "bind_ip": "127.0.0.1"}],
            "env": {"NODE_ENV": "production"},
            "volumes": [
                {"source": "~/html", "target": "/usr/share/nginx/html", "readonly": True},
                {"source": "cache_vol", "target": "/var/cache/nginx", "readonly": False},
            ],
            "network": "app-net",
            "restart_policy": "unless-stopped",
            "command": "nginx -g 'daemon off;'",
        },
    )
    assert created["short_id"] == "fedcba987654"
    assert (home_alice / "html").is_dir()
    run_cmd = recorded_docker_args[-1]
    assert "--name" in run_cmd and "api-1" in run_cmd
    assert "127.0.0.1:20105:80/tcp" in run_cmd
    assert "NODE_ENV=production" in run_cmd
    assert "cache_vol:/var/cache/nginx" in run_cmd
    assert run_cmd[-3:] == ["nginx", "-g", "daemon off;"]

    # Symlink escaping home directory is rejected
    escape_link = home_alice / "evil_link"
    escape_link.symlink_to("/etc")
    with pytest.raises(ValidationError):
        handlers_docker.create_container(
            cfg,
            {
                "username": "alice",
                "image": "nginx:1.27-alpine",
                "volumes": [{"source": "~/evil_link", "target": "/mnt/etc"}],
            },
        )

    # Images list
    imgs = handlers_docker.list_images(cfg, "alice")["images"]
    assert len(imgs) == 2
    assert imgs[0]["ref"] == "nginx:1.27-alpine" and imgs[0]["dangling"] is False
    assert imgs[1]["dangling"] is True and imgs[1]["short_id"] == "aaaabbbbcccc"

    # Networks list and built-in network protection
    nets = handlers_docker.list_networks(cfg, "alice")["networks"]
    assert len(nets) == 2
    assert nets[0]["builtin"] is True
    assert nets[1]["builtin"] is False
    assert nets[1]["subnet"] == "172.30.0.0/24"
    assert nets[1]["containers"][0]["name"] == "web-demo"

    with pytest.raises(ValidationError, match="Built-in"):
        handlers_docker.remove_network(cfg, "alice", "bridge")
    with pytest.raises(ValidationError, match="reserved"):
        handlers_docker.create_network(cfg, {"username": "alice", "name": "host"})


def test_agy_version_catalog_pull_switch_and_lock(tmp_path, monkeypatch):
    import hashlib
    import io
    import json
    import tarfile
    import urllib.request
    from types import SimpleNamespace

    assets_dir = tmp_path / "assets"
    assets_dir.mkdir(parents=True)
    seed_bin = assets_dir / "agy"
    seed_bin.write_bytes(b"FAKE-AGY-1.5.31")
    seed_bin.chmod(0o755)

    home_alice = tmp_path / "home" / "alice"
    home_alice.mkdir(parents=True)
    fake_pw = SimpleNamespace(
        pw_name="alice",
        pw_uid=2001,
        pw_gid=2001,
        pw_dir=str(home_alice),
    )
    monkeypatch.setattr("pwd.getpwnam", lambda u: fake_pw)

    def fake_runner(argv, **kw):
        # Simulate cp --reflink=auto
        if os.path.basename(argv[0]) == "cp":
            src, dst = argv[-2], argv[-1]
            with open(src, "rb") as fsrc, open(dst, "wb") as fdst:
                fdst.write(fsrc.read())
            return subprocess.CompletedProcess(argv, 0, "", "")
        # Simulate --version based on binary content
        if "--version" in argv:
            idx = argv.index("--version")
            bpath = argv[idx - 1]
            data = open(bpath, "rb").read()
            ver = "1.5.32" if b"1.5.32" in data else "1.5.31"
            return subprocess.CompletedProcess(argv, 0, ver + "\n", "")
        if "changelog" in argv:
            sample = "1.5.32:\n· Improved Remote Control.\n\n1.5.31:\n· Bug fixes.\n"
            return subprocess.CompletedProcess(argv, 0, sample, "")
        if "login" in argv and "--status" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "not signed in")
        return subprocess.CompletedProcess(argv, 0, "", "")

    cfg = WorkerConfig(
        socket_path=str(tmp_path / "worker.sock"),
        worker_token="test-token-0123456789abcdef",
        base_home=str(tmp_path / "home"),
        agy_seed_bin=str(seed_bin),
        agy_versions_dir=str(assets_dir / "agy-versions"),
        agy_manifest_base_url="https://updater.example.test",
        cmd_runner=fake_runner,
        chown_fn=lambda path, uid, gid: None,
    )

    # Clear module caches for isolated test run
    handlers_agy._BIN_VERSION_CACHE.clear()
    handlers_agy._UPSTREAM_CACHE.clear()

    # Initial seed 1.5.31 is automatically cataloged
    cat0 = handlers_agy.agy_versions_list(cfg, check_upstream=False)
    assert cat0["default_version"] == "1.5.31"
    assert [v["version"] for v in cat0["versions"]] == ["1.5.31"]

    # Build real tar.gz archive for upstream 1.5.32
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        payload = b"FAKE-AGY-1.5.32-BINARY"
        ti = tarfile.TarInfo(name="antigravity")
        ti.size = len(payload)
        ti.mode = 0o755
        tf.addfile(ti, io.BytesIO(payload))
    tgz_bytes = buf.getvalue()
    good_sha = hashlib.sha512(tgz_bytes).hexdigest()

    state_http = {"sha512": "0" * 128}

    class _FakeResp:
        def __init__(self, raw: bytes):
            self._io = io.BytesIO(raw)

        def read(self, n: int = -1) -> bytes:
            return self._io.read(n)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=10.0):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "/manifests/" in url:
            body = json.dumps(
                {
                    "version": "1.5.32",
                    "url": "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.32/cli.tar.gz",
                    "sha512": state_http["sha512"],
                }
            ).encode()
            return _FakeResp(body)
        return _FakeResp(tgz_bytes)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    # Checksum mismatch aborts cleanly without polluting cache
    with pytest.raises(RuntimeError, match="SHA-512"):
        handlers_agy.agy_versions_pull(cfg, set_default=True)
    assert not (assets_dir / "agy-versions" / "1.5.32").exists()

    # Valid checksum pulls 1.5.32 and promotes to default while preserving 1.5.31
    state_http["sha512"] = good_sha
    pulled = handlers_agy.agy_versions_pull(cfg, set_default=True)
    assert pulled["pulled_version"] == "1.5.32"
    assert pulled["default_version"] == "1.5.32"
    assert [v["version"] for v in pulled["versions"]] == ["1.5.32", "1.5.31"]

    # Install pinned older version 1.5.31 for alice
    inst = handlers_agy.agy_install(
        cfg, "alice", overwrite=True, version="1.5.31", pin_version=True
    )
    assert inst["version"] == "1.5.31"
    assert inst["auto_update"] is False
    assert inst["update_available"] is True
    assert 'AGY_CLI_DISABLE_AUTO_UPDATE="1"' in (home_alice / ".bashrc").read_text()

    # Re-enable auto-update and upgrade alice to latest (1.5.32)
    st_au = handlers_agy.agy_set_auto_update(cfg, "alice", True)
    assert st_au["auto_update"] is True
    assert "AGY_CLI_DISABLE_AUTO_UPDATE" not in (home_alice / ".bashrc").read_text()

    up_alice = handlers_agy.agy_install(cfg, "alice", overwrite=True, version="latest")
    assert up_alice["version"] == "1.5.32"
    assert up_alice["update_available"] is False

    # Changelog parsing
    chg = handlers_agy.agy_changelog(cfg, "alice", limit=5)
    assert [e["version"] for e in chg["entries"]] == ["1.5.32", "1.5.31"]

    # Cannot delete active default version; can delete after switching default
    with pytest.raises(ValidationError):
        handlers_agy.agy_versions_remove(cfg, "1.5.32")
    handlers_agy.agy_versions_set_default(cfg, "1.5.31")
    after_rm = handlers_agy.agy_versions_remove(cfg, "1.5.32")
    assert [v["version"] for v in after_rm["versions"]] == ["1.5.31"]


def test_host_telemetry_sampler_and_portal_grafana_sso_conf(tmp_path):
    cfg = _make_cfg(tmp_path)
    cfg.grafana_upstream = ""  # exercise built-in /proc ring sampler directly

    snap = handlers_metrics.get_metrics_snapshot(cfg, window="5m", max_points=60)
    assert snap["source"] == "proc_ring"
    assert snap["host"]["cpu_cores"] >= 1
    mem = snap["current"]["memory"]
    assert mem["total"] > 0
    assert mem["used"] + mem["reclaimable"] + mem["unused"] == mem["total"]
    assert len(snap["series"]["ts"]) >= 1
    assert all(0.0 <= v <= 100.0 for v in snap["series"]["cpu_total"])

    portal_conf = handlers_nginx.render_portal_conf(
        "portal.example.com",
        upstream="127.0.0.1:18000",
        grafana_upstream="127.0.0.1:18300",
    )
    assert "location ^~ /grafana/" in portal_conf
    assert "auth_request /_upanel_auth_verify;" in portal_conf
    assert "proxy_set_header X-WEBAUTH-USER $upanel_auth_user;" in portal_conf
    assert "proxy_pass http://127.0.0.1:18300;" in portal_conf
