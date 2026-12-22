import base64
import os
import subprocess
import pytest

from shared.validators import ValidationError
from worker.config import WorkerConfig
from worker import (
    handlers_agy,
    handlers_docker,
    handlers_files,
    handlers_metrics,
    handlers_nginx,
    handlers_node,
    handlers_screen,
    handlers_ssh,
    handlers_systemd,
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


def test_screen_handlers_lifecycle(tmp_path, monkeypatch):
    home_alice = tmp_path / "home" / "alice"
    home_alice.mkdir(parents=True)
    linger_dir = tmp_path / "linger"
    linger_dir.mkdir(parents=True)
    (linger_dir / "alice").write_text("", encoding="utf-8")

    fake_pw = type(
        "PW",
        (),
        {
            "pw_name": "alice",
            "pw_uid": 10010,
            "pw_gid": 10010,
            "pw_dir": str(home_alice),
            "pw_shell": "/bin/bash",
        },
    )()
    monkeypatch.setattr(handlers_screen.pwd, "getpwnam", lambda name: fake_pw)

    active_sessions = [
        "\t4201.existing\t(12/20/26 10:15:02)\t(Detached)",
        "\t4202.stale\t(12/20/26 09:00:00)\t(Dead ???)",
    ]
    calls = []

    def runner(argv, **kw):
        calls.append(list(argv))
        if "-ls" in argv:
            out = "There are screens on:\r\n" + "\r\n".join(active_sessions) + "\r\n"
            return subprocess.CompletedProcess(argv, 0, out, "")
        if "-dmS" in argv:
            idx = argv.index("-dmS")
            sname = argv[idx + 1]
            active_sessions.append(f"\t4300.{sname}\t(12/20/26 10:20:00)\t(Detached)")
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "hardcopy" in argv:
            cap_path = argv[-1]
            with open(cap_path, "w", encoding="utf-8") as fh:
                fh.write("line 1\nline 2\nhello screen\n\n\n")
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "quit" in argv:
            s_idx = argv.index("-S")
            target = argv[s_idx + 1]
            active_sessions[:] = [ln for ln in active_sessions if target not in ln]
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "-wipe" in argv:
            active_sessions[:] = [ln for ln in active_sessions if "Dead" not in ln]
            return subprocess.CompletedProcess(argv, 0, "1 socket wiped out.", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    cfg = _make_cfg(tmp_path, runner=runner)
    cfg.linger_dir = str(linger_dir)

    listed = handlers_screen.screen_list(cfg, "alice")
    assert listed["linger"] is True
    assert [s["name"] for s in listed["sessions"]] == ["existing", "stale"]
    assert listed["sessions"][0]["state"] == "detached"
    assert listed["sessions"][1]["state"] == "dead"

    # Duplicate active name is rejected
    with pytest.raises(ValidationError):
        handlers_screen.screen_create(cfg, "alice", "existing")

    created = handlers_screen.screen_create(
        cfg, "alice", "dev", cwd="~", command="python3 server.py", keep_open=True
    )
    assert created["created"] is True
    assert created["session"]["id"] == "4300.dev"
    create_calls = [c for c in calls if "-dmS" in c]
    assert create_calls
    assert "SSH_CONNECTION=127.0.0.1 1 127.0.0.1 22" in create_calls[-1]

    # Also verify systemd-run --user path forwards SSH_CONNECTION via --setenv
    monkeypatch.setattr(handlers_screen, "_ensure_user_systemd_ready", lambda *a, **k: True)
    monkeypatch.setattr(handlers_screen.shutil, "which", lambda name, *a, **k: f"/usr/bin/{name}")
    created_sd = handlers_screen.screen_create(cfg, "alice", "sddev", cwd="~")
    assert created_sd["created"] is True
    sd_calls = [c for c in calls if "--setenv=SSH_CONNECTION=127.0.0.1 1 127.0.0.1 22" in c]
    assert sd_calls

    sent = handlers_screen.screen_send(cfg, "alice", "4300.dev", "echo hi", append_enter=True)
    assert sent["sent"] is True
    assert any("stuff" in c and "echo hi\r" in c for c in calls)

    cap = handlers_screen.screen_capture(cfg, "alice", "4300.dev", lines=50)
    assert cap["content"] == "line 1\nline 2\nhello screen"

    det = handlers_screen.screen_detach(cfg, "alice", "4300.dev")
    assert det["detached"] is True

    wiped = handlers_screen.screen_wipe(cfg, "alice")
    assert all(s["state"] != "dead" for s in wiped["sessions"])

    killed = handlers_screen.screen_kill(cfg, "alice", "4300.dev")
    assert killed["killed"] is True
    assert all(s["id"] != "4300.dev" for s in handlers_screen.screen_list(cfg, "alice")["sessions"])


def test_systemd_handlers_user_and_system_guardrails(tmp_path, monkeypatch):
    home_alice = tmp_path / "home" / "alice"
    user_sd_dir = home_alice / ".config" / "systemd" / "user"
    user_sd_dir.mkdir(parents=True)
    sys_sd_dir = tmp_path / "etc_systemd_system"
    sys_sd_dir.mkdir(parents=True)
    linger_dir = tmp_path / "linger"
    linger_dir.mkdir(parents=True)
    (linger_dir / "alice").write_text("", encoding="utf-8")

    (user_sd_dir / "demo.service").write_text(
        "[Unit]\nDescription=Demo App\n\n[Service]\nExecStart=/bin/sleep 60\n",
        encoding="utf-8",
    )
    (sys_sd_dir / "upanel-worker.service").write_text(
        "[Unit]\nDescription=Core Worker\n\n[Service]\nExecStart=/usr/bin/python3 -m worker.main\n",
        encoding="utf-8",
    )

    fake_pw = type(
        "PW",
        (),
        {
            "pw_name": "alice",
            "pw_uid": 10011,
            "pw_gid": 10011,
            "pw_dir": str(home_alice),
            "pw_shell": "/bin/bash",
        },
    )()
    monkeypatch.setattr(handlers_systemd.pwd, "getpwnam", lambda name: fake_pw)

    calls = []

    def runner(argv, **kw):
        calls.append(list(argv))
        is_user = "--user" in argv
        if "list-units" in argv:
            if is_user:
                out = (
                    "demo.service loaded active running Demo App\n"
                    "upanel-screen-dev-abc123.service loaded active running Upanel Screen\n"
                )
            else:
                out = (
                    "upanel-worker.service loaded active running Core Worker\n"
                    "ssh.service loaded active running OpenBSD SSH\n"
                )
            return subprocess.CompletedProcess(argv, 0, out, "")
        if "list-unit-files" in argv:
            if is_user:
                out = "demo.service enabled enabled\n"
            else:
                out = "upanel-worker.service enabled enabled\nssh.service enabled enabled\n"
            return subprocess.CompletedProcess(argv, 0, out, "")
        if "show" in argv:
            blocks = []
            for tok in argv:
                if tok == "demo.service":
                    blocks.append(
                        "\n".join(
                            [
                                "Id=demo.service",
                                "Description=Demo App",
                                "LoadState=loaded",
                                "ActiveState=active",
                                "SubState=running",
                                "UnitFileState=enabled",
                                "MainPID=9001",
                                "MemoryCurrent=10485760",
                                f"FragmentPath={user_sd_dir / 'demo.service'}",
                                "Transient=no",
                            ]
                        )
                    )
                elif tok == "upanel-screen-dev-abc123.service":
                    blocks.append(
                        "\n".join(
                            [
                                "Id=upanel-screen-dev-abc123.service",
                                "Description=Upanel Screen",
                                "LoadState=loaded",
                                "ActiveState=active",
                                "SubState=running",
                                "MainPID=9002",
                                "MemoryCurrent=18446744073709551615",
                                "FragmentPath=/run/user/10011/systemd/transient/upanel-screen-dev-abc123.service",
                                "Transient=yes",
                            ]
                        )
                    )
                elif tok == "upanel-worker.service":
                    blocks.append(
                        "\n".join(
                            [
                                "Id=upanel-worker.service",
                                "Description=Core Worker",
                                "LoadState=loaded",
                                "ActiveState=active",
                                "SubState=running",
                                "UnitFileState=enabled",
                                "MainPID=100",
                                f"FragmentPath={sys_sd_dir / 'upanel-worker.service'}",
                                "Transient=no",
                            ]
                        )
                    )
                elif tok == "ssh.service":
                    blocks.append(
                        "\n".join(
                            [
                                "Id=ssh.service",
                                "Description=OpenBSD SSH",
                                "LoadState=loaded",
                                "ActiveState=active",
                                "SubState=running",
                                "UnitFileState=enabled",
                                "MainPID=101",
                                "FragmentPath=/usr/lib/systemd/system/ssh.service",
                                "Transient=no",
                            ]
                        )
                    )
                elif tok.endswith(".service") and tok not in ("user@10011.service",):
                    fp = (user_sd_dir if is_user else sys_sd_dir) / tok
                    blocks.append(
                        "\n".join(
                            [
                                f"Id={tok}",
                                "Description=Custom",
                                "LoadState=loaded",
                                "ActiveState=active",
                                "SubState=running",
                                "UnitFileState=enabled",
                                "MainPID=9100",
                                f"FragmentPath={fp}",
                                "Transient=no",
                            ]
                        )
                    )
            return subprocess.CompletedProcess(argv, 0, "\n\n".join(blocks) + "\n", "")
        if any("journalctl" in a for a in argv):
            return subprocess.CompletedProcess(argv, 0, "2026-12-20T10:00:00+00:00 host demo[9001]: started\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    cfg = _make_cfg(tmp_path, runner=runner)
    cfg.linger_dir = str(linger_dir)
    cfg.systemd_system_dir = str(sys_sd_dir)

    # User list filters out transient upanel-screen-* by default
    ulist = handlers_systemd.systemd_list(cfg, scope="user", username="alice")
    assert [u["unit"] for u in ulist["units"]] == ["demo.service"]
    assert ulist["units"][0]["is_custom"] is True
    assert ulist["units"][0]["editable"] is True
    assert ulist["units"][0]["memory_bytes"] == 10485760

    ulist_all = handlers_systemd.systemd_list(
        cfg, scope="user", username="alice", include_transient=True
    )
    assert len(ulist_all["units"]) == 2
    assert any(u["transient"] and u["memory_bytes"] is None for u in ulist_all["units"])

    # Create, inspect, logs, and delete custom user unit
    saved = handlers_systemd.systemd_save_unit(
        cfg,
        scope="user",
        username="alice",
        unit="myjob",
        content="[Unit]\nDescription=My Job\n[Service]\nExecStart=/bin/true\n",
        enable=True,
        start=True,
    )
    assert saved["unit"] == "myjob.service"
    assert (user_sd_dir / "myjob.service").is_file()
    assert saved["applied"] == ["enabled", "restarted"]

    logs = handlers_systemd.systemd_logs(
        cfg, scope="user", username="alice", unit="demo.service", lines=50, priority="info"
    )
    assert "started" in logs["content"]

    deleted = handlers_systemd.systemd_delete_unit(
        cfg, scope="user", username="alice", unit="myjob.service"
    )
    assert deleted["deleted"] is True
    assert not (user_sd_dir / "myjob.service").exists()

    # System scope guardrails protect upanel-worker & ssh
    slist = handlers_systemd.systemd_list(cfg, scope="system")
    w_rec = next(u for u in slist["units"] if u["unit"] == "upanel-worker.service")
    assert w_rec["is_self_locked"] is True
    assert w_rec["editable"] is False

    for forbidden_op in ("stop", "restart", "disable"):
        with pytest.raises(ValidationError):
            handlers_systemd.systemd_action(
                cfg, scope="system", unit="upanel-worker.service", op=forbidden_op
            )
    with pytest.raises(ValidationError):
        handlers_systemd.systemd_action(cfg, scope="system", unit="ssh.service", op="stop")
    with pytest.raises(ValidationError):
        handlers_systemd.systemd_delete_unit(cfg, scope="system", unit="ssh.service")
    # Restarting ssh.service is allowed
    r_ssh = handlers_systemd.systemd_action(
        cfg, scope="system", unit="ssh.service", op="restart"
    )
    assert r_ssh["ok"] is True


def test_node_handlers_versions_inspect_and_app_lifecycle(tmp_path, monkeypatch):
    home_alice = tmp_path / "home" / "alice"
    proj_dir = home_alice / "webapp"
    proj_dir.mkdir(parents=True)
    (proj_dir / "package.json").write_text(
        '{"name":"@demo/WebApp","version":"1.2.0","scripts":{"start":"node server.js","build":"vite build"},"engines":{"node":">=20"}}',
        encoding="utf-8",
    )
    (proj_dir / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")

    node_cache = tmp_path / "node-versions"
    v22_bin = node_cache / "22.14.0" / "bin"
    v22_bin.mkdir(parents=True)
    (v22_bin / "node").write_text("#!/bin/sh\necho v22.14.0\n", encoding="utf-8")
    os.chmod(v22_bin / "node", 0o755)
    (v22_bin / "npm").write_text("#!/bin/sh\necho 10.9.0\n", encoding="utf-8")
    os.chmod(v22_bin / "npm", 0o755)

    fake_pw = type(
        "PW",
        (),
        {
            "pw_name": "alice",
            "pw_uid": 10012,
            "pw_gid": 10012,
            "pw_dir": str(home_alice),
            "pw_shell": "/bin/bash",
        },
    )()
    monkeypatch.setattr(handlers_node.pwd, "getpwnam", lambda name: fake_pw)
    monkeypatch.setattr(handlers_systemd.pwd, "getpwnam", lambda name: fake_pw)

    calls = []

    def runner(argv, **kw):
        calls.append(list(argv))
        if argv[-1] == "-v":
            return subprocess.CompletedProcess(argv, 0, "v20.19.2\n", "")
        if "show" in argv:
            return subprocess.CompletedProcess(
                argv,
                0,
                f"Id=upanel-node-webapp.service\nActiveState=active\nSubState=running\nMainPID=3210\nFragmentPath={home_alice / '.config/systemd/user/upanel-node-webapp.service'}\nTransient=no\n",
                "",
            )
        return subprocess.CompletedProcess(argv, 0, "installed ok\n", "")

    cfg = _make_cfg(tmp_path, runner=runner)
    cfg.node_versions_dir = str(node_cache)

    # Cached versions list & user .bashrc default switching
    vlist = handlers_node.node_versions_list(cfg)
    assert [v["version"] for v in vlist["installed"]] == ["22.14.0"]

    st = handlers_node.node_user_set_default(cfg, "alice", "22.14.0")
    assert st["default_version"] == "22.14.0"
    assert str(v22_bin) in (home_alice / ".bashrc").read_text(encoding="utf-8")

    st_sys = handlers_node.node_user_set_default(cfg, "alice", "system")
    assert st_sys["default_version"] == "system"
    assert "UPANEL_NODE_VERSION" not in (home_alice / ".bashrc").read_text(encoding="utf-8")

    # Project directory auto-inspection
    insp = handlers_node.node_inspect_dir(cfg, "alice", "~/webapp")
    assert insp["has_package_json"] is True
    assert insp["detected_pm"] == "pnpm"
    assert insp["suggested_name"] == "webapp"
    assert insp["suggested_start_cmd"] == "pnpm run start"
    assert insp["suggested_build_cmd"] == "pnpm run build"

    # Sync hosted Node app into user systemd unit
    synced = handlers_node.node_app_sync(
        cfg,
        {
            "username": "alice",
            "name": "webapp",
            "cwd": str(proj_dir),
            "node_version": "22.14.0",
            "start_cmd": "node server.js",
            "port": 20010,
            "env": {"APP_KEY": "demo"},
            "auto_start": True,
            "start_now": True,
        },
    )
    unit_file = home_alice / ".config" / "systemd" / "user" / "upanel-node-webapp.service"
    assert unit_file.is_file()
    unit_text = unit_file.read_text(encoding="utf-8")
    assert str(v22_bin) in unit_text
    assert 'Environment="PORT=20010"' in unit_text
    assert 'Environment="APP_KEY=demo"' in unit_text
    assert "ExecStart=/bin/bash -lc 'node server.js'" in unit_text

    # Batch status, run_cmd, and guardrails on non-managed units
    batch = handlers_node.node_app_status_batch(cfg, "alice", ["upanel-node-webapp.service"])
    assert batch["statuses"]["upanel-node-webapp.service"]["main_pid"] == 3210

    rcmd = handlers_node.node_app_run_cmd(
        cfg, username="alice", cwd=str(proj_dir), node_version="22.14.0", command="npm install"
    )
    assert rcmd["ok"] is True

    with pytest.raises(ValidationError):
        handlers_node.node_app_action(cfg, "alice", "docker.service", "stop")

    deleted = handlers_node.node_app_delete(cfg, "alice", "upanel-node-webapp.service")
    assert deleted["deleted"] is True
    assert not unit_file.exists()

    removed = handlers_node.node_versions_remove(cfg, "22.14.0")
    assert removed["removed"] is True
    assert removed["installed"] == []


def test_files_handlers_user_jail_archive_upload_and_guardrails(tmp_path, monkeypatch):
    import zipfile

    home_alice = tmp_path / "home" / "alice"
    home_alice.mkdir(parents=True)
    outside = tmp_path / "secret.txt"
    outside.write_text("top-secret", encoding="utf-8")
    os.symlink(str(outside), str(home_alice / "escape_link"))

    fake_pw = type(
        "PW",
        (),
        {
            "pw_name": "alice",
            "pw_uid": 10013,
            "pw_gid": 10013,
            "pw_dir": str(home_alice),
            "pw_shell": "/bin/bash",
        },
    )()
    monkeypatch.setattr(handlers_files.pwd, "getpwnam", lambda name: fake_pw)

    cfg = _make_cfg(tmp_path)

    # Path traversal and symlink escape must be rejected in user scope
    with pytest.raises(ValidationError):
        handlers_files.files_read(cfg, scope="user", username="alice", path="../secret.txt")
    with pytest.raises(ValidationError):
        handlers_files.files_read(cfg, scope="user", username="alice", path="escape_link")

    # CRUD: mkdir, touch, write, read, chmod, copy, rename, search
    handlers_files.files_mkdir(cfg, scope="user", username="alice", parent_path="", name="src")
    handlers_files.files_touch(cfg, scope="user", username="alice", parent_path="src", name="app.js")
    handlers_files.files_write(
        cfg, scope="user", username="alice", path="src/app.js", content="console.log('hi');\n"
    )
    rd = handlers_files.files_read(cfg, scope="user", username="alice", path="src/app.js")
    assert rd["content"] == "console.log('hi');\n"
    assert rd["is_binary"] is False

    ch = handlers_files.files_chmod(cfg, scope="user", username="alice", path="src/app.js", mode="0755")
    assert ch["mode_octal"] == "0755"

    handlers_files.files_copy(cfg, scope="user", username="alice", src_path="src/app.js", dst_path="src/app2.js")
    handlers_files.files_rename(cfg, scope="user", username="alice", src_path="src/app2.js", dst_path="src/renamed.js")
    srch = handlers_files.files_search(cfg, scope="user", username="alice", path="", query="renamed")
    assert [e["name"] for e in srch["entries"]] == ["renamed.js"]

    # Compress & extract roundtrip
    comp = handlers_files.files_compress(
        cfg,
        scope="user",
        username="alice",
        paths=["src"],
        dest_dir="",
        archive_name="bundle",
        fmt="zip",
    )
    assert comp["path"].endswith("bundle.zip")
    ext = handlers_files.files_extract(
        cfg, scope="user", username="alice", archive_path="bundle.zip", dest_dir="unpacked"
    )
    assert ext["extracted"] is True
    assert (home_alice / "unpacked" / "src" / "app.js").is_file()

    # Zip-Slip malicious archive must be rejected
    evil_zip = home_alice / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../pwned.txt", "boom")
    with pytest.raises(ValidationError):
        handlers_files.files_extract(cfg, scope="user", username="alice", archive_path="evil.zip")

    # Chunked upload & chunked download roundtrip
    up = handlers_files.files_upload_begin(
        cfg, scope="user", username="alice", dir_path="src", filename="blob.bin"
    )
    payload = b"\x00\x01\x02hello-chunk-data"
    handlers_files.files_upload_chunk(
        cfg, upload_id=up["upload_id"], data_b64=base64.b64encode(payload[:6]).decode("ascii")
    )
    handlers_files.files_upload_chunk(
        cfg, upload_id=up["upload_id"], data_b64=base64.b64encode(payload[6:]).decode("ascii")
    )
    fin = handlers_files.files_upload_finish(cfg, upload_id=up["upload_id"])
    assert fin["size"] == len(payload)

    chk = handlers_files.files_read_chunk(
        cfg, scope="user", username="alice", path="src/blob.bin", offset=0, length=1024
    )
    assert base64.b64decode(chk["data_b64"]) == payload
    assert chk["eof"] is True

    # System scope guardrails protect critical system paths
    with pytest.raises(ValidationError):
        handlers_files.files_delete(cfg, scope="system", paths=["/etc"])
    with pytest.raises(ValidationError):
        handlers_files.files_read(cfg, scope="system", path="/proc/version")


def _setup_db_worker_env(tmp_path, monkeypatch, runner, *, socket_exists: bool = True):
    import pwd as _pwd
    from types import SimpleNamespace

    home_alice = tmp_path / "home" / "alice"
    home_alice.mkdir(parents=True, exist_ok=True)
    fake_pw = SimpleNamespace(
        pw_name="alice",
        pw_uid=2001,
        pw_gid=2001,
        pw_dir=str(home_alice),
        pw_shell="/bin/bash",
    )
    monkeypatch.setattr(_pwd, "getpwnam", lambda name: fake_pw)

    sock_path = f"/run/user/{fake_pw.pw_uid}/docker.sock"
    orig_exists = os.path.exists
    monkeypatch.setattr(
        os.path,
        "exists",
        lambda p: socket_exists if str(p) == sock_path else orig_exists(p),
    )

    chown_calls: list[tuple[str, int, int]] = []
    cfg = _make_cfg(tmp_path, runner=runner)
    cfg.chown_fn = lambda path, uid, gid: chown_calls.append((str(path), uid, gid))
    return cfg, fake_pw, chown_calls


def _dispatch_db(cfg: WorkerConfig, action: str, params: dict) -> dict:
    from worker.main import dispatch_request

    return dispatch_request(
        cfg,
        {
            "id": f"test-{action}",
            "token": cfg.worker_token,
            "action": action,
            "params": params,
        },
    )


def test_db_instance_create_guardrails_and_uniqueness(tmp_path, monkeypatch):
    import json

    def noop_runner(argv, **kw):
        return subprocess.CompletedProcess(argv, 0, "", "")

    # 1. Missing Docker socket is rejected
    cfg_nosock, _pw, _ = _setup_db_worker_env(tmp_path, monkeypatch, noop_runner, socket_exists=False)
    r_nosock = _dispatch_db(
        cfg_nosock,
        "db.instances.create",
        {
            "username": "alice",
            "engine": "mysql",
            "tag": "8.4",
            "image": "mysql:8.4",
            "docker_network": "app-net",
            "hostname": "db-main",
            "container_name": "upanel-db-mysql-db-main-abc123",
            "data_subdir": "mysql-db-main-abc123",
            "admin_user": "root",
            "admin_password": "FakeDbPass123!",
            "initial_db": "",
            "host_port": None,
            "bind_ip": "127.0.0.1",
            "restart_policy": "unless-stopped",
        },
    )
    assert r_nosock["ok"] is False

    # 2. Rejects root user and built-in networks
    state = {"net_rc": 0, "net_driver": "bridge", "attached": []}

    def inspect_runner(argv, **kw):
        idx = argv.index("docker")
        dargs = list(argv[idx + 1 :])
        if dargs[:2] == ["network", "inspect"]:
            if state["net_rc"] != 0:
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such network")
            containers = {
                c["Id"]: {"Name": c["Name"].lstrip("/")} for c in state["attached"]
            }
            payload = [
                {
                    "Name": dargs[-1],
                    "Driver": state["net_driver"],
                    "Containers": containers,
                }
            ]
            return subprocess.CompletedProcess(argv, 0, json.dumps(payload), "")
        if dargs[0] == "inspect":
            return subprocess.CompletedProcess(argv, 0, json.dumps(state["attached"]), "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    cfg, _pw, _ = _setup_db_worker_env(tmp_path, monkeypatch, inspect_runner, socket_exists=True)

    base_params = {
        "username": "alice",
        "engine": "mysql",
        "tag": "8.4",
        "image": "mysql:8.4",
        "docker_network": "app-net",
        "hostname": "db-main",
        "container_name": "upanel-db-mysql-db-main-abc123",
        "data_subdir": "mysql-db-main-abc123",
        "admin_user": "root",
        "admin_password": "FakeDbPass123!",
        "initial_db": "",
        "host_port": None,
        "bind_ip": "127.0.0.1",
        "restart_policy": "unless-stopped",
    }

    assert _dispatch_db(cfg, "db.instances.create", {**base_params, "username": "root"})["ok"] is False

    for builtin_net in ("bridge", "host", "none"):
        r_net = _dispatch_db(cfg, "db.instances.create", {**base_params, "docker_network": builtin_net})
        assert r_net["ok"] is False

    # Missing network
    state["net_rc"] = 1
    assert _dispatch_db(cfg, "db.instances.create", base_params)["ok"] is False
    state["net_rc"] = 0

    # Duplicate Config.Hostname on same network
    state["attached"] = [
        {
            "Id": "aaaa1111bbbb2222cccc3333",
            "Name": "/other-container",
            "Config": {"Hostname": "db-main"},
            "NetworkSettings": {"Networks": {"app-net": {"Aliases": ["aaaa1111bbbb"]}}},
        }
    ]
    r_dup_host = _dispatch_db(cfg, "db.instances.create", base_params)
    assert r_dup_host["ok"] is False
    assert "db-main" in r_dup_host["error"]

    # Duplicate container Name on same network
    state["attached"] = [
        {
            "Id": "aaaa1111bbbb2222cccc3333",
            "Name": "/db-main",
            "Config": {"Hostname": "other-host"},
            "NetworkSettings": {"Networks": {"app-net": {"Aliases": ["aaaa1111bbbb"]}}},
        }
    ]
    assert _dispatch_db(cfg, "db.instances.create", base_params)["ok"] is False

    # Duplicate network alias on same network
    state["attached"] = [
        {
            "Id": "aaaa1111bbbb2222cccc3333",
            "Name": "/other-container",
            "Config": {"Hostname": "other-host"},
            "NetworkSettings": {"Networks": {"app-net": {"Aliases": ["aaaa1111bbbb", "db-main"]}}},
        }
    ]
    assert _dispatch_db(cfg, "db.instances.create", base_params)["ok"] is False


@pytest.mark.parametrize(
    "engine,tag,host_port,expected_target,expected_db_port",
    [
        ("mysql", "8.4", 20105, "/var/lib/mysql", 3306),
        ("postgres", "18-alpine", None, "/var/lib/postgresql/data", 5432),
        ("mongo", "8.0", 20106, "/data/db", 27017),
    ],
)
def test_db_instance_create_run_args_env_file_and_pgdata(
    tmp_path, monkeypatch, engine, tag, host_port, expected_target, expected_db_port
):
    import json

    recorded: list[dict] = []

    def runner(argv, **kw):
        idx = argv.index("docker")
        dargs = list(argv[idx + 1 :])
        env_contents = ""
        if "--env-file" in dargs:
            ef = dargs[dargs.index("--env-file") + 1]
            with open(ef, "r", encoding="utf-8") as fh:
                env_contents = fh.read()
        recorded.append({"dargs": dargs, "env_file": env_contents, "input_text": kw.get("input_text")})

        if dargs[:2] == ["network", "inspect"]:
            return subprocess.CompletedProcess(
                argv, 0, json.dumps([{"Name": "app-net", "Driver": "bridge", "Containers": {}}]), ""
            )
        if dargs[:2] == ["image", "inspect"]:
            # Pretend mongo needs pull while mysql/postgres are cached
            rc = 1 if engine == "mongo" else 0
            return subprocess.CompletedProcess(argv, rc, "[]", "")
        if dargs[0] == "pull":
            return subprocess.CompletedProcess(argv, 0, "Pulled", "")
        if dargs[0] == "run":
            return subprocess.CompletedProcess(argv, 0, "deadbeef1234567890abcdef12345678\n", "")
        if dargs[0] == "inspect":
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    [
                        {
                            "Id": "deadbeef1234567890abcdef12345678",
                            "State": {"Status": "running", "Running": True},
                            "NetworkSettings": {"Networks": {"app-net": {"IPAddress": "172.30.0.5"}}},
                        }
                    ]
                ),
                "",
            )
        if dargs[0] == "exec":
            return subprocess.CompletedProcess(argv, 0, '{"ok":1}\n', "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    cfg, fake_pw, chown_calls = _setup_db_worker_env(tmp_path, monkeypatch, runner)
    subdir = f"{engine}-primary-a1b2c3"
    cname = f"upanel-db-{engine}-primary-a1b2c3"
    secret_pw = "FakeSecretPass123!"

    res = _dispatch_db(
        cfg,
        "db.instances.create",
        {
            "username": "alice",
            "engine": engine,
            "tag": tag,
            "image": f"{engine}:{tag}",
            "docker_network": "app-net",
            "hostname": "primary-db",
            "container_name": cname,
            "data_subdir": subdir,
            "admin_user": "postgres" if engine == "postgres" else "root",
            "admin_password": secret_pw,
            "initial_db": "appdb",
            "host_port": host_port,
            "bind_ip": "127.0.0.1",
            "restart_policy": "unless-stopped",
        },
    )
    assert res["ok"] is True, res
    out = res["result"]
    assert out["status"] == "running"
    assert out["ready"] is True
    assert out["network_ip"] == "172.30.0.5"

    # Default db_data_root resolves to <dirname(base_home)>/upanel-databases
    expected_root = tmp_path / "upanel-databases"
    expected_user_dir = expected_root / "alice"
    expected_inst_dir = expected_user_dir / subdir
    assert expected_inst_dir.is_dir()
    assert out["data_path"] == str(expected_inst_dir)
    assert os.stat(expected_root).st_mode & 0o777 == 0o711
    assert os.stat(expected_user_dir).st_mode & 0o777 == 0o700
    assert os.stat(expected_inst_dir).st_mode & 0o777 == 0o755
    assert (str(expected_root), 0, 0) in chown_calls
    assert (str(expected_user_dir), fake_pw.pw_uid, fake_pw.pw_gid) in chown_calls
    assert (str(expected_inst_dir), fake_pw.pw_uid, fake_pw.pw_gid) in chown_calls

    # Pre-pull check: pull only when image inspect failed
    pulls = [c for c in recorded if c["dargs"][0] == "pull"]
    assert len(pulls) == (1 if engine == "mongo" else 0)

    # Verify docker run arguments and absence of secrets in argv
    run_rec = next(c for c in recorded if c["dargs"][0] == "run")
    dargs = run_rec["dargs"]
    assert "--network" in dargs and dargs[dargs.index("--network") + 1] == "app-net"
    assert "--hostname" in dargs and dargs[dargs.index("--hostname") + 1] == "primary-db"
    assert "--network-alias" in dargs and dargs[dargs.index("--network-alias") + 1] == "primary-db"
    assert "--name" in dargs and dargs[dargs.index("--name") + 1] == cname
    assert "--env-file" in dargs
    assert f"{expected_inst_dir}:{expected_target}" in dargs
    assert secret_pw not in " ".join(dargs)
    assert secret_pw in run_rec["env_file"]

    if host_port is not None:
        assert "-p" in dargs and f"127.0.0.1:{host_port}:{expected_db_port}/tcp" in dargs
    else:
        assert "-p" not in dargs

    if engine == "postgres":
        assert "PGDATA=/var/lib/postgresql/data/pgdata" in run_rec["env_file"]

    if engine == "mongo":
        probe = next(c for c in recorded if c["dargs"][0] == "exec")
        assert "mongosh" in probe["dargs"]
        assert "/dev/stdin" in probe["dargs"]
        assert secret_pw not in " ".join(probe["dargs"])
        assert 'db.getSiblingDB("admin").auth(' in (probe["input_text"] or "")


def test_db_instance_failure_cleanup_symlink_and_status_batch(tmp_path, monkeypatch):
    import json

    rm_calls: list[list[str]] = []

    def fail_run_runner(argv, **kw):
        idx = argv.index("docker")
        dargs = list(argv[idx + 1 :])
        if dargs[:2] == ["network", "inspect"]:
            return subprocess.CompletedProcess(
                argv, 0, json.dumps([{"Name": "app-net", "Driver": "bridge", "Containers": {}}]), ""
            )
        if dargs[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        if dargs[0] == "run":
            return subprocess.CompletedProcess(argv, 0, "badcid123456\n", "")
        if dargs[0] == "inspect":
            # Container exited immediately during readiness check
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps([{"Id": "badcid123456", "State": {"Status": "exited", "Running": False}}]),
                "",
            )
        if dargs[0] == "logs":
            return subprocess.CompletedProcess(argv, 0, "fatal startup error\n", "")
        if dargs[0] == "rm":
            rm_calls.append(dargs)
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    cfg, _pw, _ = _setup_db_worker_env(tmp_path, monkeypatch, fail_run_runner)
    cfg.db_data_dir = str(tmp_path / "custom-db-root")

    res = _dispatch_db(
        cfg,
        "db.instances.create",
        {
            "username": "alice",
            "engine": "postgres",
            "tag": "17-alpine",
            "image": "postgres:17-alpine",
            "docker_network": "app-net",
            "hostname": "bad-pg",
            "container_name": "upanel-db-postgres-bad-pg-112233",
            "data_subdir": "postgres-bad-pg-112233",
            "admin_user": "postgres",
            "admin_password": "FakeDbPass123!",
            "initial_db": "",
            "host_port": None,
            "bind_ip": "127.0.0.1",
            "restart_policy": "unless-stopped",
        },
    )
    assert res["ok"] is False
    assert rm_calls and "-f" in rm_calls[0] and "-v" in rm_calls[0]
    # Newly created instance dir must be rolled back on create failure
    assert not (tmp_path / "custom-db-root" / "alice" / "postgres-bad-pg-112233").exists()

    # Symlink rejection inside db_data_root/<user>
    outside = tmp_path / "outside"
    outside.mkdir()
    user_db_dir = tmp_path / "custom-db-root" / "alice"
    user_db_dir.mkdir(parents=True, exist_ok=True)
    os.symlink(str(outside), str(user_db_dir / "sym-subdir"))

    r_sym = _dispatch_db(
        cfg,
        "db.instances.delete",
        {
            "username": "alice",
            "container": "upanel-db-mysql-sym-112233",
            "data_subdir": "sym-subdir",
            "delete_data": True,
        },
    )
    assert r_sym["ok"] is False
    assert outside.exists()

    # delete_data=False keeps directory; delete_data=True removes real directory
    real_sub = user_db_dir / "real-subdir"
    real_sub.mkdir()
    (real_sub / "ibdata1").write_text("data", encoding="utf-8")
    r_keep = _dispatch_db(
        cfg,
        "db.instances.delete",
        {
            "username": "alice",
            "container": "upanel-db-mysql-real-112233",
            "data_subdir": "real-subdir",
            "delete_data": False,
        },
    )
    assert r_keep["ok"] is True
    assert real_sub.exists()

    r_del = _dispatch_db(
        cfg,
        "db.instances.delete",
        {
            "username": "alice",
            "container": "upanel-db-mysql-real-112233",
            "data_subdir": "real-subdir",
            "delete_data": True,
        },
    )
    assert r_del["ok"] is True
    assert not real_sub.exists()

    # status_batch handles partial docker inspect exit code 1 cleanly
    def batch_runner(argv, **kw):
        idx = argv.index("docker")
        dargs = list(argv[idx + 1 :])
        if dargs[0] == "inspect":
            payload = [
                {
                    "Id": "cid-present-001",
                    "Name": "/db-alive",
                    "State": {"Status": "running", "Running": True},
                    "NetworkSettings": {"Networks": {"app-net": {"IPAddress": "172.30.0.8"}}},
                }
            ]
            return subprocess.CompletedProcess(
                argv, 1, json.dumps(payload), "Error: No such object: db-gone"
            )
        return subprocess.CompletedProcess(argv, 0, "", "")

    cfg_batch, _pw, _ = _setup_db_worker_env(tmp_path, monkeypatch, batch_runner)
    r_batch = _dispatch_db(
        cfg_batch,
        "db.instances.status_batch",
        {"username": "alice", "containers": ["db-alive", "db-gone"]},
    )
    assert r_batch["ok"] is True, r_batch
    statuses = r_batch["result"]["statuses"]
    assert statuses["db-alive"]["status"] == "running"
    assert statuses["db-alive"]["network_ip"] == "172.30.0.8"
    assert statuses["db-gone"]["status"] == "missing"

    # cleanup_user_db_data removes <db_data_root>/alice
    cfg_batch.db_data_dir = str(tmp_path / "custom-db-root")
    r_clean = _dispatch_db(cfg_batch, "db.user.cleanup_data", {"username": "alice"})
    assert r_clean["ok"] is True
    assert not user_db_dir.exists()


def test_db_inspect_filters_secret_env_and_action_logs(tmp_path, monkeypatch):
    import json

    def runner(argv, **kw):
        idx = argv.index("docker")
        dargs = list(argv[idx + 1 :])
        if dargs[0] == "inspect":
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps(
                    [
                        {
                            "Id": "cid-1",
                            "Name": "/upanel-db-mysql-demo-123456",
                            "Created": "2026-12-20T00:00:00Z",
                            "State": {"Status": "running", "Running": True, "Pid": 555, "ExitCode": 0},
                            "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}},
                            "Config": {
                                "Image": "mysql:8.4",
                                "Entrypoint": [],
                                "Cmd": ["mysqld"],
                                "WorkingDir": "/",
                                "Env": [
                                    "PATH=/usr/bin",
                                    "MYSQL_ROOT_PASSWORD=TopSecretValue!",
                                    "POSTGRES_PASSWORD=AnotherSecret!",
                                ],
                            },
                            "Mounts": [],
                            "NetworkSettings": {"Networks": {"app-net": {"IPAddress": "172.30.0.9", "Gateway": "172.30.0.1"}}},
                        }
                    ]
                ),
                "",
            )
        if dargs[0] == "logs":
            return subprocess.CompletedProcess(argv, 0, "ready for connections\n", "")
        return subprocess.CompletedProcess(argv, 0, "ok\n", "")

    cfg, _pw, _ = _setup_db_worker_env(tmp_path, monkeypatch, runner)
    r_act = _dispatch_db(
        cfg, "db.instances.action", {"username": "alice", "container": "upanel-db-mysql-demo-123456", "op": "restart"}
    )
    assert r_act["ok"] is True

    r_logs = _dispatch_db(
        cfg, "db.instances.logs", {"username": "alice", "container": "upanel-db-mysql-demo-123456", "tail": 100}
    )
    assert r_logs["ok"] is True and "ready for connections" in r_logs["result"]["logs"]

    r_insp = _dispatch_db(
        cfg, "db.instances.inspect", {"username": "alice", "container": "upanel-db-mysql-demo-123456"}
    )
    assert r_insp["ok"] is True
    joined_env = "\n".join(r_insp["result"].get("env", []))
    assert "TopSecretValue!" not in joined_env
    assert "AnotherSecret!" not in joined_env


def test_db_mysql_in_db_cli_operations(tmp_path, monkeypatch):
    exec_calls: list[dict] = []

    def runner(argv, **kw):
        idx = argv.index("docker")
        dargs = list(argv[idx + 1 :])
        env_contents = ""
        if "--env-file" in dargs:
            with open(dargs[dargs.index("--env-file") + 1], "r", encoding="utf-8") as fh:
                env_contents = fh.read()
        sql = kw.get("input_text") or ""
        exec_calls.append({"dargs": dargs, "env_file": env_contents, "sql": sql})

        if "SCHEMATA" in sql:
            return subprocess.CompletedProcess(
                argv, 0, "mysql\tutf8mb4\tutf8mb4_0900_ai_ci\nappdb\tutf8mb4\tutf8mb4_unicode_ci\n", ""
            )
        if "FROM mysql.user" in sql and "localhost" in sql:
            return subprocess.CompletedProcess(
                argv, 0, "localhost\n" if "Host" in sql and "COUNT" not in sql.upper() else "1\n", ""
            )
        if "FROM mysql.user" in sql and "SHOW GRANTS" not in sql:
            return subprocess.CompletedProcess(
                argv, 0, "root\t%\tcaching_sha2_password\nroot\tlocalhost\tcaching_sha2_password\nappuser\t%\tcaching_sha2_password\n", ""
            )
        if "FROM mysql.db" in sql:
            return subprocess.CompletedProcess(argv, 0, "appuser\t%\tappdb\tY\tY\tN\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    cfg, _pw, _ = _setup_db_worker_env(tmp_path, monkeypatch, runner)
    base = {
        "username": "alice",
        "container": "upanel-db-mysql-demo-123456",
        "engine": "mysql",
        "admin_user": "root",
        "admin_password": "FakeAdminPw123!",
    }

    dbs = _dispatch_db(cfg, "db.databases.list", base)
    assert dbs["ok"] is True
    assert any(d["name"] == "appdb" and not d["system"] for d in dbs["result"]["databases"])

    assert _dispatch_db(
        cfg, "db.databases.create", {**base, "database": "orders", "charset": "utf8mb4", "collation": "utf8mb4_unicode_ci"}
    )["ok"] is True
    assert "CREATE DATABASE `orders`" in exec_calls[-1]["sql"]

    assert _dispatch_db(cfg, "db.databases.delete", {**base, "database": "orders"})["ok"] is True
    assert "DROP DATABASE `orders`" in exec_calls[-1]["sql"]

    users = _dispatch_db(cfg, "db.users.list", base)
    assert users["ok"] is True
    assert any(u["user"] == "appuser" for u in users["result"]["users"])

    new_pw = "FakeUserPw999!"
    assert _dispatch_db(
        cfg,
        "db.users.create",
        {**base, "db_user": "appuser", "db_password": new_pw, "host": "%", "database": "appdb", "privileges": "read_write"},
    )["ok"] is True
    assert "FakeAdminPw123!" not in " ".join(exec_calls[-1]["dargs"])
    assert new_pw not in " ".join(exec_calls[-1]["dargs"])
    assert "MYSQL_PWD=FakeAdminPw123!" in exec_calls[-1]["env_file"]
    assert "CREATE USER 'appuser'@'%'" in exec_calls[-1]["sql"]

    # Grant wildcard *.*
    assert _dispatch_db(
        cfg,
        "db.users.grant",
        {**base, "db_user": "appuser", "host": "%", "database": "*", "privileges": "read", "op": "grant"},
    )["ok"] is True
    assert "ON *.*" in exec_calls[-1]["sql"]

    # Reset root@% password also updates root@localhost when present
    exec_calls.clear()
    assert _dispatch_db(
        cfg,
        "db.users.reset_password",
        {**base, "db_user": "root", "host": "%", "new_password": "NewRootPw123!"},
    )["ok"] is True
    combined_sql = "\n".join(c["sql"] for c in exec_calls)
    assert "ALTER USER 'root'@'%'" in combined_sql
    assert "'root'@'localhost'" in combined_sql
    assert "NewRootPw123!" not in " ".join(exec_calls[-1]["dargs"])

    assert _dispatch_db(
        cfg, "db.users.delete", {**base, "db_user": "appuser", "host": "%"}
    )["ok"] is True


def test_db_postgres_in_db_cli_operations(tmp_path, monkeypatch):
    exec_calls: list[dict] = []

    def runner(argv, **kw):
        idx = argv.index("docker")
        dargs = list(argv[idx + 1 :])
        env_contents = ""
        if "--env-file" in dargs:
            with open(dargs[dargs.index("--env-file") + 1], "r", encoding="utf-8") as fh:
                env_contents = fh.read()
        sql = kw.get("input_text") or ""
        exec_calls.append({"dargs": dargs, "env_file": env_contents, "sql": sql})

        if "pg_database" in sql and "pg_database_size" in sql:
            return subprocess.CompletedProcess(
                argv, 0, "postgres\tpostgres\tUTF8\t8192\nappdb\tpostgres\tUTF8\t16384\n", ""
            )
        if "pg_database" in sql and "aclexplode" not in sql:
            return subprocess.CompletedProcess(argv, 0, "postgres\nappdb\nanalytics\n", "" )
        if "aclexplode" in sql:
            return subprocess.CompletedProcess(argv, 0, "appdb\tappuser\tCTc\n", "")
        if "pg_roles" in sql:
            return subprocess.CompletedProcess(
                argv, 0, "postgres\tt\tt\tt\tt\nappuser\tf\tf\tf\tt\n", ""
            )
        return subprocess.CompletedProcess(argv, 0, "", "")

    cfg, _pw, _ = _setup_db_worker_env(tmp_path, monkeypatch, runner)
    base = {
        "username": "alice",
        "container": "upanel-db-postgres-demo-123456",
        "engine": "postgres",
        "admin_user": "postgres",
        "admin_password": "FakePgAdmin123!",
    }

    # Create DB must REVOKE ALL FROM PUBLIC
    assert _dispatch_db(cfg, "db.databases.create", {**base, "database": "appdb"})["ok"] is True
    combined_create = "\n".join(c["sql"] for c in exec_calls)
    assert 'CREATE DATABASE "appdb"' in combined_create
    assert 'REVOKE ALL ON DATABASE "appdb" FROM PUBLIC' in combined_create

    # Create user with dollar-sign-laden password uses non-colliding dollar quote & keeps password out of argv
    exec_calls.clear()
    tricky_pw = "abc$up_123456$xyz'\"\\"
    assert _dispatch_db(
        cfg,
        "db.users.create",
        {**base, "db_user": "appuser", "db_password": tricky_pw, "database": "appdb", "privileges": "read_write"},
    )["ok"] is True
    assert tricky_pw not in " ".join(exec_calls[0]["dargs"])
    assert "PGPASSWORD=FakePgAdmin123!" in exec_calls[0]["env_file"]
    assert tricky_pw in exec_calls[0]["sql"]

    # Grant rejects '*' on PostgreSQL
    assert _dispatch_db(
        cfg, "db.users.grant", {**base, "db_user": "appuser", "database": "*", "privileges": "read", "op": "grant"}
    )["ok"] is False

    # Delete user runs REASSIGN/DROP OWNED across ALL non-template DBs
    exec_calls.clear()
    assert _dispatch_db(cfg, "db.users.delete", {**base, "db_user": "appuser"})["ok"] is True
    targeted_dbs = [c["dargs"][c["dargs"].index("-d") + 1] for c in exec_calls if "-d" in c["dargs"]]
    assert {"postgres", "appdb", "analytics"}.issubset(set(targeted_dbs))
    all_sql = "\n".join(c["sql"] for c in exec_calls)
    assert 'REASSIGN OWNED BY "appuser" TO "postgres"' in all_sql
    assert 'DROP OWNED BY "appuser"' in all_sql
    assert 'DROP ROLE "appuser"' in all_sql


def test_db_mongo_in_db_cli_operations(tmp_path, monkeypatch):
    import json

    exec_calls: list[dict] = []

    def runner(argv, **kw):
        idx = argv.index("docker")
        dargs = list(argv[idx + 1 :])
        env_contents = ""
        if "--env-file" in dargs:
            with open(dargs[dargs.index("--env-file") + 1], "r", encoding="utf-8") as fh:
                env_contents = fh.read()
        script = kw.get("input_text") or ""
        exec_calls.append({"dargs": dargs, "env_file": env_contents, "script": script})

        if "listDatabases" in script and "getUsers" not in script:
            return subprocess.CompletedProcess(
                argv, 0, json.dumps([{"name": "admin", "sizeOnDisk": 4096}, {"name": "shop", "sizeOnDisk": 8192}]) + "\n", ""
            )
        if "getUsers" in script:
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps([{"user": "root", "auth_db": "admin", "db": "admin", "roles": [{"role": "root", "db": "admin"}], "system": True}]) + "\n",
                "",
            )
        return subprocess.CompletedProcess(argv, 0, json.dumps({"ok": 1}) + "\n", "")

    cfg, _pw, _ = _setup_db_worker_env(tmp_path, monkeypatch, runner)
    base = {
        "username": "alice",
        "container": "upanel-db-mongo-demo-123456",
        "engine": "mongo",
        "admin_user": "root",
        "admin_password": "FakeMongoAdmin123!",
    }

    dbs = _dispatch_db(cfg, "db.databases.list", base)
    assert dbs["ok"] is True
    assert any(d["name"] == "shop" and not d["system"] for d in dbs["result"]["databases"])
    call0 = exec_calls[-1]
    assert "mongosh" in call0["dargs"] and "/dev/stdin" in call0["dargs"]
    assert "FakeMongoAdmin123!" not in " ".join(call0["dargs"])
    assert "UPANEL_ROOT_PWD=FakeMongoAdmin123!" in call0["env_file"]
    assert 'db.getSiblingDB("admin").auth(' in call0["script"]

    # Create user + wildcard grant
    assert _dispatch_db(
        cfg,
        "db.users.create",
        {**base, "db_user": "reporter", "db_password": "FakeReportPw123!", "auth_db": "admin", "database": "*", "privileges": "read"},
    )["ok"] is True
    assert "FakeReportPw123!" not in " ".join(exec_calls[-1]["dargs"])
    assert "UPANEL_TARGET_PWD=FakeReportPw123!" in exec_calls[-1]["env_file"]

    assert _dispatch_db(
        cfg,
        "db.users.grant",
        {**base, "db_user": "reporter", "auth_db": "admin", "database": "*", "privileges": "read_write", "op": "grant"},
    )["ok"] is True

    assert _dispatch_db(
        cfg,
        "db.users.reset_password",
        {**base, "db_user": "root", "auth_db": "admin", "new_password": "FakeNewMongoRoot123!"},
    )["ok"] is True
    assert "FakeNewMongoRoot123!" not in " ".join(exec_calls[-1]["dargs"])
    assert "UPANEL_NEW_PWD=FakeNewMongoRoot123!" in exec_calls[-1]["env_file"]


def test_docker_container_hostname_and_recreate_with_rollback(tmp_path, monkeypatch):
    import json as _json

    home_alice = tmp_path / "home" / "alice"
    (home_alice / "data").mkdir(parents=True)
    fake_pw = type(
        "PW",
        (),
        {
            "pw_name": "alice",
            "pw_uid": 10022,
            "pw_gid": 10022,
            "pw_dir": str(home_alice),
            "pw_shell": "/bin/bash",
        },
    )()
    monkeypatch.setattr(handlers_docker.pwd, "getpwnam", lambda name: fake_pw)
    monkeypatch.setattr(
        handlers_docker.os.path,
        "exists",
        lambda p: True if "docker.sock" in str(p) else os.path.lexists(p),
    )

    calls = []
    fail_run = {"value": False}
    inspect_payload = [
        {
            "Id": "aaa111222333444555",
            "Name": "/web-app",
            "Created": "2026-12-20T00:00:00Z",
            "Config": {
                "Hostname": "aaa111222333",
                "Image": "nginx:1.27-alpine",
                "Env": ["TZ=UTC"],
                "Cmd": ["nginx", "-g", "daemon off;"],
                "Labels": {},
            },
            "HostConfig": {
                "RestartPolicy": {"Name": "unless-stopped"},
                "PortBindings": {
                    "80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "20010"}]
                },
            },
            "State": {"Status": "running", "Running": True, "Pid": 4242, "ExitCode": 0},
            "NetworkSettings": {
                "Networks": {
                    "appnet": {
                        "IPAddress": "172.20.0.5",
                        "Gateway": "172.20.0.1",
                        "Aliases": ["aaa111222333", "web-old"],
                    }
                }
            },
            "Mounts": [
                {"Type": "bind", "Source": str(home_alice / "data"), "Destination": "/data", "RW": True},
                {"Type": "volume", "Name": "cache_vol", "Source": "/var/lib/docker/volumes/cache_vol/_data", "Destination": "/cache", "RW": True},
            ],
        }
    ]

    def runner(argv, **kw):
        calls.append(list(argv))
        if "inspect" in argv:
            return subprocess.CompletedProcess(argv, 0, _json.dumps(inspect_payload), "")
        if "run" in argv:
            if fail_run["value"]:
                return subprocess.CompletedProcess(argv, 1, "", "port conflict simulated")
            return subprocess.CompletedProcess(argv, 0, "bbb999888777666555\n", "")
        return subprocess.CompletedProcess(argv, 0, "ok\n", "")

    cfg = _make_cfg(tmp_path, runner=runner)

    cr = handlers_docker.create_container(
        cfg,
        {
            "username": "alice",
            "name": "web-app",
            "hostname": "web-host",
            "image": "nginx:1.27-alpine",
            "network": "appnet",
            "ports": [{"bind_ip": "127.0.0.1", "host_port": 20010, "container_port": 80, "protocol": "tcp"}],
        },
    )
    assert cr["hostname"] == "web-host"
    run_cmd = next(c for c in calls if "run" in c)
    assert "--hostname" in run_cmd and "web-host" in run_cmd
    assert "--network-alias" in run_cmd

    insp = handlers_docker.container_inspect(cfg, "alice", "web-app")
    assert insp["hostname"] == "aaa111222333"
    assert insp["networks"][0]["aliases"] == ["web-old"]
    assert insp["port_bindings"][0]["host_port"] == 20010
    assert insp["mounts"][1]["volume_name"] == "cache_vol"

    calls.clear()
    rec = handlers_docker.recreate_container(
        cfg,
        {
            "username": "alice",
            "container": "web-app",
            "hostname": "web-new",
            "pull_image": True,
        },
    )
    assert rec["recreated"] is True
    assert rec["hostname"] == "web-new"
    assert any("pull" in c for c in calls)
    assert any("stop" in c for c in calls)
    assert any("rename" in c for c in calls)
    rec_run = next(c for c in calls if "run" in c)
    assert "--hostname" in rec_run and "web-new" in rec_run
    assert "--network-alias" in rec_run
    assert any("cache_vol:/cache" in tok for tok in rec_run)
    assert any("rm" in c and "-f" in c for c in calls)

    # Rollback on docker run failure restores original container
    calls.clear()
    fail_run["value"] = True
    with pytest.raises(RuntimeError, match="自动回滚"):
        handlers_docker.recreate_container(
            cfg, {"username": "alice", "container": "web-app", "hostname": "web-fail"}
        )
    assert sum(1 for c in calls if "rename" in c) == 2
    assert any("start" in c and "aaa111222333444555" in c for c in calls)

    # DB-managed container guardrail
    inspect_payload[0]["Config"]["Labels"] = {"upanel.db.engine": "postgres"}
    with pytest.raises(ValidationError, match="数据库"):
        handlers_docker.recreate_container(cfg, {"username": "alice", "container": "web-app"})


def test_nginx_render_route_with_sso(tmp_path):
    cfg = _make_cfg(tmp_path)
    cert_dir = tmp_path / "certs" / "example.com"
    cert_dir.mkdir(parents=True)
    (cert_dir / "fullchain.pem").write_text("CERT")
    (cert_dir / "privkey.pem").write_text("KEY")

    route_sso = {
        "id": 15,
        "kind": "subdomain",
        "base_domain": "example.com",
        "fqdn": "secure.example.com",
        "target_port": 20015,
        "websocket": True,
        "client_max_body": "50m",
        "tls_enabled": True,
        "enabled": True,
        "sso_enabled": True,
    }
    handlers_nginx.sync_route(cfg, {"route": route_sso})
    conf = (tmp_path / "nginx" / "conf.d" / "route-15.conf").read_text(encoding="utf-8")
    assert "# Managed by upanel — route 15 [SSO]" in conf
    assert "location = /_upanel_sso/verify {" in conf
    assert "proxy_pass http://127.0.0.1:18000/api/sso/verify;" in conf
    assert 'proxy_set_header X-Upanel-Route-Id "15";' in conf
    assert "location = /_upanel_sso/gate {" in conf
    assert "location = /_upanel_sso/forbidden {" in conf
    assert "location ^~ /_upanel_sso/ {" in conf
    assert "proxy_pass http://127.0.0.1:18000/api/sso/route/15/;" in conf
    assert "auth_request /_upanel_sso/verify;" in conf
    assert "error_page 401 = /_upanel_sso/gate;" in conf
    assert "error_page 403 = /_upanel_sso/forbidden;" in conf
    assert "proxy_intercept_errors off;" in conf
    assert "proxy_set_header X-Upanel-User $upanel_sso_user;" in conf
    assert "proxy_set_header X-Forwarded-User $upanel_sso_user;" in conf
    assert "proxy_set_header Remote-User $upanel_sso_user;" in conf
    # ACME challenge stays outside SSO auth_request
    assert "location ^~ /.well-known/acme-challenge/" in conf

    # Disabling SSO removes all auth_request directives cleanly
    handlers_nginx.sync_route(cfg, {"route": {**route_sso, "sso_enabled": False}})
    conf_off = (tmp_path / "nginx" / "conf.d" / "route-15.conf").read_text(encoding="utf-8")
    assert "auth_request" not in conf_off
    assert "/_upanel_sso/" not in conf_off
