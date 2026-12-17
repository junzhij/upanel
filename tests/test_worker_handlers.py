import base64
import os
import subprocess
import pytest

from shared.validators import ValidationError
from worker.config import WorkerConfig
from worker import handlers_docker, handlers_nginx, handlers_ssh, handlers_user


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
