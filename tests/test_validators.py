import base64
import pytest

from shared.validators import (
    ValidationError,
    is_subdomain_or_equal,
    parse_agy_version_key,
    validate_agy_version,
    validate_archive_format,
    validate_chmod_mode,
    validate_client_max_body,
    validate_container_env,
    validate_container_ports,
    validate_container_volumes,
    validate_docker_hostname,
    validate_docker_image_ref,
    validate_docker_name,
    validate_domain,
    validate_file_entry_name,
    validate_file_scope,
    validate_home_dir,
    validate_ip_addr,
    validate_json_object,
    validate_node_app_name,
    validate_node_app_op,
    validate_node_cmd,
    validate_node_pm,
    validate_node_version,
    parse_node_version_key,
    validate_password,
    validate_pem_bundle,
    validate_port,
    validate_port_block,
    validate_journal_lines,
    validate_journal_priority,
    validate_journal_since,
    validate_screen_command,
    validate_screen_cwd,
    validate_screen_name,
    validate_screen_send_text,
    validate_screen_session_id,
    validate_ssh_pubkey_line,
    validate_sso_allowed_users,
    validate_sso_bypass_paths,
    validate_sso_mode,
    validate_subdomain_label,
    validate_subnet_cidr,
    validate_systemd_op,
    validate_systemd_scope,
    validate_systemd_unit,
    validate_systemd_unit_content,
    validate_terminal_size,
    validate_username,
    ALLOWED_DB_ENGINES,
    ALLOWED_DB_INSTANCE_OPS,
    ALLOWED_DB_STATUSES,
    ALLOWED_MONGO_ROLES,
    ALLOWED_MYSQL_PRIVILEGES,
    ALLOWED_POSTGRES_PRIVILEGES,
    DB_DEFAULT_ADMIN_USERS,
    DB_DEFAULT_PORTS,
    DB_DEFAULT_TAGS,
    DB_ENGINE_PRESETS,
    DB_PRIVILEGE_PROFILES,
    RESERVED_DB_USERS,
    RESERVED_SYSTEM_DBS,
    build_db_image_ref,
    validate_db_charset,
    validate_db_collation,
    validate_db_data_subdir,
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
)


def _fake_ed25519(seed: bytes = b"upanel-test-key-blob-0123456789abcdef") -> str:
    return f"ssh-ed25519 {base64.b64encode(seed).decode('ascii')} alice@host"


def test_username_valid_and_invalid():
    assert validate_username("alice") == "alice"
    assert validate_username("dev_01-a") == "dev_01-a"

    for bad in ["root", "upanel", "admin", "me", "Alice", "1alice", "a", "../etc", "a;id", "a b"]:
        with pytest.raises(ValidationError):
            validate_username(bad)

    assert validate_username("admin", allow_reserved=True) == "admin"
    with pytest.raises(ValidationError):
        validate_username("root", allow_reserved=True)


def test_home_dir_validation():
    assert validate_home_dir("/mnt/data/home/alice", "alice") == "/mnt/data/home/alice"
    for bad in ["/home/alice", "/mnt/data/home/bob", "/mnt/data/home/../etc", "relative/alice"]:
        with pytest.raises(ValidationError):
            validate_home_dir(bad, "alice")


def test_ssh_pubkey_rejects_options_and_multiline():
    ktype, norm, comment = validate_ssh_pubkey_line(_fake_ed25519())
    assert ktype == "ssh-ed25519"
    assert comment == "alice@host"
    assert "alice@host" not in norm
    assert len(norm.split()) == 2

    raw = _fake_ed25519()
    for bad in [
        f'command="/bin/sh" {raw}',
        f'environment="FOO=bar" {raw}',
        f"{raw}\n{raw}",
        f"{raw}\r{raw}",
        "ssh-ed25519 not-valid-base64!!!",
        "ssh-dss AAAAB3NzaC1kc3MAAACB",
        "",
        "onlyone",
    ]:
        with pytest.raises(ValidationError):
            validate_ssh_pubkey_line(bad)


def test_domains_and_subdomains():
    assert validate_subdomain_label("Blog-01") == "blog-01"
    for bad in ["a.b", "-bad", "bad-", "bad_label", "bad space", "", "a" * 64]:
        with pytest.raises(ValidationError):
            validate_subdomain_label(bad)

    assert validate_domain("Example.COM.") == "example.com"
    assert validate_domain("sub.example.com") == "sub.example.com"
    for bad in ["localhost", "a..b.com", "-a.com", "a.123", "bad host.com", "*.example.com"]:
        with pytest.raises(ValidationError):
            validate_domain(bad)

    assert is_subdomain_or_equal("example.com", "example.com")
    assert is_subdomain_or_equal("a.b.example.com", "example.com")
    assert not is_subdomain_or_equal("notexample.com", "example.com")


def test_ports_and_client_max_body():
    assert validate_port(20000) == 20000
    for bad in [80, 1023, 65536, -1, True, "20000"]:
        with pytest.raises(ValidationError):
            validate_port(bad)

    assert validate_port_block(20000, 20099) == (20000, 20099)
    with pytest.raises(ValidationError):
        validate_port_block(20100, 20000)
    with pytest.raises(ValidationError):
        validate_port_block(20000, 40000)

    assert validate_client_max_body("100M") == "100m"
    for bad in ["0m", "100m; return 200", "-5m", "100", "99999m"]:
        with pytest.raises(ValidationError):
            validate_client_max_body(bad)


def test_json_object_and_pem_and_password():
    obj, fmt = validate_json_object('{"a":1}')
    assert obj == {"a": 1}
    assert '"a": 1' in fmt

    with pytest.raises(ValidationError):
        validate_json_object("[1, 2]")
    with pytest.raises(ValidationError):
        validate_json_object("{bad")
    with pytest.raises(ValidationError):
        validate_json_object('{"x":"' + ("a" * 300_000) + '"}')

    c, k = validate_pem_bundle(
        "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----",
        "-----BEGIN PRIVATE KEY-----\nXYZ\n-----END PRIVATE KEY-----",
    )
    assert c.endswith("\n") and k.endswith("\n")
    with pytest.raises(ValidationError):
        validate_pem_bundle("not a cert", "not a key")

    with pytest.raises(ValidationError):
        validate_password("short")
    assert validate_password("long-enough-pw") == "long-enough-pw"


def test_docker_resource_validators():
    assert validate_docker_name("web-app_1.0") == "web-app_1.0"
    assert validate_docker_name("", required=False) == ""
    for bad_name in ["-flag", ".dot", "a/b", "a b", ""]:
        with pytest.raises(ValidationError):
            validate_docker_name(bad_name)

    assert validate_docker_image_ref("nginx:1.27-alpine") == "nginx:1.27-alpine"
    assert validate_docker_image_ref("ghcr.io/org/app:v1@sha256:abcdef0123") == "ghcr.io/org/app:v1@sha256:abcdef0123"
    for bad_img in ["", "-option", "repo/../evil:latest", "bad space:1", "semi;colon"]:
        with pytest.raises(ValidationError):
            validate_docker_image_ref(bad_img)

    ports = validate_container_ports(
        [{"host_port": 20105, "container_port": 80, "protocol": "TCP", "bind_ip": "127.0.0.1"}],
        port_start=20100,
        port_end=20199,
    )
    assert ports == [
        {"bind_ip": "127.0.0.1", "host_port": 20105, "container_port": 80, "protocol": "tcp"}
    ]
    with pytest.raises(ValidationError, match="outside assigned range"):
        validate_container_ports(
            [{"host_port": 20050, "container_port": 80}],
            port_start=20100,
            port_end=20199,
        )
    with pytest.raises(ValidationError):
        validate_container_ports(
            [{"host_port": 20105, "container_port": 80, "bind_ip": "192.168.1.1"}],
            port_start=20100,
            port_end=20199,
        )

    assert validate_container_env({"APP_ENV": "prod", "PORT": "8080"}) == [
        ("APP_ENV", "prod"),
        ("PORT", "8080"),
    ]
    with pytest.raises(ValidationError):
        validate_container_env({"1INVALID": "x"})
    with pytest.raises(ValidationError):
        validate_container_env({" BAD ": "line1\nline2"})

    vols = validate_container_volumes(
        [
            {"source": "pg_data", "target": "/var/lib/postgresql/data", "readonly": False},
            {"source": "~/site", "target": "/usr/share/nginx/html", "readonly": True},
            {"source": "logs/app", "target": "/var/log/app"},
        ],
        home_dir="/mnt/data/home/alice",
    )
    assert vols[0] == {
        "kind": "volume",
        "source": "pg_data",
        "target": "/var/lib/postgresql/data",
        "readonly": False,
    }
    assert vols[1] == {
        "kind": "bind",
        "source": "/mnt/data/home/alice/site",
        "target": "/usr/share/nginx/html",
        "readonly": True,
    }
    assert vols[2]["source"] == "/mnt/data/home/alice/logs/app"

    for bad_vol in [
        [{"source": "/etc/passwd", "target": "/mnt/passwd"}],
        [{"source": "~/../../etc", "target": "/mnt/etc"}],
        [{"source": "/mnt/data/home/alice_other/data", "target": "/data"}],
        [{"source": "pg_data", "target": "/"}],
        [{"source": "pg_data", "target": "relative/path"}],
    ]:
        with pytest.raises(ValidationError):
            validate_container_volumes(bad_vol, home_dir="/mnt/data/home/alice")

    assert validate_subnet_cidr("172.28.0.0/16") == "172.28.0.0/16"
    assert validate_ip_addr("172.28.0.1") == "172.28.0.1"
    with pytest.raises(ValidationError):
        validate_subnet_cidr("not-a-subnet")
    with pytest.raises(ValidationError):
        validate_ip_addr("999.0.0.1")


def test_agy_version_validators():
    assert validate_agy_version("1.5.32") == "1.5.32"
    assert validate_agy_version("v1.5.31") == "1.5.31"
    assert validate_agy_version("2.0.0-rc.1") == "2.0.0-rc.1"
    assert validate_agy_version("latest", allow_latest=True) == "latest"

    with pytest.raises(ValidationError):
        validate_agy_version("latest", allow_latest=False)
    for bad in ["", "1.5", "../1.5.31", "1.5.31/agy", "1.5.31;id", "v"]:
        with pytest.raises(ValidationError):
            validate_agy_version(bad)

    ordered = ["1.5.9-rc1", "1.5.9", "1.5.31", "1.5.32", "2.0.0"]
    assert sorted(reversed(ordered), key=parse_agy_version_key) == ordered


def test_screen_and_terminal_validators():
    assert validate_screen_name("dev-01.main") == "dev-01.main"
    for bad in ["", "-bad", "a b", "../x", "a/b", "."]:
        with pytest.raises(ValidationError):
            validate_screen_name(bad)

    assert validate_screen_session_id("12345.dev-01") == "12345.dev-01"
    assert validate_screen_session_id("dev_01") == "dev_01"
    for bad in ["", "../etc", "1234.a/b", "bad name", "-S"]:
        with pytest.raises(ValidationError):
            validate_screen_session_id(bad)

    assert validate_screen_cwd("", home_dir="/mnt/data/home/alice") == "/mnt/data/home/alice"
    assert validate_screen_cwd("~", home_dir="/mnt/data/home/alice") == "/mnt/data/home/alice"
    assert validate_screen_cwd("~/proj", home_dir="/mnt/data/home/alice") == "/mnt/data/home/alice/proj"
    assert validate_screen_cwd("/opt/app", home_dir="/mnt/data/home/alice") == "/opt/app"
    with pytest.raises(ValidationError):
        validate_screen_cwd("/opt/\x00bad", home_dir="/mnt/data/home/alice")

    assert validate_screen_command("python3 app.py") == "python3 app.py"
    with pytest.raises(ValidationError):
        validate_screen_command("line1\nline2")

    assert validate_screen_send_text("\x03") == "\x03"
    with pytest.raises(ValidationError):
        validate_screen_send_text("bad\x00input")

    assert validate_terminal_size(120, 36) == (120, 36)
    for bad_c, bad_r in [(10, 36), (500, 36), (120, 2), (True, 36)]:
        with pytest.raises(ValidationError):
            validate_terminal_size(bad_c, bad_r)


def test_systemd_and_journal_validators():
    assert validate_systemd_scope("user") == "user"
    assert validate_systemd_scope("system") == "system"
    with pytest.raises(ValidationError):
        validate_systemd_scope("global")

    assert validate_systemd_unit("myapp") == "myapp.service"
    assert validate_systemd_unit("myapp.service") == "myapp.service"
    assert validate_systemd_unit("app@8080.service") == "app@8080.service"
    for bad in ["", "../evil.service", "foo.timer", "getty@.service", "-bad.service", "a/b.service"]:
        with pytest.raises(ValidationError):
            validate_systemd_unit(bad)

    for op in ["start", "stop", "restart", "reload", "enable", "disable", "reset-failed", "daemon-reload"]:
        assert validate_systemd_op(op) == op
    with pytest.raises(ValidationError):
        validate_systemd_op("mask")

    valid_ini = "[Unit]\nDescription=Demo\n\n[Service]\nExecStart=/bin/true\n"
    assert validate_systemd_unit_content(valid_ini).endswith("\n")
    for bad_ini in ["", "just plain text", "[Service]\nExecStart=/bin/true\x00"]:
        with pytest.raises(ValidationError):
            validate_systemd_unit_content(bad_ini)

    assert validate_journal_lines(200) == 200
    with pytest.raises(ValidationError):
        validate_journal_lines(5000)
    assert validate_journal_since("1 hour ago") == "1 hour ago"
    with pytest.raises(ValidationError):
        validate_journal_since("--evil")
    assert validate_journal_priority("err") == "err"
    with pytest.raises(ValidationError):
        validate_journal_priority("fatal")


def test_node_and_file_validators():
    assert validate_node_version("system") == "system"
    assert validate_node_version("v22.14.0") == "22.14.0"
    with pytest.raises(ValidationError):
        validate_node_version("system", allow_system=False)
    for bad in ["22", "v22.x.0", "../22.0.0", "22.14.0;id"]:
        with pytest.raises(ValidationError):
            validate_node_version(bad)
    assert parse_node_version_key("22.14.0") > parse_node_version_key("20.19.2")

    assert validate_node_app_name("My-Web_01") == "my-web_01"
    for bad in ["", "-bad", "a/b", "my app", "x" * 50]:
        with pytest.raises(ValidationError):
            validate_node_app_name(bad)

    assert validate_node_pm("pnpm") == "pnpm"
    with pytest.raises(ValidationError):
        validate_node_pm("bun")
    assert validate_node_app_op("restart") == "restart"
    with pytest.raises(ValidationError):
        validate_node_app_op("kill")
    assert validate_node_cmd("npm run start", required=True) == "npm run start"
    with pytest.raises(ValidationError):
        validate_node_cmd("", required=True)
    with pytest.raises(ValidationError):
        validate_node_cmd("echo 1\necho 2")

    assert validate_file_scope("user") == "user"
    assert validate_file_scope("system") == "system"
    with pytest.raises(ValidationError):
        validate_file_scope("root")
    assert validate_file_entry_name("index.js") == "index.js"
    for bad in ["", ".", "..", "a/b", "a\\b", "bad\x00name"]:
        with pytest.raises(ValidationError):
            validate_file_entry_name(bad)
    assert validate_chmod_mode("0755") == 0o755
    assert validate_chmod_mode("644") == 0o644
    with pytest.raises(ValidationError):
        validate_chmod_mode("999")
    assert validate_archive_format("zip") == "zip"
    assert validate_archive_format("tar.gz") == "tar.gz"
    with pytest.raises(ValidationError):
        validate_archive_format("rar")


def test_db_constants_and_arm64_presets():
    assert ALLOWED_DB_ENGINES == frozenset({"mysql", "mongo", "postgres"})
    assert DB_DEFAULT_PORTS == {"mysql": 3306, "mongo": 27017, "postgres": 5432}
    assert DB_DEFAULT_ADMIN_USERS == {"mysql": "root", "mongo": "root", "postgres": "postgres"}
    assert DB_ENGINE_PRESETS["mysql"] == ("8.4", "8.0", "9")
    assert DB_ENGINE_PRESETS["mongo"] == ("8.0", "7.0", "6.0")
    assert DB_ENGINE_PRESETS["postgres"] == ("17-alpine", "18-alpine", "16-alpine", "15-alpine", "17", "18")
    for eng, tag in DB_DEFAULT_TAGS.items():
        assert eng in ALLOWED_DB_ENGINES
        assert tag in DB_ENGINE_PRESETS[eng]
    assert ALLOWED_DB_INSTANCE_OPS == frozenset({"start", "stop", "restart"})
    assert {"creating", "running", "starting", "stopped", "exited", "missing", "error"} == ALLOWED_DB_STATUSES
    assert DB_PRIVILEGE_PROFILES == frozenset({"read", "read_write", "admin", "all"})
    assert "ALL PRIVILEGES" in ALLOWED_MYSQL_PRIVILEGES
    assert "CONNECT" in ALLOWED_POSTGRES_PRIVILEGES
    assert "readWriteAnyDatabase" in ALLOWED_MONGO_ROLES


@pytest.mark.parametrize(
    "raw,expected",
    [("mysql", "mysql"), (" MySQL ", "mysql"), ("MONGO", "mongo"), ("Postgres", "postgres")],
)
def test_validate_db_engine_valid(raw, expected):
    assert validate_db_engine(raw) == expected


@pytest.mark.parametrize("bad", ["", "sqlite", "mariadb", "postgresql", None, 123])
def test_validate_db_engine_invalid(bad):
    with pytest.raises(ValidationError):
        validate_db_engine(bad)


def test_validate_db_tag_and_image_ref():
    assert validate_db_tag("", engine="mysql") == DB_DEFAULT_TAGS["mysql"]
    assert validate_db_tag(None, engine="postgres") == DB_DEFAULT_TAGS["postgres"]
    assert validate_db_tag(" 8.4.3-debian ") == "8.4.3-debian"
    assert validate_db_tag("18-alpine", engine="postgres") == "18-alpine"

    for bad in ["", None, "-leading", "8..4", "repo/tag", "8.4:latest", "8.4@sha256", "8.4 bad", 84]:
        with pytest.raises(ValidationError):
            validate_db_tag(bad)

    assert build_db_image_ref("mysql", "") == "mysql:8.4"
    assert build_db_image_ref("postgres", "18-alpine") == "postgres:18-alpine"
    assert build_db_image_ref("mongo", "7.0.14") == "mongo:7.0.14"
    with pytest.raises(ValidationError):
        build_db_image_ref("mysql", "bad:tag")


@pytest.mark.parametrize(
    "raw,expected",
    [("db1", "db1"), (" My-App-DB_0 ".replace("_", "-"), "my-app-db-0"), ("a", "a"), ("a" * 63, "a" * 63)],
)
def test_validate_db_hostname_valid(raw, expected):
    assert validate_db_hostname(raw) == expected


@pytest.mark.parametrize(
    "bad",
    ["", "localhost", "LOCALHOST", "db.internal", "db_1", "-lead", "trail-", "a" * 64, "bad host", None, 1],
)
def test_validate_db_hostname_invalid(bad):
    with pytest.raises(ValidationError):
        validate_db_hostname(bad)


def test_validate_db_network():
    assert validate_db_network("app-net") == "app-net"
    assert validate_db_network(" backend_net.1 ") == "backend_net.1"
    for builtin in ["bridge", "Bridge", "host", "HOST", "none", "None"]:
        with pytest.raises(ValidationError, match="bridge / host / none"):
            validate_db_network(builtin)
    for bad in ["", "-bad", "a/b", "a b", None]:
        with pytest.raises(ValidationError):
            validate_db_network(bad)


def test_validate_db_name():
    assert validate_db_name("app_db-1", engine="postgres") == "app_db-1"
    assert validate_db_name("", required=False) == ""
    assert validate_db_name(None, required=False) == ""
    with pytest.raises(ValidationError):
        validate_db_name("", required=True)

    # Wildcard rules: allowed for mysql/mongo with allow_wildcard=True, always rejected for postgres
    assert validate_db_name("*", engine="mysql", allow_wildcard=True) == "*"
    assert validate_db_name("*", engine="mongo", allow_wildcard=True) == "*"
    with pytest.raises(ValidationError):
        validate_db_name("*", engine="mysql", allow_wildcard=False)
    with pytest.raises(ValidationError, match="PostgreSQL"):
        validate_db_name("*", engine="postgres", allow_wildcard=True)

    # System DB protection
    for eng, sys_dbs in RESERVED_SYSTEM_DBS.items():
        for dbn in sys_dbs:
            with pytest.raises(ValidationError):
                validate_db_name(dbn, engine=eng, allow_reserved=False)
            assert validate_db_name(dbn, engine=eng, allow_reserved=True) == dbn

    for bad in ["-bad", "bad.name", "bad name", "a" * 64, "a;drop"]:
        with pytest.raises(ValidationError):
            validate_db_name(bad, engine="mysql")


def test_validate_db_username():
    assert validate_db_username("app_user-1", engine="mysql") == "app_user-1"
    assert validate_db_username("_svc", engine="postgres") == "_svc"

    for eng, reserved in RESERVED_DB_USERS.items():
        for u in reserved:
            with pytest.raises(ValidationError):
                validate_db_username(u, engine=eng, allow_admin=False)
        admin_u = DB_DEFAULT_ADMIN_USERS[eng]
        assert validate_db_username(admin_u, engine=eng, allow_admin=True) == admin_u

    with pytest.raises(ValidationError, match="pg_"):
        validate_db_username("pg_monitor", engine="postgres", allow_admin=False)
    assert validate_db_username("pg_monitor", engine="postgres", allow_admin=True) == "pg_monitor"

    for bad in ["", "1digit", "bad.user", "bad user", "x" * 33, None]:
        with pytest.raises(ValidationError):
            validate_db_username(bad, engine="mysql")


def test_validate_db_password_host_privileges_subdir_and_charset():
    assert validate_db_password("Pass1234!") == "Pass1234!"
    assert validate_db_password("p" * 128) == "p" * 128
    for bad_pw in ["short7", "p" * 129, "bad\x00pw12", "bad\npw12", "bad\rpw12", 12345678]:
        with pytest.raises(ValidationError):
            validate_db_password(bad_pw)

    assert validate_db_mysql_host(None) == "%"
    assert validate_db_mysql_host("") == "%"
    assert validate_db_mysql_host("127.0.0.1") == "127.0.0.1"
    assert validate_db_mysql_host("172.%") == "172.%"
    for bad_host in ["127..0.1", "a'b", 'a"b', "a`b", "bad host", 123]:
        with pytest.raises(ValidationError):
            validate_db_mysql_host(bad_host)

    for op in ("start", "stop", "restart"):
        assert validate_db_instance_op(op) == op
    with pytest.raises(ValidationError):
        validate_db_instance_op("remove")

    assert validate_db_privileges("READ_WRITE", engine="mysql") == ["read_write"]
    assert validate_db_privileges(["select", "SELECT", "insert"], engine="mysql") == ["SELECT", "INSERT"]
    assert validate_db_privileges(["connect", "select"], engine="postgres") == ["CONNECT", "SELECT"]
    assert validate_db_privileges(["readwrite", "dbadmin"], engine="mongo") == ["readWrite", "dbAdmin"]
    for bad_priv in ["superuser", [], ["DROP TABLE"], ""]:
        with pytest.raises(ValidationError):
            validate_db_privileges(bad_priv, engine="mysql")
    with pytest.raises(ValidationError):
        validate_db_privileges(["UNKNOWN_ROLE"], engine="mongo")

    assert validate_db_data_subdir("mysql-db1-a1b2c3") == "mysql-db1-a1b2c3"
    for bad_sub in ["", ".", "..", "a..b", "a/b", "a\\b", "-bad", ".hidden", None]:
        with pytest.raises(ValidationError):
            validate_db_data_subdir(bad_sub)

    assert validate_db_charset("") == "utf8mb4"
    assert validate_db_charset("utf8") == "utf8"
    with pytest.raises(ValidationError):
        validate_db_charset("utf8;drop")

    assert validate_db_collation(None) == "utf8mb4_unicode_ci"
    assert validate_db_collation("utf8mb4_0900_ai_ci") == "utf8mb4_0900_ai_ci"
    with pytest.raises(ValidationError):
        validate_db_collation("bad collation")

    assert validate_db_restart_policy("") == "unless-stopped"
    assert validate_db_restart_policy("always") == "always"
    with pytest.raises(ValidationError):
        validate_db_restart_policy("forever")


def test_validate_docker_hostname():
    assert validate_docker_hostname("") == ""
    assert validate_docker_hostname(None) == ""
    assert validate_docker_hostname("Api-Host.Local") == "api-host.local"
    assert validate_docker_hostname("web-01") == "web-01"
    for bad in ["localhost", "-bad", "bad-", "a..b", "bad_host", "bad host"]:
        with pytest.raises(ValidationError):
            validate_docker_hostname(bad)


def test_sso_validators():
    assert validate_sso_mode(None) == "owner_or_admin"
    assert validate_sso_mode("") == "owner_or_admin"
    for mode in ("owner_or_admin", "all_users", "admin_only", "allowlist"):
        assert validate_sso_mode(mode) == mode
    with pytest.raises(ValidationError):
        validate_sso_mode("public")

    assert validate_sso_allowed_users(None) == []
    assert validate_sso_allowed_users("alice, bob; alice\ncharlie") == ["alice", "bob", "charlie"]
    assert validate_sso_allowed_users(["alice", "bob"]) == ["alice", "bob"]
    for bad_users in ["root", ["bad user"], 123]:
        with pytest.raises(ValidationError):
            validate_sso_allowed_users(bad_users)

    assert validate_sso_bypass_paths(None) == []
    assert validate_sso_bypass_paths("/health/, /api/webhook\n/health") == ["/health", "/api/webhook"]
    assert validate_sso_bypass_paths(["/metrics", "/public/v1/"]) == ["/metrics", "/public/v1"]
    for bad_paths in [
        ["/"],
        ["relative"],
        ["/api/../secret"],
        ["//double"],
        ["/bad;inject"],
        ["/bad space"],
        ["/_upanel_sso"],
        ["/_upanel_sso/callback"],
    ]:
        with pytest.raises(ValidationError):
            validate_sso_bypass_paths(bad_paths)
