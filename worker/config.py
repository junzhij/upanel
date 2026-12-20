"""Configuration and command execution utilities for the privileged worker."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Callable, Mapping, Sequence

SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
CommandRunner = Callable[..., subprocess.CompletedProcess[str]]
ChownFn = Callable[[str, int, int], None]


def resolve_bin(name: str) -> str:
    if os.path.sep in name:
        return name
    return shutil.which(name, path=SYSTEM_PATH) or name


def run_as_user_argv(
    username: str,
    argv: Sequence[str],
    env_vars: Mapping[str, str],
) -> list[str]:
    """Build a runuser invocation that preserves explicit env vars past PAM/runuser reset."""
    runuser_bin = resolve_bin("runuser")
    env_bin = resolve_bin("env")
    pairs = [f"{k}={v}" for k, v in env_vars.items()]
    return [runuser_bin, "-u", username, "--", env_bin, *pairs, *argv]


def default_cmd_runner(
    argv: Sequence[str],
    *,
    timeout: float = 60.0,
    check: bool = False,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = list(argv)
    if cmd and os.path.sep not in cmd[0]:
        search_path = (env or {}).get("PATH") or os.environ.get("PATH") or ""
        found = shutil.which(cmd[0], path=search_path) or shutil.which(
            cmd[0], path=SYSTEM_PATH
        )
        if found:
            cmd[0] = found
    return subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
        env=env,
        input=input_text,
    )


def default_chown(path: str, uid: int, gid: int) -> None:
    os.chown(path, uid, gid)


@dataclass
class WorkerConfig:
    socket_path: str = "/run/upanel/worker.sock"
    socket_gid: int = 990
    worker_token: str = ""
    base_home: str = "/mnt/data/home"
    archive_dir: str = "/mnt/data/upanel-archives"
    db_data_dir: str = ""
    auth_keys_dir: str = "/etc/ssh/authorized_keys.d"
    nginx_conf_d: str = "/etc/upanel/nginx/conf.d"
    nginx_container: str = "upanel-nginx"
    certs_dir: str = "/etc/upanel/certs"
    letsencrypt_dir: str = "/etc/letsencrypt"
    certbot_webroot: str = "/var/www/certbot"
    agy_seed_bin: str = "/opt/upanel/assets/agy"
    agy_versions_dir: str = ""
    node_versions_dir: str = ""
    node_dist_base_url: str = "https://nodejs.org/dist"
    agy_manifest_base_url: str = (
        "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app"
    )
    portal_upstream: str = "127.0.0.1:18000"
    grafana_upstream: str = "127.0.0.1:18300"
    linger_dir: str = "/var/lib/systemd/linger"
    systemd_system_dir: str = "/etc/systemd/system"
    protected_users: frozenset[str] = field(default_factory=lambda: frozenset({"root"}))
    cmd_runner: CommandRunner = default_cmd_runner
    chown_fn: ChownFn = default_chown

    @classmethod
    def from_env(cls) -> "WorkerConfig":
        token = os.environ.get("UPANEL_WORKER_TOKEN", "").strip()
        protected = {"root"}
        admin_user = os.environ.get("UPANEL_ADMIN_USER", "").strip()
        if admin_user:
            protected.add(admin_user)
        extra = os.environ.get("UPANEL_PROTECTED_USERS", "")
        for item in extra.split(","):
            name = item.strip()
            if name:
                protected.add(name)
        return cls(
            socket_path=os.environ.get("UPANEL_WORKER_SOCK", "/run/upanel/worker.sock"),
            socket_gid=int(os.environ.get("UPANEL_GID", "990")),
            worker_token=token,
            base_home=os.environ.get("UPANEL_BASE_HOME", "/mnt/data/home"),
            archive_dir=os.environ.get("UPANEL_ARCHIVE_DIR", "/mnt/data/upanel-archives"),
            db_data_dir=os.environ.get("UPANEL_DB_DATA_DIR", ""),
            auth_keys_dir=os.environ.get(
                "UPANEL_AUTH_KEYS_DIR", "/etc/ssh/authorized_keys.d"
            ),
            nginx_conf_d=os.environ.get(
                "UPANEL_NGINX_CONF_D", "/etc/upanel/nginx/conf.d"
            ),
            nginx_container=os.environ.get("UPANEL_NGINX_CONTAINER", "upanel-nginx"),
            certs_dir=os.environ.get("UPANEL_CERTS_DIR", "/etc/upanel/certs"),
            letsencrypt_dir=os.environ.get("UPANEL_LETSENCRYPT_DIR", "/etc/letsencrypt"),
            certbot_webroot=os.environ.get("UPANEL_CERTBOT_WEBROOT", "/var/www/certbot"),
            agy_seed_bin=os.environ.get("UPANEL_AGY_SEED_BIN", "/opt/upanel/assets/agy"),
            agy_versions_dir=os.environ.get("UPANEL_AGY_VERSIONS_DIR", ""),
            node_versions_dir=os.environ.get("UPANEL_NODE_VERSIONS_DIR", ""),
            node_dist_base_url=os.environ.get(
                "UPANEL_NODE_DIST_URL", "https://nodejs.org/dist"
            ),
            agy_manifest_base_url=os.environ.get(
                "UPANEL_AGY_MANIFEST_URL",
                "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app",
            ),
            portal_upstream=os.environ.get("UPANEL_PORTAL_UPSTREAM", "127.0.0.1:18000"),
            grafana_upstream=os.environ.get("UPANEL_GRAFANA_UPSTREAM", "127.0.0.1:18300"),
            protected_users=frozenset(protected),
        )


def atomic_write_text(
    path: str,
    content: str,
    *,
    mode: int,
    uid: int = 0,
    gid: int = 0,
    chown_fn: ChownFn = default_chown,
) -> None:
    """Atomically write UTF-8 text to path with fsync, explicit mode, and ownership."""
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    tmp_name = f".{os.path.basename(path)}.tmp.{os.urandom(8).hex()}"
    tmp_path = os.path.join(parent, tmp_name)
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        chown_fn(tmp_path, uid, gid)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def resolve_db_data_root(cfg: WorkerConfig) -> str:
    if cfg.db_data_dir and cfg.db_data_dir.strip():
        return os.path.normpath(cfg.db_data_dir.strip())
    base_parent = os.path.dirname(cfg.base_home.rstrip("/")) or "/mnt/data"
    return os.path.join(base_parent, "upanel-databases")
