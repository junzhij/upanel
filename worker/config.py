"""Configuration and command execution utilities for the privileged worker."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from typing import Callable, Sequence

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]
ChownFn = Callable[[str, int, int], None]


def default_cmd_runner(
    argv: Sequence[str],
    *,
    timeout: float = 60.0,
    check: bool = False,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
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
    auth_keys_dir: str = "/etc/ssh/authorized_keys.d"
    nginx_conf_d: str = "/etc/upanel/nginx/conf.d"
    nginx_container: str = "upanel-nginx"
    certs_dir: str = "/etc/upanel/certs"
    letsencrypt_dir: str = "/etc/letsencrypt"
    certbot_webroot: str = "/var/www/certbot"
    agy_seed_bin: str = "/opt/upanel/assets/agy"
    portal_upstream: str = "127.0.0.1:18000"
    linger_dir: str = "/var/lib/systemd/linger"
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
            portal_upstream=os.environ.get("UPANEL_PORTAL_UPSTREAM", "127.0.0.1:18000"),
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
