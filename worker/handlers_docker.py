"""Per-user Rootless Docker provisioning and lifecycle management."""

from __future__ import annotations

import os
import pwd
import re
import time
from typing import Any

from shared.validators import ValidationError, validate_docker_op, validate_username
from worker.config import WorkerConfig, atomic_write_text, run_as_user_argv

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

_BASHRC_BEGIN = "# >>> upanel rootless docker >>>"
_BASHRC_END = "# <<< upanel rootless docker <<<"
_BASHRC_SNIPPET = (
    f"{_BASHRC_BEGIN}\n"
    'export XDG_RUNTIME_DIR="/run/user/$(id -u)"\n'
    'export DOCKER_HOST="unix:///run/user/$(id -u)/docker.sock"\n'
    f"{_BASHRC_END}\n"
)

_OVERRIDE_CONF = (
    "[Service]\n"
    'Environment="DOCKERD_ROOTLESS_ROOTLESSKIT_DISABLE_HOST_LOOPBACK=true"\n'
)


def _user_env(pw: pwd.struct_passwd) -> dict[str, str]:
    runtime_dir = f"/run/user/{pw.pw_uid}"
    return {
        "HOME": pw.pw_dir,
        "USER": pw.pw_name,
        "LOGNAME": pw.pw_name,
        "XDG_RUNTIME_DIR": runtime_dir,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
        "DOCKER_HOST": f"unix://{runtime_dir}/docker.sock",
        "PATH": f"{pw.pw_dir}/.local/bin:/usr/local/bin:/usr/bin:/bin",
    }


def _ensure_owned_dir(cfg: WorkerConfig, path: str, uid: int, gid: int, mode: int = 0o755) -> None:
    if os.path.islink(path):
        raise ValidationError(f"Refusing to traverse symlink '{path}'")
    if not os.path.exists(path):
        os.makedirs(path, mode=mode, exist_ok=True)
        cfg.chown_fn(path, uid, gid)


def _upsert_bashrc(cfg: WorkerConfig, pw: pwd.struct_passwd) -> None:
    bashrc = os.path.join(pw.pw_dir, ".bashrc")
    if os.path.islink(bashrc):
        raise ValidationError("Refusing to edit symlinked .bashrc")
    existing = ""
    if os.path.isfile(bashrc):
        with open(bashrc, "r", encoding="utf-8", errors="replace") as fh:
            existing = fh.read()
    if _BASHRC_BEGIN in existing and _BASHRC_END in existing:
        before, rest = existing.split(_BASHRC_BEGIN, 1)
        _, after = rest.split(_BASHRC_END, 1)
        updated = before.rstrip("\n") + "\n\n" + _BASHRC_SNIPPET + after.lstrip("\n")
    else:
        sep = "\n\n" if existing and not existing.endswith("\n\n") else ""
        updated = existing.rstrip("\n") + sep + _BASHRC_SNIPPET
    atomic_write_text(
        bashrc,
        updated,
        mode=0o644,
        uid=pw.pw_uid,
        gid=pw.pw_gid,
        chown_fn=cfg.chown_fn,
    )


def docker_status(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    pw = pwd.getpwnam(uname)
    linger = os.path.isfile(os.path.join(cfg.linger_dir, uname))
    sock_path = f"/run/user/{pw.pw_uid}/docker.sock"
    unit_file = os.path.join(pw.pw_dir, ".config", "systemd", "user", "docker.service")
    installed = os.path.isfile(unit_file)
    active_state = "inactive"
    if os.path.exists(f"/run/user/{pw.pw_uid}/bus"):
        proc = cfg.cmd_runner(
            run_as_user_argv(uname, ["systemctl", "--user", "is-active", "docker"], _user_env(pw)),
            timeout=10.0,
        )
        active_state = (proc.stdout or "").strip() or "inactive"
    if not installed:
        status = "not_initialized"
    elif active_state == "active":
        status = "ready"
    else:
        status = "stopped"
    return {
        "username": uname,
        "status": status,
        "active_state": active_state,
        "installed": installed,
        "linger": linger,
        "socket_exists": os.path.exists(sock_path),
        "socket_path": sock_path,
    }


def docker_init(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if uname == "root":
        raise ValidationError("Refusing to initialize rootless docker for root")
    pw = pwd.getpwnam(uname)
    logs: list[str] = []

    def run_step(label: str, argv: list[str], *, env: dict[str, str] | None = None, timeout: float = 120.0) -> None:
        logs.append(f"$ {label}")
        proc = cfg.cmd_runner(argv, timeout=timeout, env=env)
        stdout = _ANSI_RE.sub("", proc.stdout or "").strip()
        stderr = _ANSI_RE.sub("", proc.stderr or "").strip()
        if stdout:
            logs.append(stdout)
        if stderr:
            logs.append(stderr)
        if proc.returncode != 0:
            raise RuntimeError(f"{label} failed (exit {proc.returncode}):\n" + "\n".join(logs[-20:]))

    run_step("loginctl enable-linger", ["loginctl", "enable-linger", uname], timeout=20.0)
    run_step(
        f"systemctl start user@{pw.pw_uid}.service",
        ["systemctl", "start", f"user@{pw.pw_uid}.service"],
        timeout=30.0,
    )

    bus_path = f"/run/user/{pw.pw_uid}/bus"
    deadline = time.monotonic() + 10.0
    while not os.path.exists(bus_path) and time.monotonic() < deadline:
        time.sleep(0.25)

    # Create systemd drop-in restricting host loopback access from containers
    cur = pw.pw_dir
    for part in (".config", "systemd", "user", "docker.service.d"):
        cur = os.path.join(cur, part)
        _ensure_owned_dir(cfg, cur, pw.pw_uid, pw.pw_gid, mode=0o755)
    override_path = os.path.join(cur, "override.conf")
    atomic_write_text(
        override_path,
        _OVERRIDE_CONF,
        mode=0o644,
        uid=pw.pw_uid,
        gid=pw.pw_gid,
        chown_fn=cfg.chown_fn,
    )
    logs.append(f"Wrote {override_path} (DISABLE_HOST_LOOPBACK=true)")

    uenv = _user_env(pw)
    run_step(
        "dockerd-rootless-setuptool.sh install --force",
        run_as_user_argv(uname, ["dockerd-rootless-setuptool.sh", "install", "--force"], uenv),
        timeout=180.0,
    )
    _upsert_bashrc(cfg, pw)
    logs.append(f"Updated {pw.pw_dir}/.bashrc with DOCKER_HOST")

    run_step(
        "systemctl --user daemon-reload",
        run_as_user_argv(uname, ["systemctl", "--user", "daemon-reload"], uenv),
        timeout=20.0,
    )
    run_step(
        "systemctl --user enable --now docker",
        run_as_user_argv(uname, ["systemctl", "--user", "restart", "docker"], uenv),
        timeout=60.0,
    )
    run_step(
        "docker version",
        run_as_user_argv(uname, ["docker", "version", "--format", "{{.Server.Version}}"], uenv),
        timeout=20.0,
    )
    info = docker_status(cfg, uname)
    info["log"] = "\n".join(logs)
    return info


def docker_control(cfg: WorkerConfig, username: Any, op: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    action = validate_docker_op(op)
    pw = pwd.getpwnam(uname)
    proc = cfg.cmd_runner(
        run_as_user_argv(uname, ["systemctl", "--user", action, "docker"], _user_env(pw)),
        timeout=45.0,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"systemctl {action} failed").strip()
        raise RuntimeError(err)
    return docker_status(cfg, uname)
