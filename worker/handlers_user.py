"""Linux OS user lifecycle management (onboarding, suspension, offboarding)."""

from __future__ import annotations

import os
import pwd
import time
from datetime import datetime, timezone
from typing import Any

from shared.validators import (
    ValidationError,
    validate_home_dir,
    validate_username,
)
from worker.config import WorkerConfig, run_as_user_argv
from worker.handlers_ssh import read_user_authorized_keys, sync_authorized_keys


def _next_subid_range(path: str, count: int = 65536) -> tuple[int, int]:
    max_end = 99_999
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.strip().split(":")
                if len(parts) != 3:
                    continue
                try:
                    start = int(parts[1])
                    length = int(parts[2])
                except ValueError:
                    continue
                end = start + length - 1
                if end > max_end:
                    max_end = end
    new_start = max_end + 1
    return new_start, new_start + count - 1


def _has_subid(path: str, username: str) -> bool:
    if not os.path.isfile(path):
        return False
    prefix = f"{username}:"
    with open(path, "r", encoding="utf-8") as fh:
        return any(line.startswith(prefix) for line in fh)


def create_user(cfg: WorkerConfig, username: Any, home_dir: Any) -> dict[str, Any]:
    uname = validate_username(username)
    hdir = validate_home_dir(home_dir, uname, base_home=cfg.base_home)
    try:
        pwd.getpwnam(uname)
        raise ValidationError(f"OS user '{uname}' already exists")
    except KeyError:
        pass

    os.makedirs(cfg.base_home, mode=0o755, exist_ok=True)
    proc = cfg.cmd_runner(
        [
            "useradd",
            "-m",
            "-d",
            hdir,
            "-s",
            "/bin/bash",
            "-K",
            "HOME_MODE=0700",
            uname,
        ],
        timeout=30.0,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"useradd failed: {(proc.stderr or proc.stdout).strip()}")

    # Passwordless account (SSH public key login still allowed unlike '!')
    p_mod = cfg.cmd_runner(["usermod", "-p", "*", uname], timeout=15.0)
    if p_mod.returncode != 0:
        raise RuntimeError(f"usermod -p failed: {(p_mod.stderr or p_mod.stdout).strip()}")

    if not _has_subid("/etc/subuid", uname):
        s, e = _next_subid_range("/etc/subuid")
        cfg.cmd_runner(["usermod", "--add-subuids", f"{s}-{e}", uname], timeout=15.0)
    if not _has_subid("/etc/subgid", uname):
        s, e = _next_subid_range("/etc/subgid")
        cfg.cmd_runner(["usermod", "--add-subgids", f"{s}-{e}", uname], timeout=15.0)

    sync_authorized_keys(cfg, uname, [])
    pw = pwd.getpwnam(uname)
    return {"username": uname, "uid": pw.pw_uid, "gid": pw.pw_gid, "home_dir": pw.pw_dir}


def inspect_existing(cfg: WorkerConfig) -> dict[str, Any]:
    users: list[dict[str, Any]] = []
    for entry in pwd.getpwall():
        if entry.pw_uid < 1000 or entry.pw_uid >= 60000:
            continue
        if entry.pw_name in ("nobody", "upanel"):
            continue
        keys = read_user_authorized_keys(cfg, entry.pw_dir)
        users.append(
            {
                "username": entry.pw_name,
                "uid": entry.pw_uid,
                "gid": entry.pw_gid,
                "home_dir": entry.pw_dir,
                "shell": entry.pw_shell,
                "valid_keys": keys,
            }
        )
    users.sort(key=lambda u: u["uid"])
    return {"users": users}


def suspend_user(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if uname in cfg.protected_users:
        raise ValidationError(f"Refusing to suspend protected user '{uname}'")

    sync_authorized_keys(cfg, uname, [])
    try:
        pw = pwd.getpwnam(uname)
    except KeyError:
        return {"username": uname, "os_user_present": False}

    proc = cfg.cmd_runner(
        ["usermod", "-e", "1", "-s", "/usr/sbin/nologin", uname],
        timeout=15.0,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"usermod suspend failed: {(proc.stderr or proc.stdout).strip()}"
        )

    # Best-effort stop of user rootless docker and linger
    runtime_dir = f"/run/user/{pw.pw_uid}"
    if os.path.exists(f"{runtime_dir}/bus"):
        env = {
            "XDG_RUNTIME_DIR": runtime_dir,
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
            "HOME": pw.pw_dir,
            "USER": uname,
            "PATH": "/usr/local/bin:/usr/bin:/bin",
        }
        cfg.cmd_runner(
            run_as_user_argv(
                uname,
                ["systemctl", "--user", "stop", "docker", "antigravity-cli-daemon"],
                env,
            ),
            timeout=20.0,
        )
    cfg.cmd_runner(["loginctl", "disable-linger", uname], timeout=15.0)
    cfg.cmd_runner(["pkill", "-TERM", "-u", uname], timeout=10.0)
    time.sleep(0.5)
    cfg.cmd_runner(["pkill", "-KILL", "-u", uname], timeout=10.0)
    return {"username": uname, "suspended": True}


def resume_user(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if uname == "root":
        raise ValidationError("Refusing to modify root")
    proc = cfg.cmd_runner(
        ["usermod", "-e", "", "-s", "/bin/bash", uname],
        timeout=15.0,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"usermod resume failed: {(proc.stderr or proc.stdout).strip()}"
        )
    return {"username": uname, "resumed": True}


def delete_user(
    cfg: WorkerConfig, username: Any, *, archive: bool = True
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if uname in cfg.protected_users:
        raise ValidationError(f"Refusing to delete protected user '{uname}'")

    archive_path: str | None = None
    try:
        pw = pwd.getpwnam(uname)
    except KeyError:
        pw = None

    if pw is not None and archive and os.path.isdir(pw.pw_dir):
        os.makedirs(cfg.archive_dir, mode=0o700, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        archive_path = os.path.join(cfg.archive_dir, f"{uname}-{ts}.tar.gz")
        parent = os.path.dirname(pw.pw_dir)
        base = os.path.basename(pw.pw_dir)
        p_tar = cfg.cmd_runner(
            ["tar", "-czf", archive_path, "-C", parent, base],
            timeout=300.0,
        )
        if p_tar.returncode != 0:
            raise RuntimeError(
                f"Failed to archive home directory: {(p_tar.stderr or p_tar.stdout).strip()}"
            )
        os.chmod(archive_path, 0o600)

    ak_file = os.path.join(cfg.auth_keys_dir, uname)
    if os.path.exists(ak_file) and not os.path.islink(ak_file):
        os.unlink(ak_file)

    if pw is not None:
        cfg.cmd_runner(["loginctl", "disable-linger", uname], timeout=15.0)
        cfg.cmd_runner(["pkill", "-KILL", "-u", uname], timeout=10.0)
        time.sleep(0.3)
        p_del = cfg.cmd_runner(["userdel", "-r", uname], timeout=60.0)
        if p_del.returncode != 0 and p_del.returncode != 6:  # 6 = no such user
            raise RuntimeError(
                f"userdel failed: {(p_del.stderr or p_del.stdout).strip()}"
            )

    return {"username": uname, "deleted": True, "archive_path": archive_path}
