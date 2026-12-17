"""Per-user isolated agy-cli binary provisioning and settings.json management.

SECURITY INVARIANT: This module NEVER opens or reads OAuth token files. It only
calls os.lstat() to check whether a non-empty token file exists.
"""

from __future__ import annotations

import os
import pwd
from typing import Any

from shared.validators import (
    MAX_SETTINGS_JSON_BYTES,
    ValidationError,
    validate_json_object,
    validate_username,
)
from worker.config import WorkerConfig, atomic_write_text, run_as_user_argv

_TOKEN_REL_PATHS = (
    os.path.join(".gemini", "antigravity-cli", "antigravity-oauth-token-unified"),
    os.path.join(".gemini", "jetski-standalone-oauth-token-unified"),
)


def _safe_subdir_chain(
    cfg: WorkerConfig, base: str, parts: tuple[str, ...], uid: int, gid: int, mode: int
) -> str:
    cur = base
    if os.path.islink(cur):
        raise ValidationError(f"Refusing to traverse symlink '{cur}'")
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise ValidationError(f"Refusing to traverse symlink '{cur}'")
        if not os.path.exists(cur):
            os.mkdir(cur, mode)
            cfg.chown_fn(cur, uid, gid)
        elif not os.path.isdir(cur):
            raise ValidationError(f"Expected directory at '{cur}'")
    return cur


def _has_nonempty_token(home_dir: str) -> bool:
    for rel in _TOKEN_REL_PATHS:
        cur = home_dir
        bad = False
        for part in rel.split(os.sep):
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                bad = True
                break
        if bad:
            continue
        try:
            st = os.lstat(cur)
        except OSError:
            continue
        if st.st_size > 0:
            return True
    return False


def agy_status(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    pw = pwd.getpwnam(uname)
    bin_path = os.path.join(pw.pw_dir, ".local", "bin", "agy")
    settings_path = os.path.join(
        pw.pw_dir, ".gemini", "antigravity-cli", "settings.json"
    )
    installed = os.path.isfile(bin_path) and os.access(bin_path, os.X_OK)
    version = ""
    if installed and not os.path.islink(bin_path):
        proc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                [bin_path, "--version"],
                {"HOME": pw.pw_dir, "USER": uname, "PATH": "/usr/local/bin:/usr/bin:/bin"},
            ),
            timeout=10.0,
        )
        if proc.returncode == 0:
            version = (proc.stdout or "").strip().splitlines()[0] if proc.stdout.strip() else ""
    return {
        "username": uname,
        "status": "ready" if installed else "not_installed",
        "installed": installed,
        "version": version,
        "logged_in": _has_nonempty_token(pw.pw_dir),
        "binary_path": bin_path,
        "settings_exists": os.path.isfile(settings_path) and not os.path.islink(settings_path),
    }


def agy_install(
    cfg: WorkerConfig, username: Any, *, overwrite: bool = False
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if uname == "root":
        raise ValidationError("Refusing to install agy for root")
    if not os.path.isfile(cfg.agy_seed_bin):
        raise RuntimeError(
            f"Seed agy binary not found at '{cfg.agy_seed_bin}'. "
            "Re-run deploy/install.sh with UPANEL_AGY_SOURCE set."
        )
    pw = pwd.getpwnam(uname)
    logs: list[str] = []

    bin_dir = _safe_subdir_chain(cfg, pw.pw_dir, (".local", "bin"), pw.pw_uid, pw.pw_gid, 0o755)
    dst = os.path.join(bin_dir, "agy")
    if os.path.islink(dst):
        raise ValidationError("Refusing to overwrite symlinked agy binary")

    if not os.path.exists(dst) or overwrite:
        tmp = os.path.join(bin_dir, f".agy.tmp.{os.urandom(6).hex()}")
        try:
            proc = cfg.cmd_runner(
                ["cp", "--reflink=auto", cfg.agy_seed_bin, tmp],
                timeout=120.0,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"cp failed: {(proc.stderr or proc.stdout).strip()}")
            os.chmod(tmp, 0o755)
            cfg.chown_fn(tmp, pw.pw_uid, pw.pw_gid)
            os.replace(tmp, dst)
            logs.append(f"Copied isolated agy binary to {dst}")
        except Exception:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except OSError:
                pass
            raise
    else:
        logs.append(f"Existing agy binary preserved at {dst}")

    p_inst = cfg.cmd_runner(
        run_as_user_argv(
            uname,
            [dst, "install", "--dir", bin_dir],
            {"HOME": pw.pw_dir, "USER": uname, "PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin"},
        ),
        timeout=30.0,
    )
    if p_inst.stdout.strip():
        logs.append(p_inst.stdout.strip())
    if p_inst.stderr.strip():
        logs.append(p_inst.stderr.strip())
    if p_inst.returncode != 0:
        raise RuntimeError(f"agy install failed: {(p_inst.stderr or p_inst.stdout).strip()}")

    info = agy_status(cfg, uname)
    info["log"] = "\n".join(logs)
    return info


def agy_read_settings(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    pw = pwd.getpwnam(uname)
    cur = pw.pw_dir
    for part in (".gemini", "antigravity-cli", "settings.json"):
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise ValidationError(f"Refusing to read through symlink '{cur}'")
    if not os.path.isfile(cur):
        return {"username": uname, "settings": {}, "raw": "{}\n", "exists": False}
    st = os.lstat(cur)
    if st.st_size > MAX_SETTINGS_JSON_BYTES:
        raise ValidationError("settings.json exceeds maximum allowed size")
    with open(cur, "r", encoding="utf-8") as fh:
        raw = fh.read()
    parsed, formatted = validate_json_object(raw)
    return {"username": uname, "settings": parsed, "raw": formatted, "exists": True}


def agy_write_settings(
    cfg: WorkerConfig, username: Any, content_json: Any
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if uname == "root":
        raise ValidationError("Refusing to write agy settings for root")
    parsed, formatted = validate_json_object(content_json)
    pw = pwd.getpwnam(uname)
    cli_dir = _safe_subdir_chain(
        cfg, pw.pw_dir, (".gemini", "antigravity-cli"), pw.pw_uid, pw.pw_gid, 0o700
    )
    target = os.path.join(cli_dir, "settings.json")
    if os.path.islink(target):
        raise ValidationError("Refusing to write to symlinked settings.json")
    atomic_write_text(
        target,
        formatted,
        mode=0o600,
        uid=pw.pw_uid,
        gid=pw.pw_gid,
        chown_fn=cfg.chown_fn,
    )
    return {"username": uname, "settings": parsed, "raw": formatted, "path": target}
