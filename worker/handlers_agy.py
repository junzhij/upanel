"""Per-user isolated agy-cli binary provisioning and settings.json management.

SECURITY INVARIANT: This module NEVER opens or reads OAuth token files. It only
calls os.lstat() to check whether a non-empty token file exists.
"""

from __future__ import annotations

import fcntl
import os
import pty
import pwd
import re
import select
import signal
import struct
import subprocess
import termios
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any

from shared.validators import (
    MAX_SETTINGS_JSON_BYTES,
    ValidationError,
    validate_instance_name,
    validate_json_object,
    validate_username,
)
from worker.config import WorkerConfig, atomic_write_text, run_as_user_argv

_TOKEN_REL_PATHS = (
    os.path.join(".gemini", "antigravity-cli", "antigravity-oauth-token-unified"),
    os.path.join(".gemini", "jetski-standalone-oauth-token-unified"),
)
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_URL_RE = re.compile(r"https://[^\s\"'<>]+")
_LOGIN_TTL_SEC = 600.0
_MAX_LOGIN_SESSIONS = 20


@dataclass
class _LoginSession:
    session_id: str
    username: str
    proc: subprocess.Popen[bytes]
    master_fd: int
    auth_url: str
    created_at: float
    expires_at: float


_LOGIN_LOCK = threading.Lock()
_LOGIN_SESSIONS: dict[str, _LoginSession] = {}


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def _close_login_session(sess: _LoginSession) -> None:
    try:
        os.killpg(os.getpgid(sess.proc.pid), signal.SIGKILL)
    except OSError:
        try:
            sess.proc.kill()
        except OSError:
            pass
    try:
        sess.proc.wait(timeout=2.0)
    except Exception:
        pass
    try:
        os.close(sess.master_fd)
    except OSError:
        pass


def _prune_login_sessions_locked(now: float) -> None:
    expired = [sid for sid, s in _LOGIN_SESSIONS.items() if s.expires_at <= now or s.proc.poll() is not None]
    for sid in expired:
        sess = _LOGIN_SESSIONS.pop(sid, None)
        if sess is not None:
            _close_login_session(sess)


def _user_env(pw: pwd.struct_passwd, *, include_systemd: bool = False) -> dict[str, str]:
    bin_dir = os.path.join(pw.pw_dir, ".local", "bin")
    env = {
        "HOME": pw.pw_dir,
        "USER": pw.pw_name,
        "LOGNAME": pw.pw_name,
        "PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin",
        "TERM": "xterm-256color",
        # Signal headless remote session so agy uses its file-backed token store
        # consistently with SSH logins instead of querying org.freedesktop.secrets.
        "SSH_CONNECTION": "127.0.0.1 1 127.0.0.1 22",
    }
    if include_systemd:
        runtime_dir = f"/run/user/{pw.pw_uid}"
        env["XDG_RUNTIME_DIR"] = runtime_dir
        env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={runtime_dir}/bus"
    return env


def parse_remote_control_status(raw: str, returncode: int) -> dict[str, Any]:
    clean = _strip_ansi(raw).strip()
    status = "inactive"
    m_st = re.search(r"Daemon status:\s*([A-Za-z0-9_-]+)", clean, re.IGNORECASE)
    if m_st:
        status = m_st.group(1).lower()
    elif returncode != 0 and not clean:
        status = "unknown"
    m_name = re.search(
        r"Instance name:\s*([A-Za-z0-9._-]+)\s*(?:\(|$)",
        clean,
        re.IGNORECASE | re.MULTILINE,
    )
    instance_name = m_name.group(1).strip() if m_name else ""
    m_url = _URL_RE.search(clean)
    url = m_url.group(0).rstrip(").,]") if m_url else "https://antigravity.google.com"
    return {
        "status": status,
        "active": status == "active",
        "instance_name": instance_name,
        "url": url,
        "raw": clean,
    }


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
    logged_in = _has_nonempty_token(pw.pw_dir)
    account_info = ""
    remote_control: dict[str, Any] = {
        "status": "inactive",
        "active": False,
        "instance_name": "",
        "url": "https://antigravity.google.com",
        "raw": "",
    }
    if installed and not os.path.islink(bin_path):
        proc = cfg.cmd_runner(
            run_as_user_argv(uname, [bin_path, "--version"], _user_env(pw)),
            timeout=10.0,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            version = proc.stdout.strip().splitlines()[0]

        p_login = cfg.cmd_runner(
            run_as_user_argv(uname, [bin_path, "login", "--status"], _user_env(pw)),
            timeout=10.0,
        )
        login_out = _strip_ansi((p_login.stdout or "") + "\n" + (p_login.stderr or "")).strip()
        if p_login.returncode == 0:
            logged_in = True
            account_info = login_out.splitlines()[0] if login_out else ""
        else:
            logged_in = False

        if os.path.exists(f"/run/user/{pw.pw_uid}/bus"):
            p_rc = cfg.cmd_runner(
                run_as_user_argv(
                    uname,
                    [bin_path, "remote-control", "status"],
                    _user_env(pw, include_systemd=True),
                ),
                timeout=10.0,
            )
            remote_control = parse_remote_control_status(
                (p_rc.stdout or "") + "\n" + (p_rc.stderr or ""),
                p_rc.returncode,
            )

    with _LOGIN_LOCK:
        _prune_login_sessions_locked(time.monotonic())
        pending = any(s.username == uname for s in _LOGIN_SESSIONS.values())

    return {
        "username": uname,
        "status": "ready" if installed else "not_installed",
        "installed": installed,
        "version": version,
        "logged_in": logged_in,
        "account_info": account_info,
        "login_pending": pending,
        "remote_control": remote_control,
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


def _require_installed_agy(username: Any) -> tuple[str, pwd.struct_passwd, str]:
    uname = validate_username(username, allow_reserved=True)
    if uname == "root":
        raise ValidationError("Refusing to run agy for root")
    pw = pwd.getpwnam(uname)
    bin_path = os.path.join(pw.pw_dir, ".local", "bin", "agy")
    if os.path.islink(bin_path) or not (os.path.isfile(bin_path) and os.access(bin_path, os.X_OK)):
        raise ValidationError("agy-cli is not installed for this user yet")
    return uname, pw, bin_path


def _read_pty_until(
    master_fd: int, proc: subprocess.Popen[bytes], timeout: float, stop_fn: Any = None
) -> str:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = min(0.2, max(0.01, deadline - time.monotonic()))
        r, _, _ = select.select([master_fd], [], [], remaining)
        if master_fd in r:
            try:
                chunk = os.read(master_fd, 8192)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            if stop_fn is not None and stop_fn(_strip_ansi(buf.decode("utf-8", errors="replace"))):
                time.sleep(0.15)
                break
        elif proc.poll() is not None:
            # Drain any remaining bytes after exit
            while True:
                r2, _, _ = select.select([master_fd], [], [], 0.05)
                if master_fd not in r2:
                    break
                try:
                    chunk = os.read(master_fd, 8192)
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
            break
    return _strip_ansi(buf.decode("utf-8", errors="replace"))


def agy_login_start(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    """Start an ephemeral `agy login --no-browser` PTY session and return the OAuth URL."""
    del cfg  # PTY is launched directly via run_as_user_argv
    uname, pw, bin_path = _require_installed_agy(username)

    with _LOGIN_LOCK:
        now = time.monotonic()
        _prune_login_sessions_locked(now)
        # Cancel any prior pending login session for the same user
        for sid in [k for k, s in _LOGIN_SESSIONS.items() if s.username == uname]:
            old = _LOGIN_SESSIONS.pop(sid, None)
            if old is not None:
                _close_login_session(old)
        if len(_LOGIN_SESSIONS) >= _MAX_LOGIN_SESSIONS:
            raise RuntimeError("Too many concurrent agy login sessions; try again shortly")

    master_fd, slave_fd = pty.openpty()
    try:
        # Wide PTY prevents line-wrapping long OAuth URLs; disable ECHO so codes aren't echoed
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 4096, 0, 0))
        attrs = termios.tcgetattr(slave_fd)
        attrs[3] = attrs[3] & ~termios.ECHO
        termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

        argv = run_as_user_argv(uname, [bin_path, "login", "--no-browser"], _user_env(pw))
        proc = subprocess.Popen(
            argv,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            start_new_session=True,
        )
    except Exception:
        os.close(master_fd)
        os.close(slave_fd)
        raise
    os.close(slave_fd)

    output = _read_pty_until(
        master_fd,
        proc,
        timeout=15.0,
        stop_fn=lambda txt: bool(_URL_RE.search(txt)) and ("paste" in txt.lower() or "enter" in txt.lower()),
    )
    m_url = _URL_RE.search(output)
    if not m_url or proc.poll() is not None:
        tmp = _LoginSession("", uname, proc, master_fd, "", 0.0, 0.0)
        _close_login_session(tmp)
        detail = output.strip() or "agy login exited without printing a sign-in URL"
        raise RuntimeError(detail)

    auth_url = m_url.group(0).strip()
    session_id = uuid.uuid4().hex
    now = time.monotonic()
    sess = _LoginSession(
        session_id=session_id,
        username=uname,
        proc=proc,
        master_fd=master_fd,
        auth_url=auth_url,
        created_at=now,
        expires_at=now + _LOGIN_TTL_SEC,
    )
    with _LOGIN_LOCK:
        _LOGIN_SESSIONS[session_id] = sess

    return {
        "session_id": session_id,
        "auth_url": auth_url,
        "expires_in": int(_LOGIN_TTL_SEC),
    }


def agy_login_complete(
    cfg: WorkerConfig, username: Any, session_id: Any, code: Any
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if not isinstance(session_id, str) or not session_id.strip():
        raise ValidationError("session_id is required")
    if not isinstance(code, str):
        raise ValidationError("Authorization code or callback URL must be a string")
    cleaned_code = code.strip()
    if not cleaned_code or len(cleaned_code) > 4096:
        raise ValidationError("Authorization code or callback URL is empty or too long")
    if any(ch in cleaned_code for ch in ("\r", "\n", "\x00")):
        raise ValidationError("Authorization code must be a single line")

    with _LOGIN_LOCK:
        _prune_login_sessions_locked(time.monotonic())
        sess = _LOGIN_SESSIONS.get(session_id.strip())
        if sess is None or sess.username != uname:
            raise ValidationError("Login session expired or not found; please start login again")
        _LOGIN_SESSIONS.pop(session_id.strip(), None)

    try:
        os.write(sess.master_fd, (cleaned_code + "\n").encode("utf-8"))
        output = _read_pty_until(sess.master_fd, sess.proc, timeout=30.0)
        rc = sess.proc.poll()
        if rc is None:
            try:
                rc = sess.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                rc = -1
    finally:
        _close_login_session(sess)

    safe_out = output.replace(cleaned_code, "[REDACTED]").strip()
    status_info = agy_status(cfg, uname)
    if rc != 0 or not status_info.get("logged_in"):
        raise RuntimeError(safe_out or "agy login did not complete successfully")
    return {
        "ok": True,
        "message": safe_out or "Signed in successfully",
        "status": status_info,
    }


def agy_login_cancel(username: Any, session_id: Any = None) -> dict[str, bool]:
    uname = validate_username(username, allow_reserved=True)
    with _LOGIN_LOCK:
        targets = []
        if isinstance(session_id, str) and session_id.strip():
            s = _LOGIN_SESSIONS.get(session_id.strip())
            if s is not None and s.username == uname:
                targets.append(session_id.strip())
        else:
            targets = [k for k, s in _LOGIN_SESSIONS.items() if s.username == uname]
        for sid in targets:
            sess = _LOGIN_SESSIONS.pop(sid, None)
            if sess is not None:
                _close_login_session(sess)
    return {"cancelled": True}


def agy_logout(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname, pw, bin_path = _require_installed_agy(username)
    agy_login_cancel(uname)
    proc = cfg.cmd_runner(
        run_as_user_argv(uname, [bin_path, "logout"], _user_env(pw)),
        timeout=20.0,
    )
    out = _strip_ansi((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if proc.returncode != 0:
        raise RuntimeError(out or "agy logout failed")
    info = agy_status(cfg, uname)
    info["message"] = out
    return info


def agy_remote_control(
    cfg: WorkerConfig, username: Any, op: Any, name: Any = ""
) -> dict[str, Any]:
    uname, pw, bin_path = _require_installed_agy(username)
    if not isinstance(op, str) or op not in ("start", "stop", "status"):
        raise ValidationError("Remote control op must be start, stop, or status")
    instance_name = validate_instance_name(name)

    if op == "status":
        return agy_status(cfg, uname)

    logs: list[str] = []
    if op == "start":
        st = agy_status(cfg, uname)
        if not st.get("logged_in"):
            raise ValidationError("请先完成 agy 登录认证后再开启远程控制")
        p_linger = cfg.cmd_runner(["loginctl", "enable-linger", uname], timeout=20.0)
        if p_linger.returncode != 0:
            raise RuntimeError(
                f"loginctl enable-linger failed: {(p_linger.stderr or p_linger.stdout).strip()}"
            )
        p_unit = cfg.cmd_runner(
            ["systemctl", "start", f"user@{pw.pw_uid}.service"], timeout=30.0
        )
        if p_unit.returncode != 0:
            raise RuntimeError(
                f"systemctl start user@{pw.pw_uid}.service failed: {(p_unit.stderr or p_unit.stdout).strip()}"
            )
        bus_path = f"/run/user/{pw.pw_uid}/bus"
        deadline = time.monotonic() + 10.0
        while not os.path.exists(bus_path) and time.monotonic() < deadline:
            time.sleep(0.25)

        dropin_dir = _safe_subdir_chain(
            cfg,
            pw.pw_dir,
            (".config", "systemd", "user", "antigravity-cli-daemon.service.d"),
            pw.pw_uid,
            pw.pw_gid,
            0o755,
        )
        atomic_write_text(
            os.path.join(dropin_dir, "upanel-headless.conf"),
            '[Service]\nEnvironment="SSH_CONNECTION=127.0.0.1 1 127.0.0.1 22"\n',
            mode=0o644,
            uid=pw.pw_uid,
            gid=pw.pw_gid,
            chown_fn=cfg.chown_fn,
        )

        rc_cmd = [bin_path, "remote-control", "start"]
        if instance_name:
            rc_cmd.extend(["--name", instance_name])
        proc = cfg.cmd_runner(
            run_as_user_argv(uname, rc_cmd, _user_env(pw, include_systemd=True)),
            timeout=60.0,
        )
    else:
        proc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                [bin_path, "remote-control", "stop"],
                _user_env(pw, include_systemd=True),
            ),
            timeout=30.0,
        )

    out = _strip_ansi((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if out:
        logs.append(out)
    if proc.returncode != 0:
        raise RuntimeError(out or f"agy remote-control {op} failed")

    info = agy_status(cfg, uname)
    info["log"] = "\n".join(logs)
    return info
