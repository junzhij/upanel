"""Per-user GNU screen persistent session manager and interactive PTY bridge."""

from __future__ import annotations

import base64
import errno
import fcntl
import grp
import json
import os
import pty
import pwd
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import termios
import time
from typing import Any

from shared.protocol import HEADER_FMT, HEADER_SIZE, MAX_FRAME_BYTES, send_frame
from shared.validators import (
    ValidationError,
    validate_screen_command,
    validate_screen_cwd,
    validate_screen_name,
    validate_screen_send_text,
    validate_screen_session_id,
    validate_terminal_size,
    validate_username,
)
from worker.config import WorkerConfig, default_cmd_runner, resolve_bin, run_as_user_argv

_SCREEN_LINE_RE = re.compile(
    r"^\s*(?P<pid>\d+)\.(?P<name>[^\t\s]+)\s+"
    r"(?:\((?P<created>[^)]+)\)\s+)?"
    r"\((?P<state>[^)]+)\)\s*$"
)
_SLUG_RE = re.compile(r"[^A-Za-z0-9_-]+")
_NOLOGIN_SHELLS = frozenset({"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"})
_MAX_CAPTURE_BYTES = 524_288


def _user_env(pw: pwd.struct_passwd) -> dict[str, str]:
    runtime_dir = f"/run/user/{pw.pw_uid}"
    shell = _pick_user_shell(pw)
    return {
        "HOME": pw.pw_dir,
        "USER": pw.pw_name,
        "LOGNAME": pw.pw_name,
        "SHELL": shell,
        "TERM": "xterm-256color",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "XDG_RUNTIME_DIR": runtime_dir,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
        "DOCKER_HOST": f"unix://{runtime_dir}/docker.sock",
        # Signal headless remote session so agy uses its file-backed token store
        # consistently with SSH logins instead of querying org.freedesktop.secrets.
        "SSH_CONNECTION": "127.0.0.1 1 127.0.0.1 22",
        "PATH": f"{pw.pw_dir}/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    }


def _pick_user_shell(pw: pwd.struct_passwd) -> str:
    candidate = (pw.pw_shell or "").strip()
    if candidate and candidate not in _NOLOGIN_SHELLS and os.path.isfile(candidate):
        return candidate
    for fallback in ("/bin/bash", "/usr/bin/bash", "/bin/sh"):
        if os.path.isfile(fallback):
            return fallback
    return "/bin/sh"


def _screen_bin() -> str:
    found = resolve_bin("screen")
    if os.path.sep in found and os.path.isfile(found):
        return found
    return shutil.which("screen") or "/usr/bin/screen"


def _normalize_state(raw: str) -> str:
    lower = raw.strip().lower()
    if "dead" in lower:
        return "dead"
    if "attached" in lower:
        return "attached"
    if "detached" in lower:
        return "detached"
    return "unknown"


def _parse_screen_ls(output: str) -> list[dict[str, Any]]:
    sessions: list[dict[str, Any]] = []
    for raw_line in (output or "").replace("\r\n", "\n").splitlines():
        m = _SCREEN_LINE_RE.match(raw_line)
        if not m:
            continue
        pid = int(m.group("pid"))
        name = m.group("name").strip()
        created = (m.group("created") or "").strip()
        state_label = (m.group("state") or "").strip()
        sessions.append(
            {
                "id": f"{pid}.{name}",
                "pid": pid,
                "name": name,
                "state": _normalize_state(state_label),
                "state_label": state_label,
                "created_at": created,
                "uptime_sec": None,
                "rss_bytes": None,
                "cwd": "",
                "foreground_cmd": "",
                "child_count": 0,
            }
        )
    return sessions


def _read_boot_time_sec() -> float | None:
    try:
        with open("/proc/stat", "r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("btime "):
                    return float(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None


def _proc_children(pid: int) -> list[int]:
    children: list[int] = []
    task_dir = f"/proc/{pid}/task"
    try:
        for tid in os.listdir(task_dir):
            path = os.path.join(task_dir, tid, "children")
            try:
                with open(path, "r", encoding="ascii") as fh:
                    for tok in fh.read().split():
                        if tok.isdigit():
                            children.append(int(tok))
            except OSError:
                continue
    except OSError:
        return []
    return children


def _proc_rss_bytes(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1]) * 1024
    except OSError:
        pass
    return 0


def _proc_cmdline(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            raw = fh.read(512)
        if not raw:
            return ""
        parts = [p.decode("utf-8", "replace") for p in raw.split(b"\x00") if p]
        text = " ".join(parts).strip()
        return text[:180]
    except OSError:
        return ""


def _proc_uptime_sec(pid: int, btime: float | None, clk_tck: int) -> int | None:
    if btime is None or clk_tck <= 0:
        return None
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="ascii", errors="replace") as fh:
            raw = fh.read()
        rparen = raw.rfind(")")
        if rparen < 0:
            return None
        fields = raw[rparen + 2 :].split()
        # starttime is field 22 (1-based), so index 19 after comm
        if len(fields) > 19 and fields[19].isdigit():
            start_sec = btime + (int(fields[19]) / clk_tck)
            return max(0, int(time.time() - start_sec))
    except (OSError, ValueError, IndexError):
        pass
    return None


def _enrich_session_proc(session: dict[str, Any], btime: float | None, clk_tck: int) -> None:
    if session.get("state") == "dead":
        return
    pid = int(session["pid"])
    if not os.path.isdir(f"/proc/{pid}"):
        return

    session["uptime_sec"] = _proc_uptime_sec(pid, btime, clk_tck)

    # Walk direct & nested descendants (bounded to prevent huge scans)
    visited: list[int] = [pid]
    queue: list[int] = [pid]
    first_child: int | None = None
    deepest_pid: int = pid
    while queue and len(visited) < 64:
        cur = queue.pop(0)
        for ch in _proc_children(cur):
            if ch not in visited:
                if first_child is None:
                    first_child = ch
                visited.append(ch)
                queue.append(ch)
                deepest_pid = ch

    session["child_count"] = max(0, len(visited) - 1)
    total_rss = sum(_proc_rss_bytes(p) for p in visited)
    session["rss_bytes"] = total_rss

    # Prefer deepest foreground child for cmdline/cwd, falling back to direct shell child
    target_cwd_pid = deepest_pid if deepest_pid != pid else (first_child or pid)
    try:
        session["cwd"] = os.readlink(f"/proc/{target_cwd_pid}/cwd")
    except OSError:
        if first_child is not None:
            try:
                session["cwd"] = os.readlink(f"/proc/{first_child}/cwd")
            except OSError:
                pass

    if deepest_pid != pid:
        session["foreground_cmd"] = _proc_cmdline(deepest_pid)
    elif first_child is not None:
        session["foreground_cmd"] = _proc_cmdline(first_child)


def _ensure_user_systemd_ready(cfg: WorkerConfig, uname: str, pw: pwd.struct_passwd) -> bool:
    """Ensure user@<uid>.service is active so screen spawns outside worker's cgroup & PrivateTmp."""
    bus_path = f"/run/user/{pw.pw_uid}/bus"
    linger_path = os.path.join(cfg.linger_dir, uname)
    if not os.path.isfile(linger_path):
        try:
            cfg.cmd_runner(["loginctl", "enable-linger", uname], timeout=15.0)
        except Exception:
            pass
    if not os.path.exists(bus_path):
        try:
            proc = cfg.cmd_runner(
                ["systemctl", "start", f"user@{pw.pw_uid}.service"], timeout=20.0
            )
            if proc.returncode == 0 and cfg.cmd_runner is default_cmd_runner:
                deadline = time.monotonic() + 5.0
                while not os.path.exists(bus_path) and time.monotonic() < deadline:
                    time.sleep(0.15)
        except Exception:
            pass
    return os.path.exists(bus_path)


def screen_list(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    pw = pwd.getpwnam(uname)
    env = _user_env(pw)
    screen_bin = _screen_bin()
    installed = bool(shutil.which("screen") or os.path.isfile(screen_bin))

    proc = cfg.cmd_runner(
        run_as_user_argv(uname, [screen_bin, "-ls"], env),
        timeout=15.0,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    sessions = _parse_screen_ls(combined)

    btime = _read_boot_time_sec()
    try:
        clk_tck = int(os.sysconf("SC_CLK_TCK"))
    except (ValueError, OSError, AttributeError):
        clk_tck = 100
    for item in sessions:
        _enrich_session_proc(item, btime, clk_tck)

    sessions.sort(key=lambda s: (s["state"] == "dead", s["name"].lower(), s["pid"]))
    linger = os.path.isfile(os.path.join(cfg.linger_dir, uname))
    return {
        "username": uname,
        "installed": installed,
        "linger": linger,
        "home_dir": pw.pw_dir,
        "sessions": sessions,
    }


def _match_session(sessions: list[dict[str, Any]], session_ref: str) -> dict[str, Any] | None:
    for s in sessions:
        if s["id"] == session_ref:
            return s
    matches = [s for s in sessions if s["name"] == session_ref]
    if len(matches) == 1:
        return matches[0]
    return None


def screen_create(
    cfg: WorkerConfig,
    username: Any,
    name: Any,
    *,
    cwd: Any = "",
    command: Any = "",
    keep_open: bool = True,
    scrollback: Any = 10000,
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    sess_name = validate_screen_name(name)
    pw = pwd.getpwnam(uname)
    work_dir = validate_screen_cwd(cwd, home_dir=pw.pw_dir)
    init_cmd = validate_screen_command(command)

    if isinstance(scrollback, bool):
        raise ValidationError("scrollback must be an integer")
    try:
        sb_lines = int(scrollback)
    except (TypeError, ValueError) as exc:
        raise ValidationError("scrollback must be an integer") from exc
    if not (100 <= sb_lines <= 100_000):
        raise ValidationError("scrollback 须在 100 到 100000 之间")

    if not os.path.isdir(work_dir):
        raise ValidationError(f"工作目录不存在：{work_dir}")

    existing = screen_list(cfg, uname)["sessions"]
    for item in existing:
        if item["name"] == sess_name and item["state"] != "dead":
            raise ValidationError(f"会话 '{sess_name}' 已存在，请直接连接或更换名称")

    env = _user_env(pw)
    shell = env["SHELL"]
    screen_bin = _screen_bin()

    if init_cmd:
        if keep_open:
            env["UPANEL_SCREEN_CMD"] = init_cmd
            inner_argv = [
                shell,
                "-lc",
                'eval "$UPANEL_SCREEN_CMD"; _st=$?; '
                'printf "\\n\\033[90m[命令已退出，状态码 %d — 输入 exit 关闭会话]\\033[0m\\n" "$_st"; '
                'exec "${SHELL:-/bin/bash}" -l',
            ]
        else:
            inner_argv = [shell, "-lc", init_cmd]
    else:
        inner_argv = [shell, "-l"]

    screen_argv = [screen_bin, "-U", "-h", str(sb_lines), "-dmS", sess_name, *inner_argv]

    use_systemd_run = bool(shutil.which("systemd-run")) and _ensure_user_systemd_ready(
        cfg, uname, pw
    )
    if use_systemd_run:
        slug = _SLUG_RE.sub("-", sess_name).strip("-")[:32] or "sess"
        unit_name = f"upanel-screen-{slug}-{os.urandom(3).hex()}"
        sd_argv = [
            resolve_bin("systemd-run"),
            "--user",
            f"--unit={unit_name}",
            f"--description=Upanel Screen Session: {sess_name}",
            "--service-type=forking",
            "--collect",
            f"--working-directory={work_dir}",
            f"--setenv=TERM={env['TERM']}",
            f"--setenv=LANG={env['LANG']}",
            f"--setenv=LC_ALL={env['LC_ALL']}",
            f"--setenv=DOCKER_HOST={env['DOCKER_HOST']}",
            f"--setenv=SSH_CONNECTION={env['SSH_CONNECTION']}",
            f"--setenv=PATH={env['PATH']}",
        ]
        if init_cmd and keep_open:
            sd_argv.append(f"--setenv=UPANEL_SCREEN_CMD={init_cmd}")
        sd_argv.append("--")
        sd_argv.extend(screen_argv)
        proc = cfg.cmd_runner(run_as_user_argv(uname, sd_argv, env), timeout=20.0)
    else:
        # Fallback for environments without user systemd bus (e.g. unit tests)
        proc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                [resolve_bin("env"), f"--chdir={work_dir}", *screen_argv],
                env,
            ),
            timeout=20.0,
        )

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip() or "screen 启动失败"
        raise RuntimeError(f"创建 screen 会话失败：{err}")

    created: dict[str, Any] | None = None
    refreshed: list[dict[str, Any]] = []
    deadline = time.monotonic() + (1.5 if cfg.cmd_runner is default_cmd_runner else 0.0)
    while True:
        refreshed = screen_list(cfg, uname)["sessions"]
        for s in refreshed:
            if s["name"] == sess_name and s["state"] != "dead":
                created = s
                break
        if created is not None or time.monotonic() >= deadline:
            break
        time.sleep(0.15)

    return {
        "created": True,
        "name": sess_name,
        "cwd": work_dir,
        "session": created,
        "sessions": refreshed,
    }


def screen_kill(cfg: WorkerConfig, username: Any, session: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    sess_ref = validate_screen_session_id(session)
    pw = pwd.getpwnam(uname)
    env = _user_env(pw)
    screen_bin = _screen_bin()

    current = screen_list(cfg, uname)["sessions"]
    matched = _match_session(current, sess_ref)
    target_id = matched["id"] if matched else sess_ref

    if matched and matched["state"] == "dead":
        proc = cfg.cmd_runner(
            run_as_user_argv(uname, [screen_bin, "-wipe", target_id], env),
            timeout=15.0,
        )
        # screen -wipe exits 1 when no remaining sockets
        if proc.returncode not in (0, 1):
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"清理失效会话失败：{err}")
    else:
        proc = cfg.cmd_runner(
            run_as_user_argv(uname, [screen_bin, "-S", target_id, "-X", "quit"], env),
            timeout=15.0,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"终止会话失败：{err}")

    # Wait briefly for screen daemon to unlink its socket
    if cfg.cmd_runner is default_cmd_runner:
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            after = screen_list(cfg, uname)["sessions"]
            if not any(s["id"] == target_id for s in after):
                break
            time.sleep(0.15)

    return {"killed": True, "session": target_id}


def screen_detach(cfg: WorkerConfig, username: Any, session: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    sess_ref = validate_screen_session_id(session)
    pw = pwd.getpwnam(uname)
    env = _user_env(pw)
    screen_bin = _screen_bin()

    proc = cfg.cmd_runner(
        run_as_user_argv(uname, [screen_bin, "-d", sess_ref], env),
        timeout=15.0,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"分离会话失败：{err}")
    return {"detached": True, "session": sess_ref}


def screen_send(
    cfg: WorkerConfig,
    username: Any,
    session: Any,
    text: Any,
    *,
    append_enter: bool = True,
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    sess_ref = validate_screen_session_id(session)
    raw = validate_screen_send_text(text)
    payload = raw + ("\r" if append_enter else "")
    if not payload:
        raise ValidationError("发送内容不能为空")

    pw = pwd.getpwnam(uname)
    env = _user_env(pw)
    screen_bin = _screen_bin()

    # Chunk payloads to stay well inside GNU screen's stuff command buffer
    chunk_size = 512
    for i in range(0, len(payload), chunk_size):
        chunk = payload[i : i + chunk_size]
        proc = cfg.cmd_runner(
            run_as_user_argv(uname, [screen_bin, "-S", sess_ref, "-X", "stuff", chunk], env),
            timeout=15.0,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"发送输入失败：{err}")
    return {"sent": True, "session": sess_ref, "bytes": len(payload.encode("utf-8"))}


def screen_capture(
    cfg: WorkerConfig,
    username: Any,
    session: Any,
    *,
    lines: Any = 200,
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    sess_ref = validate_screen_session_id(session)
    if isinstance(lines, bool):
        raise ValidationError("lines must be an integer")
    try:
        max_lines = int(lines)
    except (TypeError, ValueError) as exc:
        raise ValidationError("lines must be an integer") from exc
    if not (10 <= max_lines <= 2000):
        raise ValidationError("lines 须在 10 到 2000 之间")

    pw = pwd.getpwnam(uname)
    env = _user_env(pw)
    screen_bin = _screen_bin()

    # Use a directory outside /tmp so host screen daemon and worker PrivateTmp share the path
    runtime_dir = f"/run/user/{pw.pw_uid}"
    if os.path.isdir(runtime_dir):
        cap_dir = runtime_dir
    else:
        cap_dir = os.path.join(pw.pw_dir, ".cache")
        os.makedirs(cap_dir, mode=0o700, exist_ok=True)
        try:
            cfg.chown_fn(cap_dir, pw.pw_uid, pw.pw_gid)
        except OSError:
            pass
    cap_path = os.path.join(cap_dir, f"upanel-screen-cap-{os.urandom(6).hex()}.txt")

    try:
        proc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                [screen_bin, "-S", sess_ref, "-X", "hardcopy", "-h", cap_path],
                env,
            ),
            timeout=15.0,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"抓取会话缓冲失败：{err}")

        deadline = time.monotonic() + 1.0
        while not os.path.isfile(cap_path) and time.monotonic() < deadline:
            time.sleep(0.05)

        content = ""
        if os.path.isfile(cap_path):
            with open(cap_path, "rb") as fh:
                raw = fh.read(_MAX_CAPTURE_BYTES)
            text = raw.decode("utf-8", "replace")
            all_lines = text.splitlines()
            while all_lines and not all_lines[-1].strip():
                all_lines.pop()
            content = "\n".join(all_lines[-max_lines:])
    finally:
        try:
            if os.path.exists(cap_path):
                os.unlink(cap_path)
        except OSError:
            pass

    return {"session": sess_ref, "lines": max_lines, "content": content}


def screen_wipe(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    pw = pwd.getpwnam(uname)
    env = _user_env(pw)
    screen_bin = _screen_bin()

    proc = cfg.cmd_runner(run_as_user_argv(uname, [screen_bin, "-wipe"], env), timeout=15.0)
    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    refreshed = screen_list(cfg, uname)
    return {
        "wiped": True,
        "output": output,
        "sessions": refreshed["sessions"],
    }


def _set_pty_winsize(fd: int, cols: int, rows: int) -> None:
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    except OSError:
        pass


def _write_all_nonblocking(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        try:
            n = os.write(fd, view[written:])
            if n <= 0:
                break
            written += n
        except BlockingIOError:
            _, w, _ = select.select([], [fd], [], 2.0)
            if not w:
                break
        except OSError:
            break


def _tty_gid(fallback_gid: int) -> int:
    try:
        return grp.getgrnam("tty").gr_gid
    except KeyError:
        return fallback_gid


def _user_supp_groups(uname: str, primary_gid: int) -> list[int]:
    try:
        return list(os.getgrouplist(uname, primary_gid))
    except Exception:
        return [primary_gid]


def terminal_attach_stream(
    cfg: WorkerConfig,
    sock: socket.socket,
    req_id: str,
    params: dict[str, Any],
) -> None:
    """Upgrade a worker Unix socket connection into a framed interactive PTY stream."""
    uname = validate_username(params.get("username"), allow_reserved=True)
    sess_ref = validate_screen_session_id(params.get("session"))
    cols, rows = validate_terminal_size(params.get("cols", 120), params.get("rows", 36))
    pw = pwd.getpwnam(uname)

    # Confirm target screen session exists and is alive
    listing = screen_list(cfg, uname)
    matched = _match_session(listing["sessions"], sess_ref)
    if matched is None:
        raise ValidationError(f"找不到 screen 会话 '{sess_ref}'")
    if matched["state"] == "dead":
        raise ValidationError(f"会话 '{sess_ref}' 已失效（Dead），请清理后重建")
    target_id = matched["id"]

    env = _user_env(pw)
    screen_bin = _screen_bin()

    master_fd, slave_fd = pty.openpty()
    proc: subprocess.Popen[bytes] | None = None
    try:
        slave_name = os.ttyname(slave_fd)
        if os.geteuid() == 0:
            os.chown(slave_name, pw.pw_uid, _tty_gid(pw.pw_gid))
            os.chmod(slave_name, 0o600)
        _set_pty_winsize(master_fd, cols, rows)

        def _attach_ctty() -> None:
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        popen_kwargs: dict[str, Any] = {
            "stdin": slave_fd,
            "stdout": slave_fd,
            "stderr": slave_fd,
            "cwd": pw.pw_dir if os.path.isdir(pw.pw_dir) else "/",
            "env": env,
            "close_fds": True,
            "start_new_session": True,
            "preexec_fn": _attach_ctty,
        }
        if os.geteuid() == 0:
            popen_kwargs["user"] = pw.pw_uid
            popen_kwargs["group"] = pw.pw_gid
            popen_kwargs["extra_groups"] = _user_supp_groups(uname, pw.pw_gid)

        proc = subprocess.Popen([screen_bin, "-U", "-x", target_id], **popen_kwargs)
        os.close(slave_fd)
        slave_fd = -1

        send_frame(
            sock,
            {
                "id": req_id,
                "ok": True,
                "result": {
                    "attached": True,
                    "session": target_id,
                    "name": matched["name"],
                    "cols": cols,
                    "rows": rows,
                },
                "error": None,
            },
        )

        os.set_blocking(master_fd, False)
        sock.setblocking(False)
        rx_buf = bytearray()

        while True:
            try:
                readable, _, _ = select.select([sock, master_fd], [], [], 0.5)
            except (OSError, ValueError):
                break

            if master_fd in readable:
                try:
                    chunk = os.read(master_fd, 16384)
                except OSError as exc:
                    if exc.errno in (errno.EIO, errno.EBADF):
                        break
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        chunk = b""
                    else:
                        break
                if chunk:
                    sock.setblocking(True)
                    try:
                        send_frame(
                            sock,
                            {
                                "type": "output",
                                "data": base64.b64encode(chunk).decode("ascii"),
                            },
                        )
                    finally:
                        sock.setblocking(False)
                elif proc.poll() is not None:
                    break

            if sock in readable:
                try:
                    net_chunk = sock.recv(16384)
                except BlockingIOError:
                    net_chunk = b""
                except OSError:
                    break
                if not net_chunk:
                    # Peer closed WebSocket — cleanly detach without killing screen server
                    break
                rx_buf.extend(net_chunk)

                should_stop = False
                while len(rx_buf) >= HEADER_SIZE:
                    (frame_len,) = struct.unpack(HEADER_FMT, rx_buf[:HEADER_SIZE])
                    if frame_len == 0 or frame_len > MAX_FRAME_BYTES:
                        should_stop = True
                        break
                    if len(rx_buf) < HEADER_SIZE + frame_len:
                        break
                    raw_msg = bytes(rx_buf[HEADER_SIZE : HEADER_SIZE + frame_len])
                    del rx_buf[: HEADER_SIZE + frame_len]
                    try:
                        msg = json.loads(raw_msg.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        should_stop = True
                        break
                    if not isinstance(msg, dict):
                        continue
                    mtype = msg.get("type")
                    if mtype == "input":
                        b64 = msg.get("data")
                        if isinstance(b64, str) and b64:
                            try:
                                raw_in = base64.b64decode(b64, validate=True)
                            except Exception:
                                raw_in = b""
                            if raw_in:
                                _write_all_nonblocking(master_fd, raw_in)
                    elif mtype == "resize":
                        try:
                            new_cols, new_rows = validate_terminal_size(
                                msg.get("cols"), msg.get("rows")
                            )
                            _set_pty_winsize(master_fd, new_cols, new_rows)
                        except ValidationError:
                            pass
                    elif mtype == "ping":
                        sock.setblocking(True)
                        try:
                            send_frame(sock, {"type": "pong"})
                        finally:
                            sock.setblocking(False)
                    elif mtype == "detach":
                        should_stop = True
                        break
                if should_stop:
                    break

            if proc.poll() is not None:
                # Drain any trailing output before sending exit frame
                while True:
                    try:
                        tail = os.read(master_fd, 16384)
                    except OSError:
                        break
                    if not tail:
                        break
                    sock.setblocking(True)
                    try:
                        send_frame(
                            sock,
                            {
                                "type": "output",
                                "data": base64.b64encode(tail).decode("ascii"),
                            },
                        )
                    finally:
                        sock.setblocking(False)
                break

        exit_code = proc.poll()
        try:
            sock.setblocking(True)
            send_frame(sock, {"type": "exit", "code": exit_code})
        except OSError:
            pass
    finally:
        if slave_fd >= 0:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc is not None and proc.poll() is None:
            # SIGHUP cleanly detaches the screen -x frontend while keeping the session alive
            try:
                proc.send_signal(signal.SIGHUP)
            except OSError:
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.0)
                except Exception:
                    try:
                        proc.kill()
                    except OSError:
                        pass
