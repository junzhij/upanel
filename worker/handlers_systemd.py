"""User-level (`systemctl --user`) and host system-level (`systemctl`) service management."""

from __future__ import annotations

import os
import pwd
import time
from typing import Any

from shared.validators import (
    MAX_UNIT_FILE_BYTES,
    ValidationError,
    validate_journal_lines,
    validate_journal_priority,
    validate_journal_since,
    validate_systemd_op,
    validate_systemd_scope,
    validate_systemd_unit,
    validate_systemd_unit_content,
    validate_username,
)
from worker.config import (
    WorkerConfig,
    atomic_write_text,
    default_cmd_runner,
    resolve_bin,
    run_as_user_argv,
)

CRITICAL_SYSTEM_UNITS = frozenset(
    {
        "upanel-worker.service",
        "ssh.service",
        "sshd.service",
        "systemd-journald.service",
        "systemd-logind.service",
        "dbus.service",
        "dbus-broker.service",
        "networking.service",
        "systemd-networkd.service",
        "NetworkManager.service",
    }
)

SELF_LOCKED_SYSTEM_UNITS = frozenset({"upanel-worker.service"})

_LIST_SHOW_PROPS = (
    "Id,Description,LoadState,ActiveState,SubState,UnitFileState,"
    "MainPID,MemoryCurrent,ActiveEnterTimestamp,FragmentPath,Transient"
)

_INSPECT_SHOW_PROPS = (
    "Id,Description,LoadState,ActiveState,SubState,UnitFileState,"
    "MainPID,ExecMainPID,ExecMainStatus,MemoryCurrent,TasksCurrent,"
    "CPUUsageNSec,ActiveEnterTimestamp,InactiveEnterTimestamp,"
    "FragmentPath,DropInPaths,WorkingDirectory,User,Group,"
    "ExecStart,Restart,RestartUSec,Environment,Transient,After,Wants,Requires"
)

_MAX_LOG_BYTES = 524_288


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


def _resolve_scope_ctx(
    cfg: WorkerConfig, scope: Any, username: Any
) -> tuple[str, pwd.struct_passwd | None, str]:
    sc = validate_systemd_scope(scope)
    if sc == "user":
        uname = validate_username(username, allow_reserved=True)
        pw = pwd.getpwnam(uname)
        custom_dir = os.path.join(pw.pw_dir, ".config", "systemd", "user")
        return sc, pw, custom_dir
    return sc, None, cfg.systemd_system_dir


def _run_systemctl(
    cfg: WorkerConfig,
    scope: str,
    args: list[str],
    *,
    pw: pwd.struct_passwd | None = None,
    timeout: float = 20.0,
) -> Any:
    systemctl_bin = resolve_bin("systemctl")
    if scope == "user":
        assert pw is not None
        argv = run_as_user_argv(
            pw.pw_name, [systemctl_bin, "--user", *args], _user_env(pw)
        )
    else:
        argv = [systemctl_bin, *args]
    return cfg.cmd_runner(argv, timeout=timeout)


def _ensure_user_bus(cfg: WorkerConfig, pw: pwd.struct_passwd) -> bool:
    bus_path = f"/run/user/{pw.pw_uid}/bus"
    if os.path.exists(bus_path):
        return True
    linger_path = os.path.join(cfg.linger_dir, pw.pw_name)
    if not os.path.isfile(linger_path):
        try:
            cfg.cmd_runner(["loginctl", "enable-linger", pw.pw_name], timeout=15.0)
        except Exception:
            pass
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


def _parse_int_or_none(raw: str, *, max_valid: int | None = None) -> int | None:
    s = (raw or "").strip()
    if not s or not s.isdigit():
        return None
    val = int(s)
    if val <= 0:
        return None
    if max_valid is not None and val >= max_valid:
        return None
    return val


def _parse_show_blocks(output: str) -> list[dict[str, str]]:
    blocks: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in (output or "").splitlines():
        if not line.strip():
            if cur:
                blocks.append(cur)
                cur = {}
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            if k in cur and cur[k]:
                cur[k] = cur[k] + "\n" + v
            else:
                cur[k] = v
    if cur:
        blocks.append(cur)
    return blocks


def _is_path_in_dir(path: str, directory: str) -> bool:
    if not path:
        return False
    norm_dir = os.path.normpath(directory)
    norm_path = os.path.normpath(path)
    return norm_path.startswith(norm_dir + os.sep) and os.path.dirname(norm_path) == norm_dir


def _build_unit_record(
    props: dict[str, str],
    *,
    scope: str,
    custom_dir: str,
    fallback_file_state: str = "",
) -> dict[str, Any]:
    unit = (props.get("Id") or "").strip()
    frag = (props.get("FragmentPath") or "").strip()
    transient = (props.get("Transient") or "").strip().lower() == "yes"
    is_custom = bool(
        frag
        and _is_path_in_dir(frag, custom_dir)
        and not os.path.islink(frag)
        and not transient
    )
    is_critical = scope == "system" and unit in CRITICAL_SYSTEM_UNITS
    is_self_locked = scope == "system" and unit in SELF_LOCKED_SYSTEM_UNITS
    editable = bool(is_custom and not is_critical)
    deletable = editable

    uf_state = (props.get("UnitFileState") or "").strip() or fallback_file_state
    mem = _parse_int_or_none(props.get("MemoryCurrent", ""), max_valid=1 << 62)
    pid = _parse_int_or_none(props.get("MainPID", ""))
    active_since = (props.get("ActiveEnterTimestamp") or "").strip()
    if active_since in ("n/a", "0", "Thu 1970-01-01 00:00:00 UTC"):
        active_since = ""

    return {
        "unit": unit,
        "description": (props.get("Description") or "").strip(),
        "load_state": (props.get("LoadState") or "").strip() or "unknown",
        "active_state": (props.get("ActiveState") or "").strip() or "inactive",
        "sub_state": (props.get("SubState") or "").strip() or "dead",
        "unit_file_state": uf_state,
        "main_pid": pid,
        "memory_bytes": mem,
        "active_since": active_since,
        "fragment_path": frag,
        "transient": transient,
        "is_custom": is_custom,
        "editable": editable,
        "deletable": deletable,
        "is_critical": is_critical,
        "is_self_locked": is_self_locked,
    }


def _scan_custom_dir_files(custom_dir: str) -> list[str]:
    names: list[str] = []
    if not os.path.isdir(custom_dir):
        return names
    try:
        for entry in sorted(os.listdir(custom_dir)):
            if not entry.endswith(".service") or entry.endswith("@.service"):
                continue
            full = os.path.join(custom_dir, entry)
            if os.path.isfile(full) and not os.path.islink(full):
                names.append(entry)
    except OSError:
        pass
    return names


def systemd_list(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    include_transient: bool = False,
) -> dict[str, Any]:
    sc, pw, custom_dir = _resolve_scope_ctx(cfg, scope, username)
    linger = False
    bus_active = True
    if sc == "user":
        assert pw is not None
        linger = os.path.isfile(os.path.join(cfg.linger_dir, pw.pw_name))
        bus_active = os.path.exists(f"/run/user/{pw.pw_uid}/bus") or (
            cfg.cmd_runner is not default_cmd_runner
        )

    unit_file_states: dict[str, str] = {}
    unit_names: list[str] = []
    seen: set[str] = set()

    def _add_unit(name: str) -> None:
        if (
            not name
            or not name.endswith(".service")
            or name.endswith("@.service")
            or name in seen
        ):
            return
        seen.add(name)
        unit_names.append(name)

    if bus_active:
        p_units = _run_systemctl(
            cfg,
            sc,
            [
                "list-units",
                "--type=service",
                "--all",
                "--full",
                "--no-legend",
                "--no-pager",
                "--plain",
            ],
            pw=pw,
        )
        for line in (p_units.stdout or "").splitlines():
            parts = line.split()
            if parts and parts[0].endswith(".service"):
                _add_unit(parts[0])

        p_files = _run_systemctl(
            cfg,
            sc,
            [
                "list-unit-files",
                "--type=service",
                "--no-legend",
                "--no-pager",
                "--plain",
            ],
            pw=pw,
        )
        for line in (p_files.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(".service"):
                uname_item, fstate = parts[0], parts[1]
                unit_file_states[uname_item] = fstate
                _add_unit(uname_item)

    # Always include local custom .service files even if user bus is offline
    for fname in _scan_custom_dir_files(custom_dir):
        _add_unit(fname)

    records: list[dict[str, Any]] = []
    if bus_active and unit_names:
        chunk_size = 100
        for idx in range(0, len(unit_names), chunk_size):
            batch = unit_names[idx : idx + chunk_size]
            p_show = _run_systemctl(
                cfg,
                sc,
                ["show", *batch, "-p", _LIST_SHOW_PROPS, "--no-pager"],
                pw=pw,
                timeout=30.0,
            )
            for block in _parse_show_blocks(p_show.stdout or ""):
                uid_name = (block.get("Id") or "").strip()
                if not uid_name:
                    continue
                rec = _build_unit_record(
                    block,
                    scope=sc,
                    custom_dir=custom_dir,
                    fallback_file_state=unit_file_states.get(uid_name, ""),
                )
                if (
                    not include_transient
                    and rec["transient"]
                    and rec["unit"].startswith("upanel-screen-")
                ):
                    continue
                records.append(rec)
    elif not bus_active:
        for fname in unit_names:
            full = os.path.join(custom_dir, fname)
            records.append(
                {
                    "unit": fname,
                    "description": "",
                    "load_state": "unloaded",
                    "active_state": "inactive",
                    "sub_state": "dead",
                    "unit_file_state": "",
                    "main_pid": None,
                    "memory_bytes": None,
                    "active_since": "",
                    "fragment_path": full if os.path.isfile(full) else "",
                    "transient": False,
                    "is_custom": os.path.isfile(full) and not os.path.islink(full),
                    "editable": os.path.isfile(full) and not os.path.islink(full),
                    "deletable": os.path.isfile(full) and not os.path.islink(full),
                    "is_critical": False,
                    "is_self_locked": False,
                }
            )

    def _sort_key(r: dict[str, Any]) -> tuple[Any, ...]:
        failed_rank = 0 if r["active_state"] == "failed" else 1
        custom_rank = 0 if r["is_custom"] else 1
        active_rank = 0 if r["active_state"] == "active" else 1
        enabled_rank = 0 if r["unit_file_state"] == "enabled" else 1
        return (failed_rank, custom_rank, active_rank, enabled_rank, r["unit"].lower())

    records.sort(key=_sort_key)

    summary = {
        "total": len(records),
        "active": sum(1 for r in records if r["active_state"] == "active"),
        "failed": sum(1 for r in records if r["active_state"] == "failed"),
        "inactive": sum(1 for r in records if r["active_state"] not in ("active", "failed")),
        "custom": sum(1 for r in records if r["is_custom"]),
        "enabled": sum(1 for r in records if r["unit_file_state"] == "enabled"),
    }

    res: dict[str, Any] = {
        "scope": sc,
        "custom_dir": custom_dir,
        "summary": summary,
        "units": records,
    }
    if sc == "user":
        assert pw is not None
        res["username"] = pw.pw_name
        res["linger"] = linger
        res["bus_active"] = bus_active
    return res


def systemd_inspect(
    cfg: WorkerConfig,
    *,
    scope: Any,
    unit: Any,
    username: Any = None,
) -> dict[str, Any]:
    sc, pw, custom_dir = _resolve_scope_ctx(cfg, scope, username)
    unit_name = validate_systemd_unit(unit, require_service=True, allow_template=False)

    props: dict[str, str] = {}
    bus_ok = sc == "system" or (
        pw is not None
        and (
            os.path.exists(f"/run/user/{pw.pw_uid}/bus")
            or cfg.cmd_runner is not default_cmd_runner
        )
    )
    if bus_ok:
        proc = _run_systemctl(
            cfg,
            sc,
            ["show", unit_name, "-p", _INSPECT_SHOW_PROPS, "--no-pager"],
            pw=pw,
        )
        blocks = _parse_show_blocks(proc.stdout or "")
        if blocks:
            props = blocks[0]

    custom_path = os.path.join(custom_dir, unit_name)
    frag = (props.get("FragmentPath") or "").strip()
    if not frag and os.path.isfile(custom_path) and not os.path.islink(custom_path):
        frag = custom_path
        props.setdefault("Id", unit_name)
        props.setdefault("FragmentPath", frag)

    content = ""
    if frag and os.path.isfile(frag):
        try:
            with open(frag, "rb") as fh:
                raw = fh.read(MAX_UNIT_FILE_BYTES + 1)
            content = raw[:MAX_UNIT_FILE_BYTES].decode("utf-8", "replace")
        except OSError:
            content = ""

    record = _build_unit_record(props or {"Id": unit_name, "FragmentPath": frag}, scope=sc, custom_dir=custom_dir)
    # Allow editing an existing custom file or creating a new override if in custom_dir
    custom_exists = os.path.isfile(custom_path) and not os.path.islink(custom_path)
    is_critical = sc == "system" and unit_name in CRITICAL_SYSTEM_UNITS
    is_self_locked = sc == "system" and unit_name in SELF_LOCKED_SYSTEM_UNITS

    return {
        "scope": sc,
        "username": pw.pw_name if pw else None,
        "unit": unit_name,
        "record": record,
        "properties": {
            "description": (props.get("Description") or "").strip(),
            "load_state": (props.get("LoadState") or "").strip(),
            "active_state": (props.get("ActiveState") or "").strip(),
            "sub_state": (props.get("SubState") or "").strip(),
            "unit_file_state": (props.get("UnitFileState") or "").strip(),
            "main_pid": _parse_int_or_none(props.get("MainPID", "")),
            "exec_main_pid": _parse_int_or_none(props.get("ExecMainPID", "")),
            "exec_main_status": (props.get("ExecMainStatus") or "").strip(),
            "memory_bytes": _parse_int_or_none(
                props.get("MemoryCurrent", ""), max_valid=1 << 62
            ),
            "tasks_current": _parse_int_or_none(
                props.get("TasksCurrent", ""), max_valid=1 << 62
            ),
            "cpu_usage_nsec": _parse_int_or_none(
                props.get("CPUUsageNSec", ""), max_valid=1 << 62
            ),
            "active_since": (props.get("ActiveEnterTimestamp") or "").strip(),
            "inactive_since": (props.get("InactiveEnterTimestamp") or "").strip(),
            "working_directory": (props.get("WorkingDirectory") or "").strip(),
            "user": (props.get("User") or "").strip(),
            "group": (props.get("Group") or "").strip(),
            "exec_start": (props.get("ExecStart") or "").strip(),
            "restart": (props.get("Restart") or "").strip(),
            "restart_usec": (props.get("RestartUSec") or "").strip(),
            "environment": (props.get("Environment") or "").strip(),
            "drop_in_paths": (props.get("DropInPaths") or "").strip(),
            "after": (props.get("After") or "").strip(),
            "wants": (props.get("Wants") or "").strip(),
            "requires": (props.get("Requires") or "").strip(),
        },
        "fragment_path": frag,
        "custom_path": custom_path,
        "content": content,
        "is_custom": custom_exists,
        "editable": bool(custom_exists and not is_critical),
        "deletable": bool(custom_exists and not is_critical),
        "is_critical": is_critical,
        "is_self_locked": is_self_locked,
    }


def _check_system_guardrails(scope: str, unit_name: str, op: str) -> None:
    if scope != "system":
        return
    if unit_name in SELF_LOCKED_SYSTEM_UNITS and op in (
        "stop",
        "restart",
        "reload",
        "disable",
        "save",
        "delete",
    ):
        raise ValidationError(
            f"'{unit_name}' 是当前面板核心守护进程，禁止在面板内执行 {op}，请在主机终端操作"
        )
    if unit_name in CRITICAL_SYSTEM_UNITS and op in ("stop", "disable", "save", "delete"):
        raise ValidationError(
            f"'{unit_name}' 为受保护的关键系统服务，禁止通过面板执行 {op}"
        )


def systemd_action(
    cfg: WorkerConfig,
    *,
    scope: Any,
    op: Any,
    unit: Any = None,
    username: Any = None,
) -> dict[str, Any]:
    sc, pw, _ = _resolve_scope_ctx(cfg, scope, username)
    operation = validate_systemd_op(op)

    if sc == "user":
        assert pw is not None
        _ensure_user_bus(cfg, pw)

    if operation == "daemon-reload":
        proc = _run_systemctl(cfg, sc, ["daemon-reload"], pw=pw, timeout=25.0)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip() or "daemon-reload failed"
            raise RuntimeError(f"systemctl daemon-reload 失败：{err}")
        return {"ok": True, "scope": sc, "op": operation}

    unit_name = validate_systemd_unit(unit, require_service=True, allow_template=False)
    _check_system_guardrails(sc, unit_name, operation)

    proc = _run_systemctl(cfg, sc, [operation, unit_name], pw=pw, timeout=45.0)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip() or f"{operation} failed"
        raise RuntimeError(f"systemctl {operation} {unit_name} 失败：{err}")

    inspect_data = systemd_inspect(cfg, scope=sc, unit=unit_name, username=username)
    return {
        "ok": True,
        "scope": sc,
        "op": operation,
        "unit": unit_name,
        "output": ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip(),
        "record": inspect_data["record"],
    }


def systemd_logs(
    cfg: WorkerConfig,
    *,
    scope: Any,
    unit: Any,
    username: Any = None,
    lines: Any = 200,
    since: Any = "",
    priority: Any = "",
) -> dict[str, Any]:
    sc, pw, _ = _resolve_scope_ctx(cfg, scope, username)
    unit_name = validate_systemd_unit(unit, require_service=True, allow_template=False)
    max_lines = validate_journal_lines(lines)
    since_val = validate_journal_since(since)
    prio_val = validate_journal_priority(priority)

    jctl = resolve_bin("journalctl")
    base_args = [
        jctl,
        "-u",
        unit_name,
        "-n",
        str(max_lines),
        "--no-pager",
        "--output=short-iso",
    ]
    if since_val:
        base_args.extend(["-S", since_val])
    if prio_val:
        base_args.extend(["-p", prio_val])

    if sc == "user":
        assert pw is not None
        argv = run_as_user_argv(
            pw.pw_name,
            [jctl, "--user", *base_args[1:]],
            _user_env(pw),
        )
    else:
        argv = base_args

    proc = cfg.cmd_runner(argv, timeout=25.0)
    combined = (proc.stdout or "").strip()
    if not combined and proc.returncode != 0:
        err = (proc.stderr or "").strip()
        if err and "No entries" not in err:
            raise RuntimeError(f"获取日志失败：{err}")
    if len(combined.encode("utf-8", errors="ignore")) > _MAX_LOG_BYTES:
        combined = combined.encode("utf-8", errors="ignore")[-_MAX_LOG_BYTES:].decode(
            "utf-8", errors="replace"
        )
    return {
        "scope": sc,
        "username": pw.pw_name if pw else None,
        "unit": unit_name,
        "lines": max_lines,
        "since": since_val,
        "priority": prio_val,
        "content": combined,
    }


def systemd_save_unit(
    cfg: WorkerConfig,
    *,
    scope: Any,
    unit: Any,
    content: Any,
    username: Any = None,
    enable: bool = False,
    start: bool = False,
) -> dict[str, Any]:
    sc, pw, custom_dir = _resolve_scope_ctx(cfg, scope, username)
    unit_name = validate_systemd_unit(unit, require_service=True, allow_template=False)
    _check_system_guardrails(sc, unit_name, "save")
    body = validate_systemd_unit_content(content)

    target_path = os.path.join(custom_dir, unit_name)
    if os.path.islink(target_path):
        raise ValidationError(f"拒绝写入软链接单元文件：{target_path}")

    uid = pw.pw_uid if pw else 0
    gid = pw.pw_gid if pw else 0

    if sc == "user":
        assert pw is not None
        # Ensure parent dirs ~/.config, ~/.config/systemd, ~/.config/systemd/user belong to user
        cur = pw.pw_dir
        for part in (".config", "systemd", "user"):
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                raise ValidationError(f"拒绝穿过软链接目录：{cur}")
            if not os.path.exists(cur):
                os.makedirs(cur, mode=0o755, exist_ok=True)
                cfg.chown_fn(cur, uid, gid)
    else:
        os.makedirs(custom_dir, mode=0o755, exist_ok=True)

    atomic_write_text(
        target_path,
        body,
        mode=0o644,
        uid=uid,
        gid=gid,
        chown_fn=cfg.chown_fn,
    )

    if sc == "user":
        assert pw is not None
        _ensure_user_bus(cfg, pw)

    p_reload = _run_systemctl(cfg, sc, ["daemon-reload"], pw=pw, timeout=25.0)
    if p_reload.returncode != 0:
        err = (p_reload.stderr or p_reload.stdout or "").strip()
        raise RuntimeError(f"单元文件已保存，但 daemon-reload 失败：{err}")

    notes: list[str] = []
    if enable:
        p_en = _run_systemctl(cfg, sc, ["enable", unit_name], pw=pw, timeout=25.0)
        if p_en.returncode != 0:
            err = (p_en.stderr or p_en.stdout or "").strip()
            raise RuntimeError(f"单元已保存，但启用开机自启失败：{err}")
        notes.append("enabled")

    if start:
        p_st = _run_systemctl(cfg, sc, ["restart", unit_name], pw=pw, timeout=45.0)
        if p_st.returncode != 0:
            err = (p_st.stderr or p_st.stdout or "").strip()
            raise RuntimeError(f"单元已保存，但启动/重启服务失败：{err}")
        notes.append("restarted")

    inspect_data = systemd_inspect(cfg, scope=sc, unit=unit_name, username=username)
    return {
        "saved": True,
        "scope": sc,
        "unit": unit_name,
        "path": target_path,
        "applied": notes,
        "inspect": inspect_data,
    }


def systemd_delete_unit(
    cfg: WorkerConfig,
    *,
    scope: Any,
    unit: Any,
    username: Any = None,
) -> dict[str, Any]:
    sc, pw, custom_dir = _resolve_scope_ctx(cfg, scope, username)
    unit_name = validate_systemd_unit(unit, require_service=True, allow_template=False)
    _check_system_guardrails(sc, unit_name, "delete")

    target_path = os.path.join(custom_dir, unit_name)
    if os.path.islink(target_path):
        raise ValidationError("禁止删除软链接单元文件")
    if not os.path.isfile(target_path):
        raise ValidationError(
            f"仅支持删除自定义目录 ({custom_dir}) 下的单元文件，系统内置单元不可删除"
        )

    # Best-effort stop & disable before unlinking
    try:
        _run_systemctl(cfg, sc, ["stop", unit_name], pw=pw, timeout=25.0)
    except Exception:
        pass
    try:
        _run_systemctl(cfg, sc, ["disable", unit_name], pw=pw, timeout=25.0)
    except Exception:
        pass

    os.unlink(target_path)

    try:
        _run_systemctl(cfg, sc, ["daemon-reload"], pw=pw, timeout=25.0)
        _run_systemctl(cfg, sc, ["reset-failed", unit_name], pw=pw, timeout=15.0)
    except Exception:
        pass

    return {
        "deleted": True,
        "scope": sc,
        "unit": unit_name,
        "path": target_path,
    }


def systemd_linger(
    cfg: WorkerConfig, *, username: Any, enabled: bool
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    pw = pwd.getpwnam(uname)
    op = "enable-linger" if bool(enabled) else "disable-linger"
    proc = cfg.cmd_runner(["loginctl", op, uname], timeout=20.0)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip() or f"loginctl {op} failed"
        raise RuntimeError(f"设置 Linger 失败：{err}")
    if bool(enabled):
        _ensure_user_bus(cfg, pw)
    linger_active = os.path.isfile(os.path.join(cfg.linger_dir, uname))
    bus_active = os.path.exists(f"/run/user/{pw.pw_uid}/bus")
    return {
        "username": uname,
        "enabled": bool(enabled),
        "linger": linger_active,
        "bus_active": bus_active,
    }
