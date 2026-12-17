"""Per-user Rootless Docker provisioning and lifecycle management."""

from __future__ import annotations

import json
import os
import pwd
import re
import shlex
import time
from typing import Any

from shared.validators import (
    ValidationError,
    validate_container_env,
    validate_container_op,
    validate_container_ports,
    validate_container_volumes,
    validate_docker_identifier,
    validate_docker_image_ref,
    validate_docker_name,
    validate_docker_op,
    validate_ip_addr,
    validate_restart_policy,
    validate_subnet_cidr,
    validate_username,
)
from worker.config import WorkerConfig, atomic_write_text, run_as_user_argv

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PORT_BIND_RE = re.compile(
    r"(?:127\.0\.0\.1|0\.0\.0\.0|\[::\]|:::):(\d+)->(\d+)/(tcp|udp)"
)
_BUILTIN_NETWORKS = frozenset({"bridge", "host", "none"})
_MAX_LOG_BYTES = 262_144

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


def _require_user_daemon(cfg: WorkerConfig, username: Any) -> tuple[str, pwd.struct_passwd]:
    del cfg
    uname = validate_username(username, allow_reserved=True)
    if uname == "root":
        raise ValidationError("Refusing to run user Docker commands as root")
    pw = pwd.getpwnam(uname)
    sock_path = f"/run/user/{pw.pw_uid}/docker.sock"
    if not os.path.exists(sock_path):
        raise ValidationError("Docker 服务尚未启动，请先初始化或启动服务")
    return uname, pw


def _run_docker_cli(
    cfg: WorkerConfig,
    uname: str,
    pw: pwd.struct_passwd,
    args: list[str],
    *,
    timeout: float = 30.0,
) -> tuple[str, str]:
    proc = cfg.cmd_runner(
        run_as_user_argv(uname, ["docker", *args], _user_env(pw)),
        timeout=timeout,
    )
    out = _ANSI_RE.sub("", proc.stdout or "").strip()
    err = _ANSI_RE.sub("", proc.stderr or "").strip()
    if proc.returncode != 0:
        detail = err or out or f"docker {args[0]} failed (exit {proc.returncode})"
        raise RuntimeError(detail)
    return out, err


def _parse_json_lines(text: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for line in text.splitlines():
        raw = line.strip()
        if not raw:
            continue
        obj = json.loads(raw)
        if isinstance(obj, dict):
            items.append(obj)
    return items


def _ensure_safe_bind_dir(
    cfg: WorkerConfig, home_dir: str, target_dir: str, uid: int, gid: int
) -> str:
    real_home = os.path.realpath(home_dir)
    rel = os.path.relpath(target_dir, home_dir)
    if rel.startswith(".."):
        raise ValidationError("Bind mount path escapes user home directory")
    cur = real_home
    if rel != ".":
        for part in rel.split(os.sep):
            if not part or part == ".":
                continue
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                raise ValidationError(f"Refusing symlink in bind mount path: '{part}'")
            if not os.path.exists(cur):
                os.mkdir(cur, 0o755)
                cfg.chown_fn(cur, uid, gid)
    final_real = os.path.realpath(cur)
    if final_real != real_home and not final_real.startswith(real_home + os.sep):
        raise ValidationError("Bind mount path escapes user home directory")
    return final_real


def list_containers(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    out, _ = _run_docker_cli(
        cfg, uname, pw, ["ps", "-a", "--no-trunc", "--format", "{{json .}}"]
    )
    containers: list[dict[str, Any]] = []
    for row in _parse_json_lines(out):
        cid = str(row.get("ID") or "")
        ports_str = str(row.get("Ports") or "")
        bindings = [
            {
                "host_port": int(m.group(1)),
                "container_port": int(m.group(2)),
                "protocol": m.group(3),
            }
            for m in _PORT_BIND_RE.finditer(ports_str)
        ]
        seen_hp: set[int] = set()
        host_ports: list[int] = []
        for b in bindings:
            if b["protocol"] == "tcp" and b["host_port"] not in seen_hp:
                seen_hp.add(b["host_port"])
                host_ports.append(b["host_port"])
        networks_raw = str(row.get("Networks") or "")
        networks = [n.strip() for n in networks_raw.split(",") if n.strip()]
        containers.append(
            {
                "id": cid,
                "short_id": cid[:12],
                "name": str(row.get("Names") or "").lstrip("/"),
                "image": str(row.get("Image") or ""),
                "command": str(row.get("Command") or "").strip('"'),
                "state": str(row.get("State") or "").lower(),
                "status": str(row.get("Status") or ""),
                "ports": ports_str,
                "port_bindings": bindings,
                "host_ports": host_ports,
                "networks": networks,
                "created_at": str(row.get("CreatedAt") or ""),
                "running_for": str(row.get("RunningFor") or ""),
            }
        )
    return {"containers": containers}


def create_container(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, params.get("username"))
    name = validate_docker_name(params.get("name"), label="Container name", required=False)
    image = validate_docker_image_ref(params.get("image"))
    ports = validate_container_ports(params.get("ports"))
    env_pairs = validate_container_env(params.get("env"))
    volumes = validate_container_volumes(params.get("volumes"), home_dir=pw.pw_dir)
    restart_policy = validate_restart_policy(params.get("restart_policy"))

    network = ""
    if params.get("network"):
        network = validate_docker_identifier(params.get("network"), label="Network")

    cmd_tokens: list[str] = []
    raw_cmd = params.get("command")
    if isinstance(raw_cmd, str) and raw_cmd.strip():
        if len(raw_cmd) > 2048 or any(ch in raw_cmd for ch in ("\x00", "\r", "\n")):
            raise ValidationError("Command is too long or contains invalid characters")
        try:
            cmd_tokens = shlex.split(raw_cmd.strip())
        except ValueError as exc:
            raise ValidationError(f"Invalid command syntax: {exc}") from exc
    elif isinstance(raw_cmd, list):
        cmd_tokens = [str(x) for x in raw_cmd if str(x)]
    if len(cmd_tokens) > 32:
        raise ValidationError("Command has too many arguments (max 32)")

    args = ["run", "-d", "--restart", restart_policy]
    if name:
        args.extend(["--name", name])
    if network:
        args.extend(["--network", network])
    for p in ports:
        args.extend(
            [
                "-p",
                f"{p['bind_ip']}:{p['host_port']}:{p['container_port']}/{p['protocol']}",
            ]
        )
    for k, v in env_pairs:
        args.extend(["-e", f"{k}={v}"])
    for m in volumes:
        src = m["source"]
        if m["kind"] == "bind":
            # If user didn't pre-create an existing file, ensure directory inside home_dir
            if not os.path.exists(src):
                src = _ensure_safe_bind_dir(cfg, pw.pw_dir, src, pw.pw_uid, pw.pw_gid)
            else:
                real_home = os.path.realpath(pw.pw_dir)
                real_src = os.path.realpath(src)
                if real_src != real_home and not real_src.startswith(real_home + os.sep):
                    raise ValidationError("Bind mount symlink escapes home directory")
                src = real_src
        spec = f"{src}:{m['target']}" + (":ro" if m["readonly"] else "")
        args.extend(["-v", spec])

    args.append(image)
    args.extend(cmd_tokens)

    out, err = _run_docker_cli(cfg, uname, pw, args, timeout=300.0)
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    cid = lines[-1] if lines else ""
    log = "\n".join(filter(None, [err, out])).strip()
    return {"container_id": cid, "short_id": cid[:12], "log": log or f"Started {cid[:12]}"}


def container_action(
    cfg: WorkerConfig, username: Any, container: Any, op: Any, *, force: bool = False
) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    cid = validate_docker_identifier(container, label="Container")
    action = validate_container_op(op)
    if action == "remove":
        args = ["rm", *(["-f"] if force else []), "--", cid]
    else:
        args = [action, "--", cid]
    _run_docker_cli(cfg, uname, pw, args, timeout=60.0)
    return {"container": cid, "action": action, "ok": True}


def container_logs(
    cfg: WorkerConfig, username: Any, container: Any, *, tail: Any = 200
) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    cid = validate_docker_identifier(container, label="Container")
    try:
        n = max(10, min(2000, int(tail)))
    except (TypeError, ValueError):
        n = 200
    proc = cfg.cmd_runner(
        run_as_user_argv(
            uname,
            ["docker", "logs", "--tail", str(n), "--timestamps", "--", cid],
            _user_env(pw),
        ),
        timeout=20.0,
    )
    out = _ANSI_RE.sub("", proc.stdout or "")
    err = _ANSI_RE.sub("", proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError((err or out or "docker logs failed").strip())
    combined = (out + ("\n" if out and err else "") + err).strip()
    if len(combined.encode("utf-8")) > _MAX_LOG_BYTES:
        combined = combined.encode("utf-8")[-_MAX_LOG_BYTES:].decode("utf-8", errors="ignore")
    return {"container": cid, "tail": n, "logs": combined}


def container_inspect(cfg: WorkerConfig, username: Any, container: Any) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    cid = validate_docker_identifier(container, label="Container")
    out, _ = _run_docker_cli(cfg, uname, pw, ["inspect", "--", cid], timeout=15.0)
    arr = json.loads(out)
    if not isinstance(arr, list) or not arr:
        raise RuntimeError("Container not found")
    obj = arr[0]
    config = obj.get("Config") or {}
    host_cfg = obj.get("HostConfig") or {}
    state_obj = obj.get("State") or {}
    net_settings = (obj.get("NetworkSettings") or {}).get("Networks") or {}
    nets = [
        {
            "name": k,
            "ipv4": (v or {}).get("IPAddress") or "",
            "ipv6": (v or {}).get("GlobalIPv6Address") or "",
            "gateway": (v or {}).get("Gateway") or "",
            "mac": (v or {}).get("MacAddress") or "",
        }
        for k, v in net_settings.items()
    ]
    mounts = [
        {
            "type": m.get("Type") or "",
            "source": m.get("Source") or m.get("Name") or "",
            "destination": m.get("Destination") or "",
            "rw": bool(m.get("RW", True)),
        }
        for m in (obj.get("Mounts") or [])
    ]
    return {
        "id": str(obj.get("Id") or ""),
        "name": str(obj.get("Name") or "").lstrip("/"),
        "image": str(config.get("Image") or ""),
        "created": str(obj.get("Created") or ""),
        "state": {
            "status": state_obj.get("Status") or "",
            "running": bool(state_obj.get("Running")),
            "pid": state_obj.get("Pid") or 0,
            "exit_code": state_obj.get("ExitCode"),
            "started_at": state_obj.get("StartedAt") or "",
            "finished_at": state_obj.get("FinishedAt") or "",
        },
        "restart_policy": (host_cfg.get("RestartPolicy") or {}).get("Name") or "no",
        "entrypoint": config.get("Entrypoint") or [],
        "cmd": config.get("Cmd") or [],
        "workdir": config.get("WorkingDir") or "",
        "env": config.get("Env") or [],
        "mounts": mounts,
        "networks": nets,
    }


def list_images(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    out, _ = _run_docker_cli(
        cfg, uname, pw, ["image", "ls", "--no-trunc", "--format", "{{json .}}"]
    )
    images: list[dict[str, Any]] = []
    for row in _parse_json_lines(out):
        iid = str(row.get("ID") or "")
        short_id = iid.removeprefix("sha256:")[:12]
        repo = str(row.get("Repository") or "<none>")
        tag = str(row.get("Tag") or "<none>")
        dangling = repo == "<none>" or tag == "<none>"
        ref = f"{repo}:{tag}" if not dangling else short_id
        images.append(
            {
                "id": iid,
                "short_id": short_id,
                "repository": repo,
                "tag": tag,
                "ref": ref,
                "dangling": dangling,
                "size": str(row.get("Size") or ""),
                "created_since": str(row.get("CreatedSince") or ""),
                "created_at": str(row.get("CreatedAt") or ""),
            }
        )
    return {"images": images}


def pull_image(cfg: WorkerConfig, username: Any, image: Any) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    ref = validate_docker_image_ref(image)
    out, err = _run_docker_cli(cfg, uname, pw, ["pull", ref], timeout=300.0)
    log = "\n".join(filter(None, [out, err])).strip()
    return {"image": ref, "log": log}


def remove_image(
    cfg: WorkerConfig, username: Any, image: Any, *, force: bool = False
) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    ref = validate_docker_image_ref(image)
    args = ["image", "rm", *(["-f"] if force else []), "--", ref]
    out, _ = _run_docker_cli(cfg, uname, pw, args, timeout=60.0)
    return {"image": ref, "removed": True, "log": out}


def prune_images(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    out, _ = _run_docker_cli(cfg, uname, pw, ["image", "prune", "-f"], timeout=60.0)
    return {"pruned": True, "log": out}


def list_networks(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    out, _ = _run_docker_cli(
        cfg, uname, pw, ["network", "ls", "--no-trunc", "--format", "{{json .}}"]
    )
    rows = _parse_json_lines(out)
    inspect_by_id: dict[str, dict[str, Any]] = {}
    ids = [str(r.get("ID") or "") for r in rows if r.get("ID")]
    if ids:
        insp_out, _ = _run_docker_cli(
            cfg, uname, pw, ["network", "inspect", "--", *ids], timeout=20.0
        )
        parsed = json.loads(insp_out)
        if isinstance(parsed, list):
            for entry in parsed:
                if isinstance(entry, dict) and entry.get("Id"):
                    inspect_by_id[str(entry["Id"])] = entry

    networks: list[dict[str, Any]] = []
    for row in rows:
        nid = str(row.get("ID") or "")
        name = str(row.get("Name") or "")
        detail = inspect_by_id.get(nid) or {}
        ipam_cfgs = ((detail.get("IPAM") or {}).get("Config")) or []
        first_ipam = ipam_cfgs[0] if ipam_cfgs and isinstance(ipam_cfgs[0], dict) else {}
        attached_map = detail.get("Containers") or {}
        attached = []
        if isinstance(attached_map, dict):
            for cid, cinfo in attached_map.items():
                if not isinstance(cinfo, dict):
                    continue
                attached.append(
                    {
                        "id": str(cid),
                        "short_id": str(cid)[:12],
                        "name": str(cinfo.get("Name") or ""),
                        "ipv4": str(cinfo.get("IPv4Address") or ""),
                        "ipv6": str(cinfo.get("IPv6Address") or ""),
                    }
                )
        networks.append(
            {
                "id": nid,
                "short_id": nid[:12],
                "name": name,
                "driver": str(row.get("Driver") or ""),
                "scope": str(row.get("Scope") or "local"),
                "internal": bool(detail.get("Internal", row.get("Internal") == "true")),
                "ipv6": bool(detail.get("EnableIPv6", row.get("IPv6") == "true")),
                "subnet": str(first_ipam.get("Subnet") or ""),
                "gateway": str(first_ipam.get("Gateway") or ""),
                "containers": attached,
                "builtin": name in _BUILTIN_NETWORKS,
                "created_at": str(row.get("CreatedAt") or ""),
            }
        )
    return {"networks": networks}


def create_network(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, params.get("username"))
    name = validate_docker_name(params.get("name"), label="Network name")
    if name in _BUILTIN_NETWORKS:
        raise ValidationError(f"Network name '{name}' is reserved")
    driver = str(params.get("driver") or "bridge").strip().lower()
    if driver != "bridge":
        raise ValidationError("Only 'bridge' network driver is supported in rootless mode")
    subnet = validate_subnet_cidr(params.get("subnet"))
    gateway = validate_ip_addr(params.get("gateway"))
    if gateway and not subnet:
        raise ValidationError("Subnet is required when specifying a gateway")
    internal = bool(params.get("internal", False))
    ipv6 = bool(params.get("ipv6", False))

    args = ["network", "create", "--driver", driver]
    if internal:
        args.append("--internal")
    if ipv6:
        args.append("--ipv6")
    if subnet:
        args.extend(["--subnet", subnet])
    if gateway:
        args.extend(["--gateway", gateway])
    args.extend(["--", name])

    out, _ = _run_docker_cli(cfg, uname, pw, args, timeout=30.0)
    nid = out.splitlines()[-1].strip() if out else ""
    return {"id": nid, "short_id": nid[:12], "name": name}


def remove_network(cfg: WorkerConfig, username: Any, network: Any) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    net = validate_docker_identifier(network, label="Network")
    if net in _BUILTIN_NETWORKS:
        raise ValidationError("Built-in Docker networks cannot be deleted")
    _run_docker_cli(cfg, uname, pw, ["network", "rm", "--", net], timeout=30.0)
    return {"network": net, "removed": True}


def connect_network(
    cfg: WorkerConfig, username: Any, network: Any, container: Any, op: Any = "connect"
) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    net = validate_docker_identifier(network, label="Network")
    cid = validate_docker_identifier(container, label="Container")
    if op not in ("connect", "disconnect"):
        raise ValidationError("Network attachment op must be connect or disconnect")
    args = ["network", op, "--", net, cid]
    _run_docker_cli(cfg, uname, pw, args, timeout=30.0)
    return {"network": net, "container": cid, "op": op, "ok": True}


def prune_networks(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    out, _ = _run_docker_cli(cfg, uname, pw, ["network", "prune", "-f"], timeout=30.0)
    return {"pruned": True, "log": out}
