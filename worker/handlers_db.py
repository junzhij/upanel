"""Privileged host worker handlers for Rootless Docker-network native databases."""

from __future__ import annotations

import contextlib
import json
import os
import pwd
import secrets
import shutil
import tempfile
import time
from typing import Any, Iterator, Mapping

from shared.validators import (
    DB_DEFAULT_ADMIN_USERS,
    DB_DEFAULT_PORTS,
    RESERVED_DB_USERS,
    RESERVED_SYSTEM_DBS,
    ValidationError,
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
    validate_docker_identifier,
    validate_docker_image_ref,
    validate_docker_name,
    validate_port,
    validate_username,
)
from worker import handlers_docker
from worker.config import WorkerConfig, resolve_db_data_root, run_as_user_argv

_ANSI_RE = handlers_docker._ANSI_RE
_user_env = handlers_docker._user_env
_SENSITIVE_ENV_MARKERS = ("PASSWORD", "PWD", "SECRET", "TOKEN", "PASS")


def _require_user_daemon(cfg: WorkerConfig, username: Any) -> tuple[str, pwd.struct_passwd]:
    return handlers_docker._require_user_daemon(cfg, username)


def _run_docker_cli(
    cfg: WorkerConfig,
    uname: str,
    pw: pwd.struct_passwd,
    args: list[str],
    *,
    timeout: float = 30.0,
) -> tuple[str, str]:
    return handlers_docker._run_docker_cli(cfg, uname, pw, args, timeout=timeout)


def _ensure_safe_db_dir(
    cfg: WorkerConfig, username: str, pw: pwd.struct_passwd, data_subdir: str
) -> tuple[str, bool]:
    uname = validate_username(username, allow_reserved=True)
    if uname == "root":
        raise ValidationError("Username 'root' is forbidden")
    subdir = validate_db_data_subdir(data_subdir)
    root = resolve_db_data_root(cfg)

    parent_dir = os.path.dirname(root)
    if parent_dir and not os.path.exists(parent_dir):
        os.makedirs(parent_dir, mode=0o755, exist_ok=True)
    if os.path.islink(root):
        raise ValidationError(f"Refusing symlinked database root '{root}'")
    if not os.path.exists(root):
        os.mkdir(root, 0o711)
        os.chmod(root, 0o711)
        cfg.chown_fn(root, 0, 0)
    elif not os.path.isdir(root):
        raise ValidationError(f"Database root '{root}' is not a directory")

    real_root = os.path.realpath(root)

    user_dir = os.path.join(real_root, uname)
    if os.path.islink(user_dir):
        raise ValidationError(f"Refusing symlinked user database directory '{user_dir}'")
    if not os.path.exists(user_dir):
        os.mkdir(user_dir, 0o700)
        os.chmod(user_dir, 0o700)
        cfg.chown_fn(user_dir, pw.pw_uid, pw.pw_gid)
    elif not os.path.isdir(user_dir):
        raise ValidationError(f"User database path '{user_dir}' is not a directory")

    real_user_dir = os.path.realpath(user_dir)
    if real_user_dir == real_root or not real_user_dir.startswith(real_root + os.sep):
        raise ValidationError("User database directory escapes database root")

    inst_dir = os.path.join(real_user_dir, subdir)
    if os.path.islink(inst_dir):
        raise ValidationError(f"Refusing symlinked instance database directory '{inst_dir}'")
    newly_created = not os.path.exists(inst_dir)
    if newly_created:
        # Parent user_dir is 0o700 (user-isolated); inst_dir is 0o755 so non-root
        # DB processes (e.g., postgres uid 70/999 with PGDATA subdir) can traverse it.
        os.mkdir(inst_dir, 0o755)
        os.chmod(inst_dir, 0o755)
        cfg.chown_fn(inst_dir, pw.pw_uid, pw.pw_gid)
    elif not os.path.isdir(inst_dir):
        raise ValidationError(f"Instance database path '{inst_dir}' is not a directory")

    final_real = os.path.realpath(inst_dir)
    if final_real == real_user_dir or not final_real.startswith(real_user_dir + os.sep):
        raise ValidationError("Instance database directory escapes user directory")
    return final_real, newly_created


def _resolve_existing_safe_db_dir(
    cfg: WorkerConfig, username: str, data_subdir: str
) -> str | None:
    uname = validate_username(username, allow_reserved=True)
    if uname == "root":
        raise ValidationError("Username 'root' is forbidden")
    subdir = validate_db_data_subdir(data_subdir)
    root = resolve_db_data_root(cfg)

    if os.path.islink(root):
        raise ValidationError(f"Refusing symlinked database root '{root}'")
    if not os.path.exists(root):
        return None
    if not os.path.isdir(root):
        raise ValidationError(f"Database root '{root}' is not a directory")
    real_root = os.path.realpath(root)

    user_dir = os.path.join(real_root, uname)
    if os.path.islink(user_dir):
        raise ValidationError(f"Refusing symlinked user database directory '{user_dir}'")
    if not os.path.exists(user_dir):
        return None
    if not os.path.isdir(user_dir):
        raise ValidationError(f"User database path '{user_dir}' is not a directory")
    real_user_dir = os.path.realpath(user_dir)
    if real_user_dir == real_root or not real_user_dir.startswith(real_root + os.sep):
        raise ValidationError("User database directory escapes database root")

    inst_dir = os.path.join(real_user_dir, subdir)
    if os.path.islink(inst_dir):
        raise ValidationError(f"Refusing symlinked instance database directory '{inst_dir}'")
    if not os.path.exists(inst_dir):
        return None
    if not os.path.isdir(inst_dir):
        raise ValidationError(f"Instance database path '{inst_dir}' is not a directory")
    final_real = os.path.realpath(inst_dir)
    if final_real == real_user_dir or not final_real.startswith(real_user_dir + os.sep):
        raise ValidationError("Instance database directory escapes user directory")
    return final_real


@contextlib.contextmanager
def _temp_env_file(
    cfg: WorkerConfig, pw: pwd.struct_passwd, env_vars: Mapping[str, str]
) -> Iterator[str]:
    runtime_dir = f"/run/user/{pw.pw_uid}"
    use_dir = (
        runtime_dir
        if os.path.isdir(runtime_dir) and os.access(runtime_dir, os.W_OK)
        else None
    )
    fd, tmp_path = tempfile.mkstemp(
        prefix="upanel-db-", suffix=".env", dir=use_dir
    )
    try:
        lines: list[str] = []
        for k, v in env_vars.items():
            ks = str(k)
            vs = str(v)
            if any(ch in ks for ch in ("\x00", "\r", "\n", "=")):
                raise ValidationError(f"Invalid env key '{ks}'")
            if any(ch in vs for ch in ("\x00", "\r", "\n")):
                raise ValidationError(f"Invalid env value for '{ks}'")
            lines.append(f"{ks}={vs}\n")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.writelines(lines)
            fh.flush()
        os.chmod(tmp_path, 0o600)
        cfg.chown_fn(tmp_path, pw.pw_uid, pw.pw_gid)
        yield tmp_path
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def _pg_dollar_quote(secret: str) -> str:
    while True:
        tag = f"up_{secrets.token_hex(6)}"
        delim = f"${tag}$"
        if delim not in secret:
            return f"{delim}{secret}{delim}"


def _mysql_escape_str(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _check_network_and_hostname_uniqueness(
    cfg: WorkerConfig,
    uname: str,
    pw: pwd.struct_passwd,
    docker_network: str,
    hostname: str,
) -> None:
    proc = cfg.cmd_runner(
        run_as_user_argv(
            uname, ["docker", "network", "inspect", "--", docker_network], _user_env(pw)
        ),
        timeout=15.0,
    )
    out = _ANSI_RE.sub("", proc.stdout or "").strip()
    err = _ANSI_RE.sub("", proc.stderr or "").strip()
    if proc.returncode != 0:
        raise ValidationError(
            f"Docker 网络 '{docker_network}' 不存在或无法检查：{err or out or 'inspect failed'}"
        )
    try:
        nets = json.loads(out)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Failed to parse docker network inspect output: {exc}") from exc
    if not isinstance(nets, list) or not nets or not isinstance(nets[0], dict):
        raise ValidationError(f"Docker 网络 '{docker_network}' 不存在")

    net_obj = nets[0]
    net_name = str(net_obj.get("Name") or docker_network)
    driver = str(net_obj.get("Driver") or "").strip().lower()
    if net_name.lower() in {"bridge", "host", "none"} or driver != "bridge":
        raise ValidationError(
            "仅支持用户自定义的 bridge Docker 网络，不支持默认 bridge / host / none 网络"
        )

    attached = net_obj.get("Containers") or {}
    if not isinstance(attached, dict) or not attached:
        return

    cids = [str(cid) for cid in attached.keys() if str(cid).strip()]
    if not cids:
        return

    insp_proc = cfg.cmd_runner(
        run_as_user_argv(uname, ["docker", "inspect", "--", *cids], _user_env(pw)),
        timeout=15.0,
    )
    insp_out = _ANSI_RE.sub("", insp_proc.stdout or "").strip()
    insp_err = _ANSI_RE.sub("", insp_proc.stderr or "").strip()
    if not insp_out.startswith("["):
        if insp_proc.returncode != 0:
            raise RuntimeError(insp_err or "docker inspect failed")
        return

    try:
        containers = json.loads(insp_out)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Failed to parse docker inspect output: {exc}") from exc
    if not isinstance(containers, list):
        return

    target_host = hostname.strip().lower()
    for c in containers:
        if not isinstance(c, dict):
            continue
        short_id = str(c.get("Id") or "")[:12].lower()
        cfg_hostname = str(((c.get("Config") or {}).get("Hostname")) or "").strip().lower()
        c_name = str(c.get("Name") or "").lstrip("/").strip().lower()
        net_settings = (c.get("NetworkSettings") or {}).get("Networks") or {}
        net_info = (
            net_settings.get(docker_network)
            or net_settings.get(net_name)
            or {}
        )
        raw_aliases = net_info.get("Aliases") or []
        aliases = {
            str(a).strip().lower()
            for a in raw_aliases
            if isinstance(a, str)
            and str(a).strip()
            and str(a).strip().lower() != short_id
        }
        if target_host == cfg_hostname or target_host == c_name or target_host in aliases:
            raise ValidationError(
                f"Docker 网络 '{docker_network}' 中已存在主机名或别名 '{hostname}'"
            )


def _probe_db_ready(
    cfg: WorkerConfig,
    uname: str,
    pw: pwd.struct_passwd,
    container_name: str,
    engine: str,
    admin_user: str,
    admin_password: str,
) -> bool:
    if engine == "mysql":
        with _temp_env_file(cfg, pw, {"MYSQL_PWD": admin_password}) as env_path:
            proc = cfg.cmd_runner(
                run_as_user_argv(
                    uname,
                    [
                        "docker",
                        "exec",
                        "-i",
                        "--env-file",
                        env_path,
                        "--",
                        container_name,
                        "mysql",
                        "--protocol=TCP",
                        "-h",
                        "127.0.0.1",
                        "-u",
                        admin_user,
                        "-e",
                        "SELECT 1",
                    ],
                    _user_env(pw),
                ),
                timeout=10.0,
            )
            return proc.returncode == 0
    if engine == "postgres":
        proc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                [
                    "docker",
                    "exec",
                    "--",
                    container_name,
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-p",
                    "5432",
                    "-U",
                    admin_user,
                ],
                _user_env(pw),
            ),
            timeout=10.0,
        )
        return proc.returncode == 0
    # mongo
    js = (
        'const ok = db.getSiblingDB("admin").auth('
        "process.env.UPANEL_ROOT_USER, process.env.UPANEL_ROOT_PWD);\n"
        'if (!ok) { throw new Error("auth failed"); }\n'
        "print(JSON.stringify(db.adminCommand({ ping: 1 })));\n"
    )
    with _temp_env_file(
        cfg,
        pw,
        {"UPANEL_ROOT_USER": admin_user, "UPANEL_ROOT_PWD": admin_password},
    ) as env_path:
        proc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                [
                    "docker",
                    "exec",
                    "-i",
                    "--env-file",
                    env_path,
                    "--",
                    container_name,
                    "mongosh",
                    "--quiet",
                    "--norc",
                    "--file",
                    "/dev/stdin",
                ],
                _user_env(pw),
            ),
            timeout=10.0,
            input_text=js,
        )
        if proc.returncode != 0:
            return False
        out = _ANSI_RE.sub("", proc.stdout or "").strip()
        if not out:
            return True
        try:
            parsed = json.loads(out.splitlines()[-1])
            return bool(parsed.get("ok") == 1)
        except Exception:
            return True


def create_db_instance(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, params.get("username"))
    engine = validate_db_engine(params.get("engine"))
    tag = validate_db_tag(params.get("tag"), engine=engine)
    expected_image = build_db_image_ref(engine, tag)
    raw_image = params.get("image")
    if raw_image is not None and str(raw_image).strip():
        image = validate_docker_image_ref(raw_image)
        if image != expected_image:
            raise ValidationError(
                f"Image '{image}' does not match engine/tag '{expected_image}'"
            )
    else:
        image = expected_image

    docker_network = validate_db_network(params.get("docker_network"))
    hostname = validate_db_hostname(params.get("hostname"))
    container_name = validate_docker_name(
        params.get("container_name"), label="Container name", required=True
    )
    data_subdir = validate_db_data_subdir(params.get("data_subdir"))
    admin_user = validate_db_username(
        params.get("admin_user") or DB_DEFAULT_ADMIN_USERS[engine],
        engine=engine,
        allow_admin=True,
    )
    admin_password = validate_db_password(params.get("admin_password"))
    initial_db = validate_db_name(
        params.get("initial_db"),
        engine=engine,
        allow_reserved=False,
        allow_wildcard=False,
        required=False,
    )
    host_port_raw = params.get("host_port")
    host_port = (
        validate_port(host_port_raw, low=1024, high=65535)
        if host_port_raw is not None
        else None
    )
    bind_ip = str(params.get("bind_ip") or "127.0.0.1").strip()
    if bind_ip != "127.0.0.1":
        raise ValidationError("bind_ip must be 127.0.0.1")
    restart_policy = validate_db_restart_policy(params.get("restart_policy"))

    _check_network_and_hostname_uniqueness(cfg, uname, pw, docker_network, hostname)

    logs: list[str] = []
    # Pre-pull image if missing locally
    img_proc = cfg.cmd_runner(
        run_as_user_argv(
            uname, ["docker", "image", "inspect", "--", image], _user_env(pw)
        ),
        timeout=10.0,
    )
    if img_proc.returncode != 0:
        pull_out, pull_err = _run_docker_cli(
            cfg, uname, pw, ["pull", image], timeout=180.0
        )
        if pull_out or pull_err:
            logs.append("\n".join(filter(None, [pull_out, pull_err])).strip())

    real_instance_dir, newly_created = _ensure_safe_db_dir(cfg, uname, pw, data_subdir)
    container_port = DB_DEFAULT_PORTS[engine]

    if engine == "mysql":
        container_data_dir = "/var/lib/mysql"
        env_vars: dict[str, str] = {"MYSQL_ROOT_PASSWORD": admin_password}
        if admin_user != "root":
            env_vars["MYSQL_USER"] = admin_user
            env_vars["MYSQL_PASSWORD"] = admin_password
        if initial_db:
            env_vars["MYSQL_DATABASE"] = initial_db
    elif engine == "mongo":
        container_data_dir = "/data/db"
        env_vars = {
            "MONGO_INITDB_ROOT_USERNAME": admin_user,
            "MONGO_INITDB_ROOT_PASSWORD": admin_password,
        }
        if initial_db:
            env_vars["MONGO_INITDB_DATABASE"] = initial_db
    else:
        container_data_dir = "/var/lib/postgresql/data"
        env_vars = {
            "POSTGRES_USER": admin_user,
            "POSTGRES_PASSWORD": admin_password,
            "PGDATA": "/var/lib/postgresql/data/pgdata",
        }
        if initial_db:
            env_vars["POSTGRES_DB"] = initial_db

    cid = ""
    network_ip = ""
    ready = False
    status = "starting"

    try:
        with _temp_env_file(cfg, pw, env_vars) as env_path:
            run_args = [
                "run",
                "-d",
                "--name",
                container_name,
                "--hostname",
                hostname,
                "--network",
                docker_network,
                "--network-alias",
                hostname,
                "--restart",
                restart_policy,
                "--label",
                "upanel.managed=true",
                "--label",
                f"upanel.db.engine={engine}",
                "--label",
                f"upanel.db.hostname={hostname}",
            ]
            if host_port is not None:
                run_args.extend(
                    ["-p", f"127.0.0.1:{host_port}:{container_port}/tcp"]
                )
            run_args.extend(
                [
                    "-v",
                    f"{real_instance_dir}:{container_data_dir}",
                    "--env-file",
                    env_path,
                    image,
                ]
            )
            run_out, run_err = _run_docker_cli(
                cfg, uname, pw, run_args, timeout=45.0
            )
            if run_out or run_err:
                logs.append("\n".join(filter(None, [run_err, run_out])).strip())
            out_lines = [ln.strip() for ln in run_out.splitlines() if ln.strip()]
            cid = out_lines[-1] if out_lines else container_name

        # Poll container state and database readiness (<= 45s)
        deadline = time.monotonic() + 45.0
        while True:
            insp_proc = cfg.cmd_runner(
                run_as_user_argv(
                    uname, ["docker", "inspect", "--", container_name], _user_env(pw)
                ),
                timeout=10.0,
            )
            if insp_proc.returncode == 0 and (insp_proc.stdout or "").strip():
                try:
                    arr = json.loads(_ANSI_RE.sub("", insp_proc.stdout))
                except json.JSONDecodeError:
                    arr = []
                if isinstance(arr, list) and arr and isinstance(arr[0], dict):
                    obj = arr[0]
                    cid = str(obj.get("Id") or cid)
                    state_obj = obj.get("State") or {}
                    running = state_obj.get("Running")
                    if running is False:
                        raise RuntimeError(
                            f"容器启动后退出 (status={state_obj.get('Status')}, "
                            f"exit_code={state_obj.get('ExitCode')})"
                        )
                    nets = (obj.get("NetworkSettings") or {}).get("Networks") or {}
                    network_ip = str(
                        (nets.get(docker_network) or {}).get("IPAddress") or ""
                    )
                    if running is True:
                        if _probe_db_ready(
                            cfg,
                            uname,
                            pw,
                            container_name,
                            engine,
                            admin_user,
                            admin_password,
                        ):
                            ready = True
                            status = "running"
                            break
            if time.monotonic() >= deadline:
                status = "starting"
                ready = False
                break
            time.sleep(1.0)
    except Exception as exc:
        tail_log = ""
        try:
            log_proc = cfg.cmd_runner(
                run_as_user_argv(
                    uname,
                    ["docker", "logs", "--tail", "60", "--", container_name],
                    _user_env(pw),
                ),
                timeout=10.0,
            )
            tail_log = _ANSI_RE.sub(
                "",
                "\n".join(filter(None, [log_proc.stdout, log_proc.stderr])),
            ).strip()
        except Exception:
            tail_log = ""
        try:
            cfg.cmd_runner(
                run_as_user_argv(
                    uname,
                    ["docker", "rm", "-f", "-v", "--", container_name],
                    _user_env(pw),
                ),
                timeout=15.0,
            )
        except Exception:
            pass
        if newly_created and os.path.exists(real_instance_dir) and not os.path.islink(real_instance_dir):
            shutil.rmtree(real_instance_dir, ignore_errors=True)
        detail = str(exc)
        if tail_log:
            detail = f"{detail}\n{tail_log}"
        raise RuntimeError(detail) from exc

    return {
        "container_id": cid,
        "container_name": container_name,
        "data_path": real_instance_dir,
        "status": status,
        "ready": ready,
        "network_ip": network_ip,
        "log": "\n".join(filter(None, logs)).strip(),
    }


def _map_container_status(state_obj: dict[str, Any]) -> str:
    raw = str(state_obj.get("Status") or "").strip().lower()
    running = bool(state_obj.get("Running"))
    if raw == "running" or (running and raw not in ("restarting", "paused")):
        return "running"
    if raw == "restarting":
        return "starting"
    if raw in ("created", "paused"):
        return "stopped"
    if raw == "exited":
        return "exited"
    if raw == "dead":
        return "error"
    return "running" if running else "stopped"


def status_batch_db_instances(
    cfg: WorkerConfig, username: Any, containers: Any
) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    if containers is None:
        return {"statuses": {}}
    if not isinstance(containers, list):
        raise ValidationError("containers must be a list")

    valid_cids: list[str] = []
    seen: set[str] = set()
    for item in containers:
        if item is None or (isinstance(item, str) and not item.strip()):
            continue
        cid = validate_docker_identifier(item, label="Container")
        if cid not in seen:
            seen.add(cid)
            valid_cids.append(cid)

    if not valid_cids:
        return {"statuses": {}}

    proc = cfg.cmd_runner(
        run_as_user_argv(
            uname, ["docker", "inspect", "--", *valid_cids], _user_env(pw)
        ),
        timeout=15.0,
    )
    out = _ANSI_RE.sub("", proc.stdout or "").strip()
    err = _ANSI_RE.sub("", proc.stderr or "").strip()

    entries: list[dict[str, Any]] = []
    if out.startswith("["):
        try:
            parsed = json.loads(out)
            if isinstance(parsed, list):
                entries = [e for e in parsed if isinstance(e, dict)]
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Failed to parse docker inspect output: {exc}") from exc
    elif proc.returncode != 0:
        low_err = err.lower()
        if "no such object" not in low_err and "no such container" not in low_err:
            raise RuntimeError(err or f"docker inspect failed (exit {proc.returncode})")

    by_key: dict[str, dict[str, Any]] = {}
    all_parsed: list[tuple[str, str, dict[str, Any]]] = []
    for obj in entries:
        full_id = str(obj.get("Id") or "")
        cname = str(obj.get("Name") or "").lstrip("/")
        state_obj = obj.get("State") or {}
        nets_raw = (obj.get("NetworkSettings") or {}).get("Networks") or {}
        net_ips: dict[str, str] = {}
        first_ip = ""
        if isinstance(nets_raw, dict):
            for nname, ninfo in nets_raw.items():
                if isinstance(ninfo, dict):
                    ip = str(ninfo.get("IPAddress") or "")
                    net_ips[str(nname)] = ip
                    if ip and not first_ip:
                        first_ip = ip
        info = {
            "status": _map_container_status(state_obj),
            "raw_status": str(state_obj.get("Status") or "").lower(),
            "running": bool(state_obj.get("Running")),
            "container_id": full_id,
            "name": cname,
            "networks": net_ips,
            "network_ip": first_ip,
        }
        if cname:
            by_key[cname] = info
        if full_id:
            by_key[full_id] = info
            by_key[full_id[:12]] = info
        all_parsed.append((full_id, cname, info))

    statuses: dict[str, dict[str, Any]] = {}
    for cid in valid_cids:
        matched = by_key.get(cid)
        if matched is None:
            for fid, _, info in all_parsed:
                if fid and fid.startswith(cid):
                    matched = info
                    break
        if matched is not None:
            statuses[cid] = dict(matched)
        else:
            statuses[cid] = {
                "status": "missing",
                "raw_status": "missing",
                "running": False,
                "container_id": "",
                "name": "",
                "networks": {},
                "network_ip": "",
            }
    return {"statuses": statuses}


def action_db_instance(
    cfg: WorkerConfig, username: Any, container: Any, op: Any
) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    cid = validate_docker_identifier(container, label="Container")
    action = validate_db_instance_op(op)
    _run_docker_cli(cfg, uname, pw, [action, "--", cid], timeout=45.0)
    batch = status_batch_db_instances(cfg, uname, [cid])
    state_info = batch["statuses"].get(cid) or {}
    return {"container": cid, "action": action, "ok": True, **state_info}


def delete_db_instance(
    cfg: WorkerConfig,
    username: Any,
    container: Any,
    data_subdir: Any,
    *,
    delete_data: bool = False,
) -> dict[str, Any]:
    uname, pw = _require_user_daemon(cfg, username)
    cid = validate_docker_identifier(container, label="Container")
    subdir = validate_db_data_subdir(data_subdir)

    proc = cfg.cmd_runner(
        run_as_user_argv(uname, ["docker", "rm", "-f", "-v", "--", cid], _user_env(pw)),
        timeout=30.0,
    )
    if proc.returncode != 0:
        err = _ANSI_RE.sub("", (proc.stderr or proc.stdout or "")).strip()
        if "no such container" not in err.lower() and "no such object" not in err.lower():
            raise RuntimeError(err or f"docker rm failed (exit {proc.returncode})")

    data_deleted = False
    deleted_path = ""
    if delete_data:
        real_dir = _resolve_existing_safe_db_dir(cfg, uname, subdir)
        if real_dir is not None and os.path.exists(real_dir):
            shutil.rmtree(real_dir)
            data_deleted = True
            deleted_path = real_dir

    return {
        "container": cid,
        "deleted": True,
        "data_deleted": data_deleted,
        "data_path": deleted_path,
    }


def logs_db_instance(
    cfg: WorkerConfig, username: Any, container: Any, *, tail: Any = 200
) -> dict[str, Any]:
    return handlers_docker.container_logs(cfg, username, container, tail=tail)


def _is_sensitive_env_key(key: str) -> bool:
    up = key.upper()
    return any(marker in up for marker in _SENSITIVE_ENV_MARKERS)


def inspect_db_instance(
    cfg: WorkerConfig, username: Any, container: Any
) -> dict[str, Any]:
    info = handlers_docker.container_inspect(cfg, username, container)
    raw_env = info.get("env")
    if isinstance(raw_env, list):
        scrubbed: list[str] = []
        for entry in raw_env:
            if isinstance(entry, str) and "=" in entry:
                k, _ = entry.split("=", 1)
                if _is_sensitive_env_key(k):
                    scrubbed.append(f"{k}=***")
                else:
                    scrubbed.append(entry)
            else:
                scrubbed.append(str(entry))
        info["env"] = scrubbed
    return info


def cleanup_user_db_data(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if uname in cfg.protected_users or uname == "root":
        raise ValidationError(f"Refusing to cleanup protected user '{uname}'")

    root = resolve_db_data_root(cfg)
    if os.path.islink(root):
        raise ValidationError(f"Refusing symlinked database root '{root}'")
    if not os.path.exists(root):
        return {"username": uname, "removed": False, "path": ""}
    if not os.path.isdir(root):
        raise ValidationError(f"Database root '{root}' is not a directory")

    real_root = os.path.realpath(root)
    user_dir = os.path.join(real_root, uname)
    if os.path.islink(user_dir):
        raise ValidationError(f"Refusing symlinked user database directory '{user_dir}'")
    if not os.path.exists(user_dir):
        return {"username": uname, "removed": False, "path": user_dir}
    if not os.path.isdir(user_dir):
        raise ValidationError(f"User database path '{user_dir}' is not a directory")

    real_user_dir = os.path.realpath(user_dir)
    if real_user_dir == real_root or not real_user_dir.startswith(real_root + os.sep):
        raise ValidationError("User database directory escapes database root")

    shutil.rmtree(real_user_dir)
    return {"username": uname, "removed": True, "path": real_user_dir}


# ---------------------------------------------------------------------------
# In-database fine-grained CLI management (MySQL, PostgreSQL, MongoDB)
# ---------------------------------------------------------------------------


def _run_exec_with_env(
    cfg: WorkerConfig,
    uname: str,
    pw: pwd.struct_passwd,
    cid: str,
    env_vars: Mapping[str, str],
    cmd: list[str],
    *,
    input_text: str | None = None,
    timeout: float = 30.0,
) -> str:
    with _temp_env_file(cfg, pw, env_vars) as env_path:
        proc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                ["docker", "exec", "-i", "--env-file", env_path, "--", cid, *cmd],
                _user_env(pw),
            ),
            timeout=timeout,
            input_text=input_text,
        )
    out = _ANSI_RE.sub("", proc.stdout or "")
    err = _ANSI_RE.sub("", proc.stderr or "").strip()
    if proc.returncode != 0:
        raise RuntimeError(err or out.strip() or f"Command failed (exit {proc.returncode})")
    return out


def _mysql_exec(
    cfg: WorkerConfig,
    uname: str,
    pw: pwd.struct_passwd,
    cid: str,
    admin_user: str,
    admin_password: str,
    sql: str,
) -> str:
    return _run_exec_with_env(
        cfg,
        uname,
        pw,
        cid,
        {"MYSQL_PWD": admin_password},
        [
            "mysql",
            "--protocol=TCP",
            "-h",
            "127.0.0.1",
            "-u",
            admin_user,
            "--default-character-set=utf8mb4",
            "--batch",
            "--raw",
            "--skip-column-names",
        ],
        input_text=sql,
    )


def _pg_exec(
    cfg: WorkerConfig,
    uname: str,
    pw: pwd.struct_passwd,
    cid: str,
    admin_user: str,
    admin_password: str,
    target_db: str,
    sql: str,
) -> str:
    return _run_exec_with_env(
        cfg,
        uname,
        pw,
        cid,
        {"PGPASSWORD": admin_password},
        [
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            admin_user,
            "-d",
            target_db,
            "-v",
            "ON_ERROR_STOP=1",
            "-AtF",
            "\t",
        ],
        input_text=sql,
    )


def _mongo_exec(
    cfg: WorkerConfig,
    uname: str,
    pw: pwd.struct_passwd,
    cid: str,
    admin_user: str,
    admin_password: str,
    param_obj: dict[str, Any],
    js_body: str,
    *,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    env_vars: dict[str, str] = {
        "UPANEL_ROOT_USER": admin_user,
        "UPANEL_ROOT_PWD": admin_password,
        "UPANEL_PARAM_JSON": json.dumps(param_obj, ensure_ascii=False),
    }
    if extra_env:
        env_vars.update(extra_env)

    script = (
        'const p = JSON.parse(process.env.UPANEL_PARAM_JSON || "{}");\n'
        "const authOk = db.getSiblingDB(\"admin\").auth(process.env.UPANEL_ROOT_USER, process.env.UPANEL_ROOT_PWD);\n"
        'if (!authOk) { throw new Error("MongoDB authentication failed"); }\n'
        f"{js_body}\n"
    )
    out = _run_exec_with_env(
        cfg,
        uname,
        pw,
        cid,
        env_vars,
        ["mongosh", "--quiet", "--norc", "--file", "/dev/stdin"],
        input_text=script,
    )
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if not lines:
        return {}
    for ln in reversed(lines):
        if ln.startswith("{") or ln.startswith("["):
            parsed = json.loads(ln)
            if isinstance(parsed, dict):
                return parsed
            return {"data": parsed}
    raise RuntimeError(f"Unexpected mongosh output: {lines[-1]}")


def _common_db_ctx(
    cfg: WorkerConfig, params: dict[str, Any]
) -> tuple[str, pwd.struct_passwd, str, str, str, str]:
    uname, pw = _require_user_daemon(cfg, params.get("username"))
    cid = validate_docker_identifier(params.get("container"), label="Container")
    engine = validate_db_engine(params.get("engine"))
    admin_user = validate_db_username(
        params.get("admin_user") or DB_DEFAULT_ADMIN_USERS[engine],
        engine=engine,
        allow_admin=True,
    )
    admin_password = validate_db_password(params.get("admin_password"))
    return uname, pw, cid, engine, admin_user, admin_password


def _mysql_priv_tokens(privileges: list[str]) -> list[str]:
    if len(privileges) == 1:
        prof = privileges[0].lower()
        if prof == "read":
            return ["SELECT"]
        if prof == "read_write":
            return ["SELECT", "INSERT", "UPDATE", "DELETE", "EXECUTE"]
        if prof in ("admin", "all"):
            return ["ALL PRIVILEGES"]
    return privileges


def _mongo_roles_for_privs(privileges: list[str], database: str) -> list[dict[str, str]]:
    if not database:
        return []
    if len(privileges) == 1 and privileges[0].lower() in ("read", "read_write", "admin", "all"):
        prof = privileges[0].lower()
        if database == "*":
            if prof == "read":
                return [{"role": "readAnyDatabase", "db": "admin"}]
            if prof == "read_write":
                return [{"role": "readWriteAnyDatabase", "db": "admin"}]
            return [{"role": "root", "db": "admin"}]
        if prof == "read":
            return [{"role": "read", "db": database}]
        if prof == "read_write":
            return [{"role": "readWrite", "db": database}]
        return [{"role": "dbOwner", "db": database}]

    any_db_roles = {
        "readAnyDatabase",
        "readWriteAnyDatabase",
        "userAdminAnyDatabase",
        "dbAdminAnyDatabase",
        "root",
    }
    roles: list[dict[str, str]] = []
    for r in privileges:
        target_db = "admin" if (database == "*" or r in any_db_roles) else database
        roles.append({"role": r, "db": target_db})
    return roles


def list_databases(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw, cid, engine, admin_user, admin_password = _common_db_ctx(cfg, params)

    if engine == "mysql":
        sql = (
            "SELECT SCHEMA_NAME, DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME "
            "FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME;\n"
        )
        out = _mysql_exec(cfg, uname, pw, cid, admin_user, admin_password, sql)
        dbs: list[dict[str, Any]] = []
        for line in out.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            name = parts[0].strip()
            charset = parts[1].strip() if len(parts) > 1 else ""
            collation = parts[2].strip() if len(parts) > 2 else ""
            dbs.append(
                {
                    "name": name,
                    "charset": charset,
                    "collation": collation,
                    "owner": "",
                    "size_bytes": None,
                    "system": name.lower() in RESERVED_SYSTEM_DBS["mysql"],
                }
            )
        return {"databases": dbs}

    if engine == "postgres":
        sql = (
            "SELECT d.datname, pg_get_userbyid(d.datdba), "
            "pg_encoding_to_char(d.encoding), pg_database_size(d.datname) "
            "FROM pg_database d WHERE NOT d.datistemplate ORDER BY d.datname;\n"
        )
        out = _pg_exec(cfg, uname, pw, cid, admin_user, admin_password, "postgres", sql)
        dbs = []
        for line in out.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            name = parts[0].strip()
            owner = parts[1].strip() if len(parts) > 1 else ""
            encoding = parts[2].strip() if len(parts) > 2 else ""
            size_raw = parts[3].strip() if len(parts) > 3 else ""
            size_bytes = int(size_raw) if size_raw.isdigit() else None
            dbs.append(
                {
                    "name": name,
                    "charset": encoding,
                    "collation": "",
                    "owner": owner,
                    "size_bytes": size_bytes,
                    "system": name.lower() in RESERVED_SYSTEM_DBS["postgres"],
                }
            )
        return {"databases": dbs}

    # mongo
    js = (
        "const res = db.adminCommand({ listDatabases: 1 });\n"
        "const databases = (res.databases || []).map(d => ({\n"
        "  name: d.name,\n"
        '  size_bytes: typeof d.sizeOnDisk === "number" ? d.sizeOnDisk : null\n'
        "}));\n"
        "print(JSON.stringify(databases));"
    )
    res = _mongo_exec(cfg, uname, pw, cid, admin_user, admin_password, {}, js)
    raw_dbs = res.get("data") if isinstance(res.get("data"), list) else (res.get("databases") or [])
    dbs = []
    for item in raw_dbs:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        size_val = item.get("size_bytes")
        if size_val is None:
            size_val = item.get("sizeOnDisk")
        dbs.append(
            {
                "name": name,
                "charset": "",
                "collation": "",
                "owner": "",
                "size_bytes": size_val,
                "system": name.lower() in RESERVED_SYSTEM_DBS["mongo"],
            }
        )
    return {"databases": dbs}


def create_database(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw, cid, engine, admin_user, admin_password = _common_db_ctx(cfg, params)
    database = validate_db_name(
        params.get("database"),
        engine=engine,
        allow_reserved=False,
        allow_wildcard=False,
        required=True,
    )

    if engine == "mysql":
        charset = validate_db_charset(params.get("charset"), default="utf8mb4")
        collation = validate_db_collation(
            params.get("collation"), default="utf8mb4_unicode_ci"
        )
        sql = f"CREATE DATABASE `{database}` CHARACTER SET {charset} COLLATE {collation};\n"
        _mysql_exec(cfg, uname, pw, cid, admin_user, admin_password, sql)
        return {"ok": True, "database": database}

    if engine == "postgres":
        sql = (
            f'CREATE DATABASE "{database}" ENCODING \'UTF8\';\n'
            f'REVOKE ALL ON DATABASE "{database}" FROM PUBLIC;\n'
        )
        _pg_exec(cfg, uname, pw, cid, admin_user, admin_password, "postgres", sql)
        return {"ok": True, "database": database}

    js = (
        'db.getSiblingDB(p.database).createCollection("_upanel_init");\n'
        "print(JSON.stringify({ ok: true, database: p.database }));"
    )
    _mongo_exec(
        cfg, uname, pw, cid, admin_user, admin_password, {"database": database}, js
    )
    return {"ok": True, "database": database}


def delete_database(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw, cid, engine, admin_user, admin_password = _common_db_ctx(cfg, params)
    database = validate_db_name(
        params.get("database"),
        engine=engine,
        allow_reserved=False,
        allow_wildcard=False,
        required=True,
    )

    if engine == "mysql":
        _mysql_exec(
            cfg, uname, pw, cid, admin_user, admin_password, f"DROP DATABASE `{database}`;\n"
        )
        return {"deleted": True, "database": database}

    if engine == "postgres":
        sql = (
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            f"WHERE datname = '{database}' AND pid <> pg_backend_pid();\n"
            f'DROP DATABASE "{database}";\n'
        )
        _pg_exec(cfg, uname, pw, cid, admin_user, admin_password, "postgres", sql)
        return {"deleted": True, "database": database}

    js = (
        "const r = db.getSiblingDB(p.database).dropDatabase();\n"
        "print(JSON.stringify({ deleted: true, database: p.database, res: r }));"
    )
    _mongo_exec(
        cfg, uname, pw, cid, admin_user, admin_password, {"database": database}, js
    )
    return {"deleted": True, "database": database}


def list_users(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw, cid, engine, admin_user, admin_password = _common_db_ctx(cfg, params)

    if engine == "mysql":
        users_sql = "SELECT User, Host, plugin FROM mysql.user ORDER BY User, Host;\n"
        grants_sql = (
            "SELECT User, Host, Db, CONCAT_WS(',', "
            "IF(Select_priv='Y','SELECT',NULL), "
            "IF(Insert_priv='Y','INSERT',NULL), "
            "IF(Update_priv='Y','UPDATE',NULL), "
            "IF(Delete_priv='Y','DELETE',NULL), "
            "IF(Create_priv='Y','CREATE',NULL), "
            "IF(Drop_priv='Y','DROP',NULL), "
            "IF(References_priv='Y','REFERENCES',NULL), "
            "IF(Index_priv='Y','INDEX',NULL), "
            "IF(Alter_priv='Y','ALTER',NULL), "
            "IF(Create_tmp_table_priv='Y','CREATE TEMPORARY TABLES',NULL), "
            "IF(Lock_tables_priv='Y','LOCK TABLES',NULL), "
            "IF(Create_view_priv='Y','CREATE VIEW',NULL), "
            "IF(Show_view_priv='Y','SHOW VIEW',NULL), "
            "IF(Create_routine_priv='Y','CREATE ROUTINE',NULL), "
            "IF(Alter_routine_priv='Y','ALTER ROUTINE',NULL), "
            "IF(Execute_priv='Y','EXECUTE',NULL), "
            "IF(Trigger_priv='Y','TRIGGER',NULL)"
            ") AS privs FROM mysql.db ORDER BY User, Host, Db;\n"
        )
        users_out = _mysql_exec(cfg, uname, pw, cid, admin_user, admin_password, users_sql)
        grants_out = _mysql_exec(cfg, uname, pw, cid, admin_user, admin_password, grants_sql)
        users_raw: list[tuple[str, str, str]] = []
        grants_map: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for line in users_out.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            u = parts[0].strip()
            h = parts[1].strip() if len(parts) > 1 else "%"
            plugin = parts[2].strip() if len(parts) > 2 else ""
            users_raw.append((u, h, plugin))
        for line in grants_out.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            u = parts[0].strip()
            h = parts[1].strip() if len(parts) > 1 else "%"
            db = parts[2].strip() if len(parts) > 2 else ""
            privs_str = parts[3].strip() if len(parts) > 3 else ""
            privs = [p.strip() for p in privs_str.split(",") if p.strip()]
            grants_map.setdefault((u, h), []).append(
                {"database": db, "privileges": privs}
            )
        users = [
            {
                "user": u,
                "host": h,
                "auth_db": "",
                "plugin": plugin,
                "roles": [],
                "grants": grants_map.get((u, h), []),
                "system": u.lower() in RESERVED_DB_USERS["mysql"],
            }
            for u, h, plugin in users_raw
        ]
        return {"users": users}

    if engine == "postgres":
        roles_sql = (
            "SELECT rolname, rolsuper::text, rolcreatedb::text, "
            "rolcreaterole::text, rolcanlogin::text "
            "FROM pg_roles ORDER BY rolname;\n"
        )
        acl_sql = (
            "SELECT d.datname, r.rolname, "
            "string_agg(a.privilege_type, ',' ORDER BY a.privilege_type) "
            "FROM pg_database d "
            "CROSS JOIN LATERAL aclexplode(d.datacl) a "
            "JOIN pg_roles r ON r.oid = a.grantee "
            "WHERE NOT d.datistemplate AND a.grantee <> 0 "
            "GROUP BY d.datname, r.rolname "
            "ORDER BY r.rolname, d.datname;\n"
        )
        roles_out = _pg_exec(cfg, uname, pw, cid, admin_user, admin_password, "postgres", roles_sql)
        acl_out = _pg_exec(cfg, uname, pw, cid, admin_user, admin_password, "postgres", acl_sql)
        pg_users_raw: list[tuple[str, bool, bool, bool, bool]] = []
        pg_grants_map: dict[str, list[dict[str, Any]]] = {}
        for line in roles_out.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            rname = parts[0].strip()
            is_super = (parts[1].strip().lower() in ("t", "true", "1")) if len(parts) > 1 else False
            is_cdb = (parts[2].strip().lower() in ("t", "true", "1")) if len(parts) > 2 else False
            is_crole = (parts[3].strip().lower() in ("t", "true", "1")) if len(parts) > 3 else False
            can_login = (parts[4].strip().lower() in ("t", "true", "1")) if len(parts) > 4 else False
            pg_users_raw.append((rname, is_super, is_cdb, is_crole, can_login))
        for line in acl_out.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            dbname = parts[0].strip()
            rname = parts[1].strip() if len(parts) > 1 else ""
            privs_str = parts[2].strip() if len(parts) > 2 else ""
            privs = [p.strip() for p in privs_str.split(",") if p.strip()]
            pg_grants_map.setdefault(rname, []).append(
                {"database": dbname, "privileges": privs}
            )
        users = [
            {
                "user": rname,
                "host": "",
                "auth_db": "",
                "roles": [],
                "superuser": is_super,
                "createdb": is_cdb,
                "createrole": is_crole,
                "canlogin": can_login,
                "grants": pg_grants_map.get(rname, []),
                "system": (
                    rname.lower() in RESERVED_DB_USERS["postgres"]
                    or rname.lower().startswith("pg_")
                ),
            }
            for rname, is_super, is_cdb, is_crole, can_login in pg_users_raw
        ]
        return {"users": users}

    # mongo
    js = (
        "const dbsRes = db.adminCommand({ listDatabases: 1 });\n"
        'const names = new Set(["admin"]);\n'
        "for (const d of (dbsRes.databases || [])) { names.add(d.name); }\n"
        "const users = [];\n"
        "for (const dname of Array.from(names).sort()) {\n"
        "  const ulist = db.getSiblingDB(dname).getUsers() || [];\n"
        "  for (const u of ulist) {\n"
        "    users.push({\n"
        "      user: u.user,\n"
        "      auth_db: u.db || dname,\n"
        "      roles: (u.roles || []).map(r => ({ role: r.role, db: r.db }))\n"
        "    });\n"
        "  }\n"
        "}\n"
        "print(JSON.stringify(users));"
    )
    res = _mongo_exec(cfg, uname, pw, cid, admin_user, admin_password, {}, js)
    raw_users = res.get("data") if isinstance(res.get("data"), list) else (res.get("users") or [])
    users = []
    for item in raw_users:
        if not isinstance(item, dict):
            continue
        u = str(item.get("user") or "")
        adb = str(item.get("auth_db") or item.get("db") or "admin")
        roles = item.get("roles") or []
        users.append(
            {
                "user": u,
                "host": "",
                "auth_db": adb,
                "roles": roles,
                "grants": [],
                "system": (u == "root" and adb == "admin"),
            }
        )
    return {"users": users}


def create_user(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw, cid, engine, admin_user, admin_password = _common_db_ctx(cfg, params)
    db_password = validate_db_password(params.get("db_password"))

    if engine == "mysql":
        db_user = validate_db_username(
            params.get("db_user"), engine="mysql", allow_admin=False
        )
        host = validate_db_mysql_host(params.get("host"))
        database = validate_db_name(
            params.get("database"),
            engine="mysql",
            allow_reserved=False,
            allow_wildcard=True,
            required=False,
        )
        statements = [
            f"CREATE USER '{db_user}'@'{host}' IDENTIFIED BY '{_mysql_escape_str(db_password)}';"
        ]
        if database:
            privileges = validate_db_privileges(
                params.get("privileges") or "read_write", engine="mysql"
            )
            priv_sql = ", ".join(_mysql_priv_tokens(privileges))
            target = "*.*" if database == "*" else f"`{database}`.*"
            statements.append(f"GRANT {priv_sql} ON {target} TO '{db_user}'@'{host}';")
        statements.append("FLUSH PRIVILEGES;")
        _mysql_exec(
            cfg, uname, pw, cid, admin_user, admin_password, "\n".join(statements) + "\n"
        )
        return {"ok": True, "db_user": db_user, "host": host}

    if engine == "postgres":
        db_user = validate_db_username(
            params.get("db_user"), engine="postgres", allow_admin=False
        )
        database = validate_db_name(
            params.get("database"),
            engine="postgres",
            allow_reserved=False,
            allow_wildcard=True,
            required=False,
        )
        sql = f'CREATE ROLE "{db_user}" WITH LOGIN PASSWORD {_pg_dollar_quote(db_password)};\n'
        _pg_exec(cfg, uname, pw, cid, admin_user, admin_password, "postgres", sql)
        if database:
            grant_user(
                cfg,
                {
                    **params,
                    "db_user": db_user,
                    "database": database,
                    "privileges": params.get("privileges") or "read_write",
                    "op": "grant",
                },
            )
        return {"ok": True, "db_user": db_user}

    # mongo
    auth_db = validate_db_name(
        params.get("auth_db") or "admin",
        engine="mongo",
        allow_reserved=True,
        allow_wildcard=False,
        required=True,
    )
    db_user = validate_db_username(
        params.get("db_user"), engine="mongo", allow_admin=(auth_db != "admin")
    )
    database = validate_db_name(
        params.get("database"),
        engine="mongo",
        allow_reserved=False,
        allow_wildcard=True,
        required=False,
    )
    roles: list[dict[str, str]] = []
    if database:
        privileges = validate_db_privileges(
            params.get("privileges") or "read_write", engine="mongo"
        )
        roles = _mongo_roles_for_privs(privileges, database)

    js = (
        "db.getSiblingDB(p.auth_db).createUser({\n"
        "  user: p.db_user,\n"
        "  pwd: process.env.UPANEL_TARGET_PWD,\n"
        "  roles: p.roles || []\n"
        "});\n"
        "print(JSON.stringify({ ok: true, db_user: p.db_user, auth_db: p.auth_db }));"
    )
    _mongo_exec(
        cfg,
        uname,
        pw,
        cid,
        admin_user,
        admin_password,
        {"auth_db": auth_db, "db_user": db_user, "roles": roles},
        js,
        extra_env={"UPANEL_TARGET_PWD": db_password},
    )
    return {"ok": True, "db_user": db_user, "auth_db": auth_db}


def delete_user(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw, cid, engine, admin_user, admin_password = _common_db_ctx(cfg, params)

    if engine == "mysql":
        db_user = validate_db_username(
            params.get("db_user"), engine="mysql", allow_admin=False
        )
        host = validate_db_mysql_host(params.get("host"))
        sql = f"DROP USER '{db_user}'@'{host}';\nFLUSH PRIVILEGES;\n"
        _mysql_exec(cfg, uname, pw, cid, admin_user, admin_password, sql)
        return {"deleted": True, "db_user": db_user, "host": host}

    if engine == "postgres":
        db_user = validate_db_username(
            params.get("db_user"), engine="postgres", allow_admin=False
        )
        db_list_out = _pg_exec(
            cfg,
            uname,
            pw,
            cid,
            admin_user,
            admin_password,
            "postgres",
            "SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname;\n",
        )
        db_names = [ln.strip() for ln in db_list_out.splitlines() if ln.strip()]
        if "postgres" not in db_names:
            db_names.append("postgres")
        for target_db in db_names:
            cleanup_sql = (
                f'REASSIGN OWNED BY "{db_user}" TO "{admin_user}";\n'
                f'DROP OWNED BY "{db_user}";\n'
            )
            _pg_exec(
                cfg, uname, pw, cid, admin_user, admin_password, target_db, cleanup_sql
            )
        _pg_exec(
            cfg,
            uname,
            pw,
            cid,
            admin_user,
            admin_password,
            "postgres",
            f'DROP ROLE "{db_user}";\n',
        )
        return {"deleted": True, "db_user": db_user}

    # mongo
    auth_db = validate_db_name(
        params.get("auth_db") or "admin",
        engine="mongo",
        allow_reserved=True,
        allow_wildcard=False,
        required=True,
    )
    db_user = validate_db_username(
        params.get("db_user"), engine="mongo", allow_admin=(auth_db != "admin")
    )
    js = (
        "db.getSiblingDB(p.auth_db).dropUser(p.db_user);\n"
        "print(JSON.stringify({ deleted: true, db_user: p.db_user, auth_db: p.auth_db }));"
    )
    _mongo_exec(
        cfg,
        uname,
        pw,
        cid,
        admin_user,
        admin_password,
        {"auth_db": auth_db, "db_user": db_user},
        js,
    )
    return {"deleted": True, "db_user": db_user, "auth_db": auth_db}


def grant_user(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw, cid, engine, admin_user, admin_password = _common_db_ctx(cfg, params)
    op = str(params.get("op") or "grant").strip().lower()
    if op not in ("grant", "revoke"):
        raise ValidationError("授权操作仅支持 grant 或 revoke")

    if engine == "mysql":
        db_user = validate_db_username(
            params.get("db_user"), engine="mysql", allow_admin=False
        )
        host = validate_db_mysql_host(params.get("host"))
        database = validate_db_name(
            params.get("database"),
            engine="mysql",
            allow_reserved=False,
            allow_wildcard=True,
            required=True,
        )
        privileges = validate_db_privileges(params.get("privileges"), engine="mysql")
        priv_sql = ", ".join(_mysql_priv_tokens(privileges))
        target = "*.*" if database == "*" else f"`{database}`.*"
        if op == "grant":
            stmt = f"GRANT {priv_sql} ON {target} TO '{db_user}'@'{host}';"
        else:
            stmt = f"REVOKE {priv_sql} ON {target} FROM '{db_user}'@'{host}';"
        _mysql_exec(
            cfg, uname, pw, cid, admin_user, admin_password, f"{stmt}\nFLUSH PRIVILEGES;\n"
        )
        return {
            "ok": True,
            "db_user": db_user,
            "host": host,
            "database": database,
            "op": op,
        }

    if engine == "postgres":
        db_user = validate_db_username(
            params.get("db_user"), engine="postgres", allow_admin=False
        )
        database = validate_db_name(
            params.get("database"),
            engine="postgres",
            allow_reserved=False,
            allow_wildcard=True,
            required=True,
        )
        privileges = validate_db_privileges(params.get("privileges"), engine="postgres")

        if len(privileges) == 1 and privileges[0].lower() in (
            "read",
            "read_write",
            "admin",
            "all",
        ):
            prof = privileges[0].lower()
            if op == "grant":
                if prof == "read":
                    db_sql = f'GRANT CONNECT ON DATABASE "{database}" TO "{db_user}";\n'
                    schema_sql = (
                        f'GRANT USAGE ON SCHEMA public TO "{db_user}";\n'
                        f'GRANT SELECT ON ALL TABLES IN SCHEMA public TO "{db_user}";\n'
                        f'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO "{db_user}";\n'
                    )
                elif prof == "read_write":
                    db_sql = f'GRANT CONNECT ON DATABASE "{database}" TO "{db_user}";\n'
                    schema_sql = (
                        f'GRANT USAGE ON SCHEMA public TO "{db_user}";\n'
                        f'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "{db_user}";\n'
                        f'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "{db_user}";\n'
                        f'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "{db_user}";\n'
                        f'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO "{db_user}";\n'
                    )
                else:
                    db_sql = (
                        f'GRANT ALL PRIVILEGES ON DATABASE "{database}" TO "{db_user}";\n'
                    )
                    schema_sql = (
                        f'GRANT ALL ON SCHEMA public TO "{db_user}";\n'
                        f'GRANT ALL ON ALL TABLES IN SCHEMA public TO "{db_user}";\n'
                        f'GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO "{db_user}";\n'
                        f'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO "{db_user}";\n'
                        f'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO "{db_user}";\n'
                    )
            else:
                db_sql = (
                    f'REVOKE ALL PRIVILEGES ON DATABASE "{database}" FROM "{db_user}";\n'
                )
                schema_sql = (
                    f'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM "{db_user}";\n'
                    f'REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM "{db_user}";\n'
                    f'REVOKE ALL ON SCHEMA public FROM "{db_user}";\n'
                    f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM "{db_user}";\n'
                    f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM "{db_user}";\n'
                )
        else:
            db_level = {"CONNECT", "CREATE", "TEMPORARY", "ALL"}
            tbl_level = {"SELECT", "INSERT", "UPDATE", "DELETE", "ALL"}
            db_toks = [t for t in privileges if t in db_level]
            tbl_toks = [t for t in privileges if t in tbl_level]
            db_sql_parts: list[str] = []
            schema_sql_parts: list[str] = []
            if op == "grant":
                if db_toks:
                    toks_sql = "ALL PRIVILEGES" if "ALL" in db_toks else ", ".join(db_toks)
                    db_sql_parts.append(
                        f'GRANT {toks_sql} ON DATABASE "{database}" TO "{db_user}";'
                    )
                if tbl_toks:
                    tbl_sql = "ALL" if "ALL" in tbl_toks else ", ".join(tbl_toks)
                    schema_priv = "ALL" if ("ALL" in tbl_toks or "CREATE" in db_toks) else "USAGE"
                    schema_sql_parts.append(
                        f'GRANT {schema_priv} ON SCHEMA public TO "{db_user}";'
                    )
                    schema_sql_parts.append(
                        f'GRANT {tbl_sql} ON ALL TABLES IN SCHEMA public TO "{db_user}";'
                    )
                    schema_sql_parts.append(
                        f'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT {tbl_sql} ON TABLES TO "{db_user}";'
                    )
                    if "ALL" in tbl_toks:
                        schema_sql_parts.append(
                            f'GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO "{db_user}";'
                        )
                        schema_sql_parts.append(
                            f'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO "{db_user}";'
                        )
            else:
                if db_toks:
                    toks_sql = "ALL PRIVILEGES" if "ALL" in db_toks else ", ".join(db_toks)
                    db_sql_parts.append(
                        f'REVOKE {toks_sql} ON DATABASE "{database}" FROM "{db_user}";'
                    )
                if tbl_toks:
                    tbl_sql = "ALL" if "ALL" in tbl_toks else ", ".join(tbl_toks)
                    schema_sql_parts.append(
                        f'REVOKE {tbl_sql} ON ALL TABLES IN SCHEMA public FROM "{db_user}";'
                    )
                    schema_sql_parts.append(
                        f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE {tbl_sql} ON TABLES FROM "{db_user}";'
                    )
                    if "ALL" in tbl_toks:
                        schema_sql_parts.append(
                            f'REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM "{db_user}";'
                        )
                        schema_sql_parts.append(
                            f'REVOKE ALL ON SCHEMA public FROM "{db_user}";'
                        )
                        schema_sql_parts.append(
                            f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM "{db_user}";'
                        )
            db_sql = "\n".join(db_sql_parts) + ("\n" if db_sql_parts else "")
            schema_sql = "\n".join(schema_sql_parts) + ("\n" if schema_sql_parts else "")

        if db_sql:
            _pg_exec(cfg, uname, pw, cid, admin_user, admin_password, "postgres", db_sql)
        if schema_sql:
            _pg_exec(cfg, uname, pw, cid, admin_user, admin_password, database, schema_sql)
        return {"ok": True, "db_user": db_user, "database": database, "op": op}

    # mongo
    auth_db = validate_db_name(
        params.get("auth_db") or "admin",
        engine="mongo",
        allow_reserved=True,
        allow_wildcard=False,
        required=True,
    )
    db_user = validate_db_username(
        params.get("db_user"), engine="mongo", allow_admin=(auth_db != "admin")
    )
    database = validate_db_name(
        params.get("database"),
        engine="mongo",
        allow_reserved=False,
        allow_wildcard=True,
        required=True,
    )
    privileges = validate_db_privileges(params.get("privileges"), engine="mongo")
    roles = _mongo_roles_for_privs(privileges, database)

    if op == "grant":
        action_call = "db.getSiblingDB(p.auth_db).grantRolesToUser(p.db_user, p.roles);"
    else:
        action_call = "db.getSiblingDB(p.auth_db).revokeRolesFromUser(p.db_user, p.roles);"
    js = (
        f"{action_call}\n"
        "print(JSON.stringify({ ok: true, db_user: p.db_user, auth_db: p.auth_db, op: p.op }));"
    )
    _mongo_exec(
        cfg,
        uname,
        pw,
        cid,
        admin_user,
        admin_password,
        {"auth_db": auth_db, "db_user": db_user, "roles": roles, "op": op},
        js,
    )
    return {"ok": True, "db_user": db_user, "auth_db": auth_db, "op": op}


def reset_password(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname, pw, cid, engine, admin_user, admin_password = _common_db_ctx(cfg, params)
    new_password = validate_db_password(params.get("new_password"))

    if engine == "mysql":
        db_user = validate_db_username(
            params.get("db_user"), engine="mysql", allow_admin=True
        )
        host = validate_db_mysql_host(params.get("host"))
        esc_pw = _mysql_escape_str(new_password)
        statements = [
            f"ALTER USER '{db_user}'@'{host}' IDENTIFIED BY '{esc_pw}';"
        ]
        if db_user == admin_user and host == "%":
            check_out = _mysql_exec(
                cfg,
                uname,
                pw,
                cid,
                admin_user,
                admin_password,
                "SELECT Host FROM mysql.user WHERE User = 'root' AND Host = 'localhost' LIMIT 1;\n",
            )
            if check_out.strip() and check_out.strip() != "0":
                statements.append(
                    f"ALTER USER 'root'@'localhost' IDENTIFIED BY '{esc_pw}';"
                )
        statements.append("FLUSH PRIVILEGES;")
        _mysql_exec(
            cfg, uname, pw, cid, admin_user, admin_password, "\n".join(statements) + "\n"
        )
        return {"ok": True, "db_user": db_user, "host": host}

    if engine == "postgres":
        db_user = validate_db_username(
            params.get("db_user"), engine="postgres", allow_admin=True
        )
        sql = f'ALTER USER "{db_user}" WITH PASSWORD {_pg_dollar_quote(new_password)};\n'
        _pg_exec(cfg, uname, pw, cid, admin_user, admin_password, "postgres", sql)
        return {"ok": True, "db_user": db_user}

    # mongo
    auth_db = validate_db_name(
        params.get("auth_db") or "admin",
        engine="mongo",
        allow_reserved=True,
        allow_wildcard=False,
        required=True,
    )
    db_user = validate_db_username(
        params.get("db_user"), engine="mongo", allow_admin=True
    )
    js = (
        "db.getSiblingDB(p.auth_db).changeUserPassword(p.db_user, process.env.UPANEL_NEW_PWD);\n"
        "print(JSON.stringify({ ok: true, db_user: p.db_user, auth_db: p.auth_db }));"
    )
    _mongo_exec(
        cfg,
        uname,
        pw,
        cid,
        admin_user,
        admin_password,
        {"auth_db": auth_db, "db_user": db_user},
        js,
        extra_env={"UPANEL_NEW_PWD": new_password},
    )
    return {"ok": True, "db_user": db_user, "auth_db": auth_db}
