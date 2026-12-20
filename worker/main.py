"""Privileged host worker listening on a root-owned Unix domain socket.

Pure Python 3 standard library — requires zero third-party packages on the host.
"""

from __future__ import annotations

import logging
import os
import shutil
import signal
import socketserver
import sys
import traceback
from typing import Any

from shared.protocol import (
    ALLOWED_ACTIONS,
    ProtocolError,
    recv_frame,
    send_frame,
    verify_token,
)
from shared.validators import ValidationError
from worker.config import WorkerConfig
from worker import (
    handlers_agy,
    handlers_db,
    handlers_docker,
    handlers_files,
    handlers_metrics,
    handlers_nginx,
    handlers_node,
    handlers_screen,
    handlers_ssh,
    handlers_systemd,
    handlers_user,
)

VERSION = "0.1.0"
LOG = logging.getLogger("upanel.worker")


def _disk_info(path: str) -> dict[str, int] | None:
    if not os.path.exists(path):
        return None
    usage = shutil.disk_usage(path)
    return {"total": usage.total, "used": usage.used, "free": usage.free}


def _mem_info() -> dict[str, int]:
    info: dict[str, int] = {}
    try:
        with open("/proc/meminfo", "r", encoding="ascii") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2:
                    key = parts[0].rstrip(":")
                    if key in ("MemTotal", "MemAvailable"):
                        info[key] = int(parts[1]) * 1024
    except OSError:
        pass
    return info


def _handle_ping(cfg: WorkerConfig) -> dict[str, Any]:
    nginx_running = False
    try:
        proc = cfg.cmd_runner(
            ["docker", "inspect", "-f", "{{.State.Running}}", cfg.nginx_container],
            timeout=5.0,
        )
        nginx_running = proc.returncode == 0 and proc.stdout.strip() == "true"
    except Exception:
        nginx_running = False
    return {
        "version": VERSION,
        "disk_root": _disk_info("/"),
        "disk_data": _disk_info(os.path.dirname(cfg.base_home.rstrip("/")) or "/"),
        "memory": _mem_info(),
        "nginx_running": nginx_running,
        "agy_seed_present": os.path.isfile(cfg.agy_seed_bin),
    }


def dispatch_request(cfg: WorkerConfig, req: dict[str, Any]) -> dict[str, Any]:
    req_id = str(req.get("id", ""))
    if not verify_token(req.get("token"), cfg.worker_token):
        return {"id": req_id, "ok": False, "result": None, "error": "Unauthorized"}

    action = req.get("action")
    if not isinstance(action, str) or action not in ALLOWED_ACTIONS:
        return {"id": req_id, "ok": False, "result": None, "error": "Unknown action"}

    params = req.get("params") or {}
    if not isinstance(params, dict):
        return {"id": req_id, "ok": False, "result": None, "error": "params must be an object"}

    try:
        result: Any
        if action == "ping":
            result = _handle_ping(cfg)
        elif action == "metrics.snapshot":
            result = handlers_metrics.get_metrics_snapshot(
                cfg,
                window=params.get("window", "15m"),
                max_points=params.get("max_points", 180),
            )
        elif action == "user.create":
            result = handlers_user.create_user(cfg, params.get("username"), params.get("home_dir"))
        elif action == "user.inspect_existing":
            result = handlers_user.inspect_existing(cfg)
        elif action == "user.suspend":
            result = handlers_user.suspend_user(cfg, params.get("username"))
        elif action == "user.resume":
            result = handlers_user.resume_user(cfg, params.get("username"))
        elif action == "user.delete":
            result = handlers_user.delete_user(
                cfg, params.get("username"), archive=bool(params.get("archive", True))
            )
        elif action == "ssh.validate":
            result = handlers_ssh.validate_pubkey(cfg, params.get("raw_key"))
        elif action == "ssh.sync":
            result = handlers_ssh.sync_authorized_keys(
                cfg, params.get("username"), params.get("keys")
            )
        elif action == "ssh.generate":
            result = handlers_ssh.generate_keypair(
                cfg,
                key_type=params.get("key_type", "ed25519"),
                comment=params.get("comment", ""),
                passphrase=params.get("passphrase", ""),
            )
        elif action == "nginx.write_cert":
            result = handlers_nginx.write_cert(
                cfg, params.get("domain"), params.get("cert_pem"), params.get("key_pem")
            )
        elif action == "nginx.sync_route":
            result = handlers_nginx.sync_route(cfg, params)
        elif action == "nginx.delete_route":
            result = handlers_nginx.delete_route(cfg, params.get("route_id"))
        elif action == "nginx.sync_portal":
            result = handlers_nginx.sync_portal(
                cfg, params.get("portal_fqdn"), params.get("base_domain")
            )
        elif action == "nginx.issue_custom_cert":
            result = handlers_nginx.issue_custom_cert(
                cfg, params.get("fqdn"), params.get("email")
            )
        elif action == "docker.status":
            result = handlers_docker.docker_status(cfg, params.get("username"))
        elif action == "docker.init":
            result = handlers_docker.docker_init(cfg, params.get("username"))
        elif action == "docker.control":
            result = handlers_docker.docker_control(
                cfg, params.get("username"), params.get("op")
            )
        elif action == "docker.containers.list":
            result = handlers_docker.list_containers(cfg, params.get("username"))
        elif action == "docker.containers.create":
            result = handlers_docker.create_container(cfg, params)
        elif action == "docker.containers.recreate":
            result = handlers_docker.recreate_container(cfg, params)
        elif action == "docker.containers.action":
            result = handlers_docker.container_action(
                cfg,
                params.get("username"),
                params.get("container"),
                params.get("op"),
                force=bool(params.get("force", False)),
            )
        elif action == "docker.containers.logs":
            result = handlers_docker.container_logs(
                cfg,
                params.get("username"),
                params.get("container"),
                tail=params.get("tail", 200),
            )
        elif action == "docker.containers.inspect":
            result = handlers_docker.container_inspect(
                cfg, params.get("username"), params.get("container")
            )
        elif action == "docker.images.list":
            result = handlers_docker.list_images(cfg, params.get("username"))
        elif action == "docker.images.pull":
            result = handlers_docker.pull_image(
                cfg, params.get("username"), params.get("image")
            )
        elif action == "docker.images.remove":
            result = handlers_docker.remove_image(
                cfg,
                params.get("username"),
                params.get("image"),
                force=bool(params.get("force", False)),
            )
        elif action == "docker.images.prune":
            result = handlers_docker.prune_images(cfg, params.get("username"))
        elif action == "docker.networks.list":
            result = handlers_docker.list_networks(cfg, params.get("username"))
        elif action == "docker.networks.create":
            result = handlers_docker.create_network(cfg, params)
        elif action == "docker.networks.remove":
            result = handlers_docker.remove_network(
                cfg, params.get("username"), params.get("network")
            )
        elif action == "docker.networks.connect":
            result = handlers_docker.connect_network(
                cfg,
                params.get("username"),
                params.get("network"),
                params.get("container"),
                params.get("op", "connect"),
            )
        elif action == "docker.networks.prune":
            result = handlers_docker.prune_networks(cfg, params.get("username"))
        elif action == "agy.status":
            result = handlers_agy.agy_status(
                cfg,
                params.get("username"),
                check_upstream=bool(params.get("check_upstream", False)),
                force_check=bool(params.get("force_check", False)),
            )
        elif action == "agy.install":
            pin_raw = params.get("pin_version")
            result = handlers_agy.agy_install(
                cfg,
                params.get("username"),
                overwrite=bool(params.get("overwrite", False)),
                version=params.get("version", ""),
                pin_version=bool(pin_raw) if pin_raw is not None else None,
            )
        elif action == "agy.set_auto_update":
            result = handlers_agy.agy_set_auto_update(
                cfg, params.get("username"), params.get("enabled", True)
            )
        elif action == "agy.changelog":
            result = handlers_agy.agy_changelog(
                cfg, params.get("username"), limit=params.get("limit", 12)
            )
        elif action == "agy.versions.list":
            result = handlers_agy.agy_versions_list(
                cfg,
                check_upstream=bool(params.get("check_upstream", False)),
                force_check=bool(params.get("force_check", False)),
                usernames=params.get("usernames"),
            )
        elif action == "agy.versions.pull":
            result = handlers_agy.agy_versions_pull(
                cfg, set_default=bool(params.get("set_default", True))
            )
        elif action == "agy.versions.set_default":
            result = handlers_agy.agy_versions_set_default(cfg, params.get("version"))
        elif action == "agy.versions.remove":
            result = handlers_agy.agy_versions_remove(cfg, params.get("version"))
        elif action == "agy.read_settings":
            result = handlers_agy.agy_read_settings(cfg, params.get("username"))
        elif action == "agy.write_settings":
            result = handlers_agy.agy_write_settings(
                cfg, params.get("username"), params.get("content_json")
            )
        elif action == "agy.login_start":
            result = handlers_agy.agy_login_start(cfg, params.get("username"))
        elif action == "agy.login_complete":
            result = handlers_agy.agy_login_complete(
                cfg,
                params.get("username"),
                params.get("session_id"),
                params.get("code"),
            )
        elif action == "agy.login_cancel":
            result = handlers_agy.agy_login_cancel(
                params.get("username"), params.get("session_id")
            )
        elif action == "agy.logout":
            result = handlers_agy.agy_logout(cfg, params.get("username"))
        elif action == "agy.remote_control":
            result = handlers_agy.agy_remote_control(
                cfg,
                params.get("username"),
                params.get("op"),
                params.get("name", ""),
            )
        elif action == "screen.list":
            result = handlers_screen.screen_list(cfg, params.get("username"))
        elif action == "screen.create":
            result = handlers_screen.screen_create(
                cfg,
                params.get("username"),
                params.get("name"),
                cwd=params.get("cwd", ""),
                command=params.get("command", ""),
                keep_open=bool(params.get("keep_open", True)),
                scrollback=params.get("scrollback", 10000),
            )
        elif action == "screen.kill":
            result = handlers_screen.screen_kill(
                cfg, params.get("username"), params.get("session")
            )
        elif action == "screen.detach":
            result = handlers_screen.screen_detach(
                cfg, params.get("username"), params.get("session")
            )
        elif action == "screen.send":
            result = handlers_screen.screen_send(
                cfg,
                params.get("username"),
                params.get("session"),
                params.get("text"),
                append_enter=bool(params.get("append_enter", True)),
            )
        elif action == "screen.capture":
            result = handlers_screen.screen_capture(
                cfg,
                params.get("username"),
                params.get("session"),
                lines=params.get("lines", 200),
            )
        elif action == "screen.wipe":
            result = handlers_screen.screen_wipe(cfg, params.get("username"))
        elif action == "systemd.list":
            result = handlers_systemd.systemd_list(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                include_transient=bool(params.get("include_transient", False)),
            )
        elif action == "systemd.inspect":
            result = handlers_systemd.systemd_inspect(
                cfg,
                scope=params.get("scope", "user"),
                unit=params.get("unit"),
                username=params.get("username"),
            )
        elif action == "systemd.action":
            result = handlers_systemd.systemd_action(
                cfg,
                scope=params.get("scope", "user"),
                op=params.get("op"),
                unit=params.get("unit"),
                username=params.get("username"),
            )
        elif action == "systemd.logs":
            result = handlers_systemd.systemd_logs(
                cfg,
                scope=params.get("scope", "user"),
                unit=params.get("unit"),
                username=params.get("username"),
                lines=params.get("lines", 200),
                since=params.get("since", ""),
                priority=params.get("priority", ""),
            )
        elif action == "systemd.save_unit":
            result = handlers_systemd.systemd_save_unit(
                cfg,
                scope=params.get("scope", "user"),
                unit=params.get("unit"),
                content=params.get("content"),
                username=params.get("username"),
                enable=bool(params.get("enable", False)),
                start=bool(params.get("start", False)),
            )
        elif action == "systemd.delete_unit":
            result = handlers_systemd.systemd_delete_unit(
                cfg,
                scope=params.get("scope", "user"),
                unit=params.get("unit"),
                username=params.get("username"),
            )
        elif action == "systemd.linger":
            result = handlers_systemd.systemd_linger(
                cfg,
                username=params.get("username"),
                enabled=bool(params.get("enabled", True)),
            )
        elif action == "node.versions.list":
            result = handlers_node.node_versions_list(
                cfg,
                check_upstream=bool(params.get("check_upstream", False)),
                force_check=bool(params.get("force_check", False)),
            )
        elif action == "node.versions.install":
            result = handlers_node.node_versions_install(cfg, params.get("version"))
        elif action == "node.versions.remove":
            result = handlers_node.node_versions_remove(cfg, params.get("version"))
        elif action == "node.user.status":
            result = handlers_node.node_user_status(cfg, params.get("username"))
        elif action == "node.user.set_default":
            result = handlers_node.node_user_set_default(
                cfg, params.get("username"), params.get("version")
            )
        elif action == "node.inspect_dir":
            result = handlers_node.node_inspect_dir(
                cfg, params.get("username"), params.get("cwd")
            )
        elif action == "node.app.sync":
            result = handlers_node.node_app_sync(cfg, params)
        elif action == "node.app.status_batch":
            result = handlers_node.node_app_status_batch(
                cfg, params.get("username"), params.get("unit_names")
            )
        elif action == "node.app.action":
            result = handlers_node.node_app_action(
                cfg, params.get("username"), params.get("unit_name"), params.get("op")
            )
        elif action == "node.app.logs":
            result = handlers_node.node_app_logs(
                cfg,
                params.get("username"),
                params.get("unit_name"),
                lines=params.get("lines", 200),
                since=params.get("since", ""),
                priority=params.get("priority", ""),
            )
        elif action == "node.app.run_cmd":
            result = handlers_node.node_app_run_cmd(
                cfg,
                username=params.get("username"),
                cwd=params.get("cwd"),
                node_version=params.get("node_version", "system"),
                command=params.get("command"),
                env=params.get("env"),
            )
        elif action == "node.app.delete":
            result = handlers_node.node_app_delete(
                cfg, params.get("username"), params.get("unit_name")
            )
        elif action == "files.list":
            result = handlers_files.files_list(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                path=params.get("path", ""),
                show_hidden=bool(params.get("show_hidden", True)),
            )
        elif action == "files.search":
            result = handlers_files.files_search(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                path=params.get("path", ""),
                query=params.get("query"),
                max_results=params.get("max_results", 120),
            )
        elif action == "files.stat":
            result = handlers_files.files_stat(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                path=params.get("path"),
            )
        elif action == "files.read":
            result = handlers_files.files_read(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                path=params.get("path"),
            )
        elif action == "files.write":
            result = handlers_files.files_write(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                path=params.get("path"),
                content=params.get("content"),
            )
        elif action == "files.mkdir":
            result = handlers_files.files_mkdir(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                parent_path=params.get("parent_path", ""),
                name=params.get("name"),
            )
        elif action == "files.touch":
            result = handlers_files.files_touch(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                parent_path=params.get("parent_path", ""),
                name=params.get("name"),
                content=params.get("content", ""),
            )
        elif action == "files.rename":
            result = handlers_files.files_rename(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                src_path=params.get("src_path"),
                dst_path=params.get("dst_path"),
                overwrite=bool(params.get("overwrite", False)),
            )
        elif action == "files.copy":
            result = handlers_files.files_copy(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                src_path=params.get("src_path"),
                dst_path=params.get("dst_path"),
            )
        elif action == "files.delete":
            result = handlers_files.files_delete(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                paths=params.get("paths"),
            )
        elif action == "files.chmod":
            result = handlers_files.files_chmod(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                path=params.get("path"),
                mode=params.get("mode"),
                recursive=bool(params.get("recursive", False)),
            )
        elif action == "files.compress":
            result = handlers_files.files_compress(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                paths=params.get("paths"),
                dest_dir=params.get("dest_dir", ""),
                archive_name=params.get("archive_name"),
                fmt=params.get("fmt", "zip"),
            )
        elif action == "files.extract":
            result = handlers_files.files_extract(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                archive_path=params.get("archive_path"),
                dest_dir=params.get("dest_dir", ""),
            )
        elif action == "files.upload_begin":
            result = handlers_files.files_upload_begin(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                dir_path=params.get("dir_path", ""),
                filename=params.get("filename"),
                overwrite=bool(params.get("overwrite", True)),
            )
        elif action == "files.upload_chunk":
            result = handlers_files.files_upload_chunk(
                cfg,
                upload_id=params.get("upload_id"),
                data_b64=params.get("data_b64"),
            )
        elif action == "files.upload_finish":
            result = handlers_files.files_upload_finish(
                cfg, upload_id=params.get("upload_id")
            )
        elif action == "files.upload_abort":
            result = handlers_files.files_upload_abort(
                cfg, upload_id=params.get("upload_id")
            )
        elif action == "files.read_chunk":
            result = handlers_files.files_read_chunk(
                cfg,
                scope=params.get("scope", "user"),
                username=params.get("username"),
                path=params.get("path"),
                offset=params.get("offset", 0),
                length=params.get("length", 524288),
            )
        elif action == "db.instances.status_batch":
            result = handlers_db.status_batch_db_instances(
                cfg, params.get("username"), params.get("containers")
            )
        elif action == "db.instances.create":
            result = handlers_db.create_db_instance(cfg, params)
        elif action == "db.instances.action":
            result = handlers_db.action_db_instance(
                cfg, params.get("username"), params.get("container"), params.get("op")
            )
        elif action == "db.instances.delete":
            result = handlers_db.delete_db_instance(
                cfg,
                params.get("username"),
                params.get("container"),
                params.get("data_subdir"),
                delete_data=bool(params.get("delete_data", False)),
            )
        elif action == "db.instances.logs":
            result = handlers_db.logs_db_instance(
                cfg,
                params.get("username"),
                params.get("container"),
                tail=params.get("tail", 200),
            )
        elif action == "db.instances.inspect":
            result = handlers_db.inspect_db_instance(
                cfg, params.get("username"), params.get("container")
            )
        elif action == "db.databases.list":
            result = handlers_db.list_databases(cfg, params)
        elif action == "db.databases.create":
            result = handlers_db.create_database(cfg, params)
        elif action == "db.databases.delete":
            result = handlers_db.delete_database(cfg, params)
        elif action == "db.users.list":
            result = handlers_db.list_users(cfg, params)
        elif action == "db.users.create":
            result = handlers_db.create_user(cfg, params)
        elif action == "db.users.delete":
            result = handlers_db.delete_user(cfg, params)
        elif action == "db.users.grant":
            result = handlers_db.grant_user(cfg, params)
        elif action == "db.users.reset_password":
            result = handlers_db.reset_password(cfg, params)
        elif action == "db.user.cleanup_data":
            result = handlers_db.cleanup_user_db_data(cfg, params.get("username"))
        else:
            return {"id": req_id, "ok": False, "result": None, "error": "Unknown action"}
        return {"id": req_id, "ok": True, "result": result, "error": None}
    except ValidationError as exc:
        LOG.warning("Validation error on %s: %s", action, exc)
        return {"id": req_id, "ok": False, "result": None, "error": str(exc)}
    except Exception as exc:
        LOG.error("Handler error on %s: %s\n%s", action, exc, traceback.format_exc())
        return {"id": req_id, "ok": False, "result": None, "error": str(exc)}


class WorkerUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: str, cfg: WorkerConfig) -> None:
        self.cfg = cfg
        super().__init__(server_address, _RequestHandler)


class _RequestHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: WorkerUnixServer = self.server  # type: ignore[assignment]
        self.request.settimeout(300.0)
        try:
            req = recv_frame(self.request)
        except ProtocolError as exc:
            LOG.warning("Protocol error: %s", exc)
            try:
                send_frame(
                    self.request,
                    {"id": "", "ok": False, "result": None, "error": str(exc)},
                )
            except OSError:
                pass
            return
        if req.get("action") == "terminal.attach":
            req_id = str(req.get("id", ""))
            if not verify_token(req.get("token"), server.cfg.worker_token):
                try:
                    send_frame(
                        self.request,
                        {"id": req_id, "ok": False, "result": None, "error": "Unauthorized"},
                    )
                except OSError:
                    pass
                return
            params = req.get("params") or {}
            if not isinstance(params, dict):
                try:
                    send_frame(
                        self.request,
                        {
                            "id": req_id,
                            "ok": False,
                            "result": None,
                            "error": "params must be an object",
                        },
                    )
                except OSError:
                    pass
                return
            try:
                handlers_screen.terminal_attach_stream(
                    server.cfg, self.request, req_id, params
                )
            except ValidationError as exc:
                LOG.warning("Validation error on terminal.attach: %s", exc)
                try:
                    self.request.setblocking(True)
                    send_frame(
                        self.request,
                        {"id": req_id, "ok": False, "result": None, "error": str(exc)},
                    )
                except OSError:
                    pass
            except Exception as exc:
                LOG.error(
                    "Handler error on terminal.attach: %s\n%s",
                    exc,
                    traceback.format_exc(),
                )
                try:
                    self.request.setblocking(True)
                    send_frame(
                        self.request,
                        {"id": req_id, "ok": False, "result": None, "error": str(exc)},
                    )
                except OSError:
                    pass
            return

        resp = dispatch_request(server.cfg, req)
        try:
            send_frame(self.request, resp)
        except OSError:
            pass


def serve(cfg: WorkerConfig) -> None:
    if not cfg.worker_token or len(cfg.worker_token) < 16:
        raise RuntimeError("UPANEL_WORKER_TOKEN must be set (at least 16 chars)")

    sock_dir = os.path.dirname(cfg.socket_path) or "."
    os.makedirs(sock_dir, mode=0o750, exist_ok=True)
    if os.geteuid() == 0:
        os.chown(sock_dir, 0, cfg.socket_gid)
    if os.path.exists(cfg.socket_path):
        os.unlink(cfg.socket_path)

    server = WorkerUnixServer(cfg.socket_path, cfg)
    os.chmod(cfg.socket_path, 0o660)
    if os.geteuid() == 0:
        os.chown(cfg.socket_path, 0, cfg.socket_gid)

    def _stop(_signum: int, _frame: Any) -> None:
        LOG.info("Shutting down upanel-worker")
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    handlers_metrics.start_background_sampler(cfg)
    LOG.info("upanel-worker %s listening on %s", VERSION, cfg.socket_path)
    try:
        server.serve_forever(poll_interval=0.5)
    except SystemExit:
        pass
    finally:
        server.server_close()
        try:
            if os.path.exists(cfg.socket_path):
                os.unlink(cfg.socket_path)
        except OSError:
            pass


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("UPANEL_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    serve(WorkerConfig.from_env())


if __name__ == "__main__":
    main()
