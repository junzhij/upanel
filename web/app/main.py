"""FastAPI application factory and static SPA entrypoint."""

from __future__ import annotations

import os
import sqlite3
from typing import Any

from fastapi import Depends, FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from web.app.config import Settings
from web.app.db import init_db, serialize_user
from web.app.deps import resolve_target_user
from web.app.routers import (
    admin_domains,
    admin_settings,
    admin_users,
    agy_ops,
    auth,
    databases,
    docker_ops,
    files,
    jobs,
    metrics,
    node_ops,
    routes,
    ssh_keys,
    sso,
    systemd_ops,
    terminal,
)
from web.app.security import SlidingWindowRateLimiter
from web.app.worker_client import WorkerClient

STATIC_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "static"))


def create_app(
    settings: Settings | None = None,
    worker: WorkerClient | None = None,
) -> FastAPI:
    cfg = settings or Settings.from_env()
    init_db(cfg.db_path, default_port_block_size=cfg.port_block_size)

    app = FastAPI(
        title="upanel",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = cfg
    app.state.worker = worker or WorkerClient(cfg.worker_sock, cfg.worker_token)
    app.state.rate_limiter = SlidingWindowRateLimiter(
        max_attempts=cfg.rate_limit_max,
        window_seconds=cfg.rate_limit_window_sec,
    )

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/users/{target}/profile")
    def user_profile(user: sqlite3.Row = Depends(resolve_target_user)) -> dict[str, Any]:
        return {"user": serialize_user(user)}

    app.include_router(auth.router)
    app.include_router(admin_users.router)
    app.include_router(admin_domains.router)
    app.include_router(admin_settings.router)
    app.include_router(ssh_keys.router)
    app.include_router(routes.router)
    app.include_router(sso.router)
    app.include_router(docker_ops.router)
    app.include_router(databases.router)
    app.include_router(agy_ops.router)
    app.include_router(jobs.router)
    app.include_router(metrics.router)
    app.include_router(terminal.router)
    app.include_router(systemd_ops.user_router)
    app.include_router(systemd_ops.admin_router)
    app.include_router(node_ops.user_router)
    app.include_router(node_ops.admin_router)
    app.include_router(files.user_router)
    app.include_router(files.admin_router)

    if os.path.isdir(STATIC_DIR):
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(os.path.join(STATIC_DIR, "index.html"))

    return app
