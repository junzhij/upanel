"""User home-jailed and admin full-system File Manager API endpoints."""

from __future__ import annotations

import base64
import mimetypes
import os
import sqlite3
from typing import Any, Iterator
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from shared.validators import (
    ValidationError,
    validate_archive_format,
    validate_chmod_mode,
    validate_file_entry_name,
)
from web.app.db import record_audit
from web.app.deps import (
    AuthContext,
    get_client_ip,
    get_current_auth,
    get_db,
    get_worker,
    require_admin,
    resolve_target_user,
)
from web.app.worker_client import WorkerClient, WorkerError

user_router = APIRouter(prefix="/api/users/{target}/files", tags=["files-user"])
admin_router = APIRouter(prefix="/api/admin/files", tags=["files-admin"])

_UPLOAD_CHUNK_SIZE = 524_288  # 512 KiB
_PREVIEW_MAX_BYTES = 10 * 1024 * 1024  # 10 MiB
_IMAGE_MIMES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".bmp": "image/bmp",
    ".ico": "image/x-icon",
}


class WriteFileRequest(BaseModel):
    path: str
    content: str


class CreateEntryRequest(BaseModel):
    parent_path: str = ""
    name: str
    content: str = ""


class RenameCopyRequest(BaseModel):
    src_path: str
    dst_path: str
    overwrite: bool = False


class DeleteFilesRequest(BaseModel):
    paths: list[str]


class ChmodRequest(BaseModel):
    path: str
    mode: str
    recursive: bool = False


class CompressRequest(BaseModel):
    paths: list[str]
    dest_dir: str = ""
    archive_name: str
    format: str = "zip"


class ExtractRequest(BaseModel):
    archive_path: str
    dest_dir: str = ""


def _ensure_not_suspended(user: sqlite3.Row) -> None:
    if user["status"] == "suspended":
        raise HTTPException(status_code=400, detail="当前账号已冻结，无法操作文件")


def _scope_params(scope: str, username: str | None) -> dict[str, Any]:
    return {"scope": scope, "username": username}


def _call_or_400(worker: WorkerClient, action: str, params: dict[str, Any], *, timeout: float = 30.0) -> Any:
    try:
        return worker.call(action, params, timeout=timeout)
    except WorkerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


async def _handle_upload(
    *,
    scope: str,
    username: str | None,
    dir_path: str,
    overwrite: bool,
    upload_file: UploadFile,
    request: Request,
    auth: AuthContext,
    conn: sqlite3.Connection,
    worker: WorkerClient,
) -> dict[str, Any]:
    raw_name = os.path.basename(upload_file.filename or "")
    try:
        filename = validate_file_entry_name(raw_name)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    begin = _call_or_400(
        worker,
        "files.upload_begin",
        {
            **_scope_params(scope, username),
            "dir_path": dir_path,
            "filename": filename,
            "overwrite": overwrite,
        },
        timeout=20.0,
    )
    upload_id = str(begin["upload_id"])
    try:
        while True:
            chunk = await upload_file.read(_UPLOAD_CHUNK_SIZE)
            if not chunk:
                break
            b64 = base64.b64encode(chunk).decode("ascii")
            await worker.acall(
                "files.upload_chunk",
                {"upload_id": upload_id, "data_b64": b64},
                timeout=30.0,
            )
        result = await worker.acall(
            "files.upload_finish", {"upload_id": upload_id}, timeout=30.0
        )
    except WorkerError as exc:
        try:
            await worker.acall("files.upload_abort", {"upload_id": upload_id}, timeout=10.0)
        except Exception:
            pass
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception:
        try:
            await worker.acall("files.upload_abort", {"upload_id": upload_id}, timeout=10.0)
        except Exception:
            pass
        raise

    record_audit(
        conn,
        actor_user_id=auth.user["id"],
        actor_username=auth.user["username"],
        action=f"files.{scope}.upload",
        target=str(result.get("path") or filename),
        detail={"size": result.get("size", 0)},
        ip_address=get_client_ip(request),
    )
    conn.commit()
    return result


def _handle_download(
    *,
    scope: str,
    username: str | None,
    path: str,
    worker: WorkerClient,
) -> StreamingResponse:
    info = _call_or_400(
        worker, "files.stat", {**_scope_params(scope, username), "path": path}, timeout=15.0
    )
    if info.get("kind") != "file":
        raise HTTPException(status_code=400, detail="仅支持直接下载文件（目录请先压缩后再下载）")
    filename = str(info.get("name") or "download")
    total_size = int(info.get("size") or 0)
    mime, _ = mimetypes.guess_type(filename)
    media_type = mime or "application/octet-stream"

    def _iter_chunks() -> Iterator[bytes]:
        offset = 0
        while True:
            chunk_res = worker.call(
                "files.read_chunk",
                {
                    **_scope_params(scope, username),
                    "path": path,
                    "offset": offset,
                    "length": _UPLOAD_CHUNK_SIZE,
                },
                timeout=30.0,
            )
            data = base64.b64decode(chunk_res.get("data_b64") or "")
            if data:
                yield data
                offset += len(data)
            if chunk_res.get("eof") or not data:
                break

    disp = f"attachment; filename*=UTF-8''{quote(filename)}"
    headers = {"Content-Disposition": disp}
    if total_size > 0:
        headers["Content-Length"] = str(total_size)
    return StreamingResponse(_iter_chunks(), media_type=media_type, headers=headers)


def _handle_preview(
    *,
    scope: str,
    username: str | None,
    path: str,
    worker: WorkerClient,
) -> Response:
    info = _call_or_400(
        worker, "files.stat", {**_scope_params(scope, username), "path": path}, timeout=15.0
    )
    if info.get("kind") != "file":
        raise HTTPException(status_code=400, detail="目标不是文件")
    size = int(info.get("size") or 0)
    if size > _PREVIEW_MAX_BYTES:
        raise HTTPException(status_code=400, detail="图片过大，请直接下载查看")
    _, ext = os.path.splitext(str(info.get("name") or "").lower())
    mime = _IMAGE_MIMES.get(ext)
    if not mime:
        raise HTTPException(status_code=400, detail="仅支持图片格式在线预览")

    buf = bytearray()
    offset = 0
    while True:
        chunk_res = _call_or_400(
            worker,
            "files.read_chunk",
            {
                **_scope_params(scope, username),
                "path": path,
                "offset": offset,
                "length": _UPLOAD_CHUNK_SIZE,
            },
            timeout=20.0,
        )
        data = base64.b64decode(chunk_res.get("data_b64") or "")
        if data:
            buf.extend(data)
            offset += len(data)
        if chunk_res.get("eof") or not data:
            break
    return Response(
        content=bytes(buf),
        media_type=mime,
        headers={
            "Content-Security-Policy": "sandbox",
            "Cache-Control": "private, no-store",
        },
    )


def _register_file_routes(router: APIRouter, *, is_admin_scope: bool) -> None:
    if not is_admin_scope:

        @router.get("/list")
        def list_user_files(
            path: str = Query(""),
            show_hidden: bool = Query(True),
            user: sqlite3.Row = Depends(resolve_target_user),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            return _call_or_400(
                worker,
                "files.list",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "path": path,
                    "show_hidden": show_hidden,
                },
            )

        @router.get("/search")
        def search_user_files(
            query: str = Query(...),
            path: str = Query(""),
            user: sqlite3.Row = Depends(resolve_target_user),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            return _call_or_400(
                worker,
                "files.search",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "path": path,
                    "query": query,
                },
                timeout=30.0,
            )

        @router.get("/read")
        def read_user_file(
            path: str = Query(...),
            user: sqlite3.Row = Depends(resolve_target_user),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            return _call_or_400(
                worker,
                "files.read",
                {"scope": "user", "username": str(user["username"]), "path": path},
            )

        @router.put("/write")
        def write_user_file(
            payload: WriteFileRequest,
            request: Request,
            auth: AuthContext = Depends(get_current_auth),
            user: sqlite3.Row = Depends(resolve_target_user),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            _ensure_not_suspended(user)
            res = _call_or_400(
                worker,
                "files.write",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "path": payload.path,
                    "content": payload.content,
                },
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.user.write",
                target=str(res.get("path") or payload.path),
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/mkdir")
        def mkdir_user(
            payload: CreateEntryRequest,
            request: Request,
            auth: AuthContext = Depends(get_current_auth),
            user: sqlite3.Row = Depends(resolve_target_user),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            _ensure_not_suspended(user)
            try:
                name = validate_file_entry_name(payload.name)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            res = _call_or_400(
                worker,
                "files.mkdir",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "parent_path": payload.parent_path,
                    "name": name,
                },
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.user.mkdir",
                target=str(res.get("path") or name),
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/touch")
        def touch_user(
            payload: CreateEntryRequest,
            request: Request,
            auth: AuthContext = Depends(get_current_auth),
            user: sqlite3.Row = Depends(resolve_target_user),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            _ensure_not_suspended(user)
            try:
                name = validate_file_entry_name(payload.name)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            res = _call_or_400(
                worker,
                "files.touch",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "parent_path": payload.parent_path,
                    "name": name,
                    "content": payload.content,
                },
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.user.touch",
                target=str(res.get("path") or name),
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/rename")
        def rename_user(
            payload: RenameCopyRequest,
            request: Request,
            auth: AuthContext = Depends(get_current_auth),
            user: sqlite3.Row = Depends(resolve_target_user),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            _ensure_not_suspended(user)
            res = _call_or_400(
                worker,
                "files.rename",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "src_path": payload.src_path,
                    "dst_path": payload.dst_path,
                    "overwrite": payload.overwrite,
                },
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.user.rename",
                target=f"{payload.src_path} -> {payload.dst_path}",
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/copy")
        def copy_user(
            payload: RenameCopyRequest,
            request: Request,
            auth: AuthContext = Depends(get_current_auth),
            user: sqlite3.Row = Depends(resolve_target_user),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            _ensure_not_suspended(user)
            res = _call_or_400(
                worker,
                "files.copy",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "src_path": payload.src_path,
                    "dst_path": payload.dst_path,
                },
                timeout=60.0,
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.user.copy",
                target=f"{payload.src_path} -> {payload.dst_path}",
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/delete")
        def delete_user(
            payload: DeleteFilesRequest,
            request: Request,
            auth: AuthContext = Depends(get_current_auth),
            user: sqlite3.Row = Depends(resolve_target_user),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            _ensure_not_suspended(user)
            res = _call_or_400(
                worker,
                "files.delete",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "paths": payload.paths,
                },
                timeout=60.0,
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.user.delete",
                target=f"{user['username']} ({res.get('count', 0)} items)",
                detail={"paths": payload.paths[:20]},
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/chmod")
        def chmod_user(
            payload: ChmodRequest,
            request: Request,
            auth: AuthContext = Depends(get_current_auth),
            user: sqlite3.Row = Depends(resolve_target_user),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            _ensure_not_suspended(user)
            try:
                validate_chmod_mode(payload.mode)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            res = _call_or_400(
                worker,
                "files.chmod",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "path": payload.path,
                    "mode": payload.mode,
                    "recursive": payload.recursive,
                },
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.user.chmod",
                target=str(res.get("path") or payload.path),
                detail={"mode": payload.mode, "recursive": payload.recursive},
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/compress")
        def compress_user(
            payload: CompressRequest,
            request: Request,
            auth: AuthContext = Depends(get_current_auth),
            user: sqlite3.Row = Depends(resolve_target_user),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            _ensure_not_suspended(user)
            try:
                fmt = validate_archive_format(payload.format)
                name = validate_file_entry_name(payload.archive_name)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            res = _call_or_400(
                worker,
                "files.compress",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "paths": payload.paths,
                    "dest_dir": payload.dest_dir,
                    "archive_name": name,
                    "fmt": fmt,
                },
                timeout=120.0,
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.user.compress",
                target=str(res.get("path") or name),
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/extract")
        def extract_user(
            payload: ExtractRequest,
            request: Request,
            auth: AuthContext = Depends(get_current_auth),
            user: sqlite3.Row = Depends(resolve_target_user),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            _ensure_not_suspended(user)
            res = _call_or_400(
                worker,
                "files.extract",
                {
                    "scope": "user",
                    "username": str(user["username"]),
                    "archive_path": payload.archive_path,
                    "dest_dir": payload.dest_dir,
                },
                timeout=120.0,
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.user.extract",
                target=payload.archive_path,
                detail={"dest_dir": res.get("dest_dir")},
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/upload")
        async def upload_user(
            request: Request,
            dir_path: str = Form(""),
            overwrite: bool = Form(True),
            file: UploadFile = File(...),
            auth: AuthContext = Depends(get_current_auth),
            user: sqlite3.Row = Depends(resolve_target_user),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            _ensure_not_suspended(user)
            return await _handle_upload(
                scope="user",
                username=str(user["username"]),
                dir_path=dir_path,
                overwrite=overwrite,
                upload_file=file,
                request=request,
                auth=auth,
                conn=conn,
                worker=worker,
            )

        @router.get("/download")
        def download_user(
            path: str = Query(...),
            user: sqlite3.Row = Depends(resolve_target_user),
            worker: WorkerClient = Depends(get_worker),
        ) -> StreamingResponse:
            return _handle_download(
                scope="user", username=str(user["username"]), path=path, worker=worker
            )

        @router.get("/preview")
        def preview_user(
            path: str = Query(...),
            user: sqlite3.Row = Depends(resolve_target_user),
            worker: WorkerClient = Depends(get_worker),
        ) -> Response:
            return _handle_preview(
                scope="user", username=str(user["username"]), path=path, worker=worker
            )

    else:

        @router.get("/list")
        def list_sys_files(
            path: str = Query("/"),
            show_hidden: bool = Query(True),
            _auth: AuthContext = Depends(require_admin),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            return _call_or_400(
                worker,
                "files.list",
                {"scope": "system", "path": path, "show_hidden": show_hidden},
            )

        @router.get("/search")
        def search_sys_files(
            query: str = Query(...),
            path: str = Query("/"),
            _auth: AuthContext = Depends(require_admin),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            return _call_or_400(
                worker,
                "files.search",
                {"scope": "system", "path": path, "query": query},
                timeout=30.0,
            )

        @router.get("/read")
        def read_sys_file(
            path: str = Query(...),
            _auth: AuthContext = Depends(require_admin),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            return _call_or_400(worker, "files.read", {"scope": "system", "path": path})

        @router.put("/write")
        def write_sys_file(
            payload: WriteFileRequest,
            request: Request,
            auth: AuthContext = Depends(require_admin),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            res = _call_or_400(
                worker,
                "files.write",
                {"scope": "system", "path": payload.path, "content": payload.content},
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.system.write",
                target=str(res.get("path") or payload.path),
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/mkdir")
        def mkdir_sys(
            payload: CreateEntryRequest,
            request: Request,
            auth: AuthContext = Depends(require_admin),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            try:
                name = validate_file_entry_name(payload.name)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            res = _call_or_400(
                worker,
                "files.mkdir",
                {"scope": "system", "parent_path": payload.parent_path, "name": name},
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.system.mkdir",
                target=str(res.get("path") or name),
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/touch")
        def touch_sys(
            payload: CreateEntryRequest,
            request: Request,
            auth: AuthContext = Depends(require_admin),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            try:
                name = validate_file_entry_name(payload.name)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            res = _call_or_400(
                worker,
                "files.touch",
                {
                    "scope": "system",
                    "parent_path": payload.parent_path,
                    "name": name,
                    "content": payload.content,
                },
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.system.touch",
                target=str(res.get("path") or name),
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/rename")
        def rename_sys(
            payload: RenameCopyRequest,
            request: Request,
            auth: AuthContext = Depends(require_admin),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            res = _call_or_400(
                worker,
                "files.rename",
                {
                    "scope": "system",
                    "src_path": payload.src_path,
                    "dst_path": payload.dst_path,
                    "overwrite": payload.overwrite,
                },
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.system.rename",
                target=f"{payload.src_path} -> {payload.dst_path}",
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/copy")
        def copy_sys(
            payload: RenameCopyRequest,
            request: Request,
            auth: AuthContext = Depends(require_admin),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            res = _call_or_400(
                worker,
                "files.copy",
                {
                    "scope": "system",
                    "src_path": payload.src_path,
                    "dst_path": payload.dst_path,
                },
                timeout=60.0,
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.system.copy",
                target=f"{payload.src_path} -> {payload.dst_path}",
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/delete")
        def delete_sys(
            payload: DeleteFilesRequest,
            request: Request,
            auth: AuthContext = Depends(require_admin),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            res = _call_or_400(
                worker,
                "files.delete",
                {"scope": "system", "paths": payload.paths},
                timeout=60.0,
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.system.delete",
                target=f"system ({res.get('count', 0)} items)",
                detail={"paths": payload.paths[:20]},
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/chmod")
        def chmod_sys(
            payload: ChmodRequest,
            request: Request,
            auth: AuthContext = Depends(require_admin),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            try:
                validate_chmod_mode(payload.mode)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            res = _call_or_400(
                worker,
                "files.chmod",
                {
                    "scope": "system",
                    "path": payload.path,
                    "mode": payload.mode,
                    "recursive": payload.recursive,
                },
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.system.chmod",
                target=str(res.get("path") or payload.path),
                detail={"mode": payload.mode, "recursive": payload.recursive},
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/compress")
        def compress_sys(
            payload: CompressRequest,
            request: Request,
            auth: AuthContext = Depends(require_admin),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            try:
                fmt = validate_archive_format(payload.format)
                name = validate_file_entry_name(payload.archive_name)
            except ValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            res = _call_or_400(
                worker,
                "files.compress",
                {
                    "scope": "system",
                    "paths": payload.paths,
                    "dest_dir": payload.dest_dir,
                    "archive_name": name,
                    "fmt": fmt,
                },
                timeout=120.0,
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.system.compress",
                target=str(res.get("path") or name),
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/extract")
        def extract_sys(
            payload: ExtractRequest,
            request: Request,
            auth: AuthContext = Depends(require_admin),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            res = _call_or_400(
                worker,
                "files.extract",
                {
                    "scope": "system",
                    "archive_path": payload.archive_path,
                    "dest_dir": payload.dest_dir,
                },
                timeout=120.0,
            )
            record_audit(
                conn,
                actor_user_id=auth.user["id"],
                actor_username=auth.user["username"],
                action="files.system.extract",
                target=payload.archive_path,
                detail={"dest_dir": res.get("dest_dir")},
                ip_address=get_client_ip(request),
            )
            conn.commit()
            return res

        @router.post("/upload")
        async def upload_sys(
            request: Request,
            dir_path: str = Form("/"),
            overwrite: bool = Form(True),
            file: UploadFile = File(...),
            auth: AuthContext = Depends(require_admin),
            conn: sqlite3.Connection = Depends(get_db),
            worker: WorkerClient = Depends(get_worker),
        ) -> dict[str, Any]:
            return await _handle_upload(
                scope="system",
                username=None,
                dir_path=dir_path,
                overwrite=overwrite,
                upload_file=file,
                request=request,
                auth=auth,
                conn=conn,
                worker=worker,
            )

        @router.get("/download")
        def download_sys(
            path: str = Query(...),
            _auth: AuthContext = Depends(require_admin),
            worker: WorkerClient = Depends(get_worker),
        ) -> StreamingResponse:
            return _handle_download(scope="system", username=None, path=path, worker=worker)

        @router.get("/preview")
        def preview_sys(
            path: str = Query(...),
            _auth: AuthContext = Depends(require_admin),
            worker: WorkerClient = Depends(get_worker),
        ) -> Response:
            return _handle_preview(scope="system", username=None, path=path, worker=worker)


_register_file_routes(user_router, is_admin_scope=False)
_register_file_routes(admin_router, is_admin_scope=True)
