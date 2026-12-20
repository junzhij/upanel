"""Scoped host File Manager handlers (per-user home jail & admin full-system mode)."""

from __future__ import annotations

import base64
import grp
import os
import pwd
import shutil
import stat
import tarfile
import threading
import time
import uuid
import zipfile
from datetime import datetime, timezone
from typing import Any

from shared.validators import (
    MAX_TEXT_EDIT_BYTES,
    ValidationError,
    validate_archive_format,
    validate_chmod_mode,
    validate_file_entry_name,
    validate_file_scope,
    validate_username,
)
from worker.config import WorkerConfig, atomic_write_text

_PROTECTED_SYSTEM_PATHS = frozenset(
    {
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/mnt",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",
        "/usr",
        "/var",
    }
)
_PSEUDO_FS_PREFIXES = ("/proc", "/sys", "/dev")

_TEXT_EXTS = frozenset(
    {
        ".txt", ".md", ".markdown", ".json", ".jsonc", ".yml", ".yaml", ".toml",
        ".ini", ".conf", ".cfg", ".env", ".sh", ".bash", ".zsh", ".fish",
        ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte",
        ".html", ".htm", ".css", ".scss", ".less", ".xml", ".svg", ".sql",
        ".c", ".h", ".cpp", ".hpp", ".rs", ".go", ".java", ".kt", ".rb", ".php",
        ".service", ".socket", ".timer", ".target", ".log", ".csv", ".tsv",
        ".gitignore", ".dockerignore", ".editorconfig", ".npmrc", ".prettierrc",
    }
)
_TEXT_NAMES = frozenset(
    {"dockerfile", "makefile", "procfile", "readme", "license", ".bashrc", ".profile", ".env"}
)
_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ico"})
_ARCHIVE_SUFFIXES = (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tar", ".zip")

_MAX_UPLOAD_BYTES = 104_857_600  # 100 MiB
_MAX_CHUNK_BYTES = 524_288  # 512 KiB (fits cleanly in 1 MiB IPC frame after base64)
_MAX_ARCHIVE_FILES = 10_000
_MAX_ARCHIVE_BYTES = 536_870_912  # 512 MiB
_UPLOAD_TTL_SEC = 900.0

_UPLOAD_LOCK = threading.Lock()
_UPLOADS: dict[str, dict[str, Any]] = {}


def _resolve_root(
    scope: Any, username: Any
) -> tuple[str, str, int, int]:
    sc = validate_file_scope(scope)
    if sc == "user":
        uname = validate_username(username, allow_reserved=True)
        pw = pwd.getpwnam(uname)
        real_home = os.path.realpath(pw.pw_dir)
        return sc, real_home, pw.pw_uid, pw.pw_gid
    return sc, "/", 0, 0


def _is_within(path: str, root: str) -> bool:
    if root == "/":
        return path.startswith("/")
    return path == root or path.startswith(root + os.sep)


def _assert_not_pseudo_fs(path: str) -> None:
    for pfx in _PSEUDO_FS_PREFIXES:
        if path == pfx or path.startswith(pfx + os.sep):
            raise ValidationError(f"不支持操作内核虚拟文件系统路径：{path}")


def _assert_not_protected(path: str, op_label: str) -> None:
    norm = os.path.normpath(path)
    if norm in _PROTECTED_SYSTEM_PATHS:
        raise ValidationError(f"受保护的系统关键路径不可执行{op_label}：{norm}")
    _assert_not_pseudo_fs(norm)


def _resolve_path(
    scope: str,
    root: str,
    raw_path: Any,
    *,
    follow_leaf: bool = True,
) -> str:
    if raw_path is None or (isinstance(raw_path, str) and not raw_path.strip()):
        return root
    if not isinstance(raw_path, str):
        raise ValidationError("路径必须是字符串")
    s = raw_path.strip()
    if len(s) > 4096 or any(ord(ch) < 32 for ch in s):
        raise ValidationError("路径包含非法字符或过长")

    if s == "~":
        cand = root
    elif s.startswith("~/"):
        cand = os.path.join(root, s[2:])
    elif os.path.isabs(s):
        cand = s
    else:
        cand = os.path.join(root, s)

    norm_cand = os.path.normpath(cand)
    if follow_leaf:
        resolved = os.path.realpath(norm_cand)
        if not _is_within(resolved, root):
            raise ValidationError(f"路径越界：仅允许访问 {root} 目录内的文件")
        return resolved

    # Preserve leaf name (for creating new files or deleting/renaming symlinks safely)
    if norm_cand == root:
        return root
    parent_raw = os.path.dirname(norm_cand)
    leaf = os.path.basename(norm_cand)
    if leaf in ("", ".", ".."):
        raise ValidationError("路径文件名无效")
    real_parent = os.path.realpath(parent_raw)
    if not _is_within(real_parent, root):
        raise ValidationError(f"父目录越界：仅允许访问 {root} 目录内的文件")
    return os.path.join(real_parent, leaf)


def _rel_display(path: str, root: str) -> str:
    if root == "/":
        return path
    if path == root:
        return "/"
    rel = os.path.relpath(path, root)
    return "/" + rel.replace(os.sep, "/")


def _breadcrumbs(path: str, root: str) -> list[dict[str, str]]:
    if root == "/":
        crumbs = [{"label": "/", "path": "/"}]
        if path != "/":
            acc = ""
            for part in path.strip("/").split("/"):
                acc += "/" + part
                crumbs.append({"label": part, "path": acc})
        return crumbs
    crumbs = [{"label": "~", "path": root}]
    if path != root:
        rel = os.path.relpath(path, root)
        acc = root
        for part in rel.split(os.sep):
            acc = os.path.join(acc, part)
            crumbs.append({"label": part, "path": acc})
    return crumbs


def _is_text_hint(name: str, size: int) -> bool:
    low = name.lower()
    if low in _TEXT_NAMES:
        return True
    _, ext = os.path.splitext(low)
    if ext in _TEXT_EXTS:
        return True
    return ext == "" and size <= 262_144


def _is_image_hint(name: str) -> bool:
    _, ext = os.path.splitext(name.lower())
    return ext in _IMAGE_EXTS


def _is_archive_hint(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(sfx) for sfx in _ARCHIVE_SUFFIXES)


def _entry_info(
    full_path: str,
    root: str,
    uid_cache: dict[int, str],
    gid_cache: dict[int, str],
) -> dict[str, Any]:
    lst = os.lstat(full_path)
    is_sym = stat.S_ISLNK(lst.st_mode)
    link_target = ""
    effective_st = lst
    broken_link = False
    if is_sym:
        try:
            link_target = os.readlink(full_path)
        except OSError:
            link_target = ""
        try:
            effective_st = os.stat(full_path)
        except OSError:
            broken_link = True

    mode = effective_st.st_mode
    if broken_link:
        kind = "symlink"
    elif stat.S_ISDIR(mode):
        kind = "dir"
    elif stat.S_ISREG(mode):
        kind = "file"
    elif is_sym:
        kind = "symlink"
    else:
        kind = "other"

    uid = lst.st_uid
    gid = lst.st_gid
    if uid not in uid_cache:
        try:
            uid_cache[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            uid_cache[uid] = str(uid)
    if gid not in gid_cache:
        try:
            gid_cache[gid] = grp.getgrgid(gid).gr_name
        except KeyError:
            gid_cache[gid] = str(gid)

    name = os.path.basename(full_path) or "/"
    size = int(effective_st.st_size) if kind == "file" else 0
    return {
        "name": name,
        "path": full_path,
        "rel_path": _rel_display(full_path, root),
        "kind": kind,
        "size": size,
        "mtime": datetime.fromtimestamp(lst.st_mtime, tz=timezone.utc).isoformat(),
        "mode_octal": f"{stat.S_IMODE(lst.st_mode):04o}",
        "mode_rwx": stat.filemode(lst.st_mode),
        "owner": uid_cache[uid],
        "group": gid_cache[gid],
        "is_symlink": is_sym,
        "link_target": link_target,
        "is_text": kind == "file" and _is_text_hint(name, size),
        "is_image": kind == "file" and _is_image_hint(name),
        "is_archive": kind == "file" and _is_archive_hint(name),
    }


def _chown_tree(cfg: WorkerConfig, path: str, uid: int, gid: int) -> None:
    if os.path.islink(path):
        try:
            os.lchown(path, uid, gid)
        except OSError:
            pass
        return
    cfg.chown_fn(path, uid, gid)
    if os.path.isdir(path):
        for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
            for d in dirnames:
                p = os.path.join(dirpath, d)
                if os.path.islink(p):
                    try:
                        os.lchown(p, uid, gid)
                    except OSError:
                        pass
                else:
                    cfg.chown_fn(p, uid, gid)
            for f in filenames:
                p = os.path.join(dirpath, f)
                if os.path.islink(p):
                    try:
                        os.lchown(p, uid, gid)
                    except OSError:
                        pass
                else:
                    cfg.chown_fn(p, uid, gid)


def files_list(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    path: Any = "",
    show_hidden: bool = True,
) -> dict[str, Any]:
    sc, root, _, _ = _resolve_root(scope, username)
    target_dir = _resolve_path(sc, root, path, follow_leaf=True)
    if not os.path.isdir(target_dir):
        raise ValidationError(f"目录不存在：{target_dir}")

    uid_cache: dict[int, str] = {}
    gid_cache: dict[int, str] = {}
    entries: list[dict[str, Any]] = []
    try:
        with os.scandir(target_dir) as it:
            for de in it:
                if not show_hidden and de.name.startswith("."):
                    continue
                if de.name.startswith(".upanel-upload-") and de.name.endswith(".part"):
                    continue
                try:
                    entries.append(_entry_info(de.path, root, uid_cache, gid_cache))
                except OSError:
                    continue
    except PermissionError as exc:
        raise ValidationError(f"无权读取目录：{target_dir}") from exc

    entries.sort(key=lambda e: (0 if e["kind"] == "dir" else 1, e["name"].lower()))
    parent_path = (
        None if target_dir == root else os.path.dirname(target_dir) or root
    )
    if parent_path is not None and not _is_within(parent_path, root):
        parent_path = root

    disk = None
    try:
        du = shutil.disk_usage(target_dir)
        disk = {"total": du.total, "used": du.used, "free": du.free}
    except OSError:
        pass

    return {
        "scope": sc,
        "root": root,
        "path": target_dir,
        "rel_path": _rel_display(target_dir, root),
        "parent_path": parent_path,
        "breadcrumbs": _breadcrumbs(target_dir, root),
        "has_package_json": os.path.isfile(os.path.join(target_dir, "package.json")),
        "disk": disk,
        "total": len(entries),
        "entries": entries,
    }


def files_search(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    path: Any = "",
    query: Any,
    max_results: int = 120,
) -> dict[str, Any]:
    sc, root, _, _ = _resolve_root(scope, username)
    base_dir = _resolve_path(sc, root, path, follow_leaf=True)
    if not os.path.isdir(base_dir):
        raise ValidationError(f"搜索目录不存在：{base_dir}")
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("搜索关键字不能为空")
    kw = query.strip().lower()
    if len(kw) > 128:
        raise ValidationError("搜索关键字过长")
    limit = max(1, min(300, int(max_results)))

    uid_cache: dict[int, str] = {}
    gid_cache: dict[int, str] = {}
    matches: list[dict[str, Any]] = []
    base_depth = base_dir.rstrip(os.sep).count(os.sep)
    skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "proc", "sys", "dev"}

    for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False):
        depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
        if depth >= 6:
            dirnames[:] = []
        else:
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for name in (*dirnames, *filenames):
            if kw in name.lower():
                full = os.path.join(dirpath, name)
                try:
                    matches.append(_entry_info(full, root, uid_cache, gid_cache))
                except OSError:
                    continue
                if len(matches) >= limit:
                    return {
                        "scope": sc,
                        "base_path": base_dir,
                        "query": query.strip(),
                        "truncated": True,
                        "entries": matches,
                    }

    return {
        "scope": sc,
        "base_path": base_dir,
        "query": query.strip(),
        "truncated": False,
        "entries": matches,
    }


def files_stat(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    path: Any,
) -> dict[str, Any]:
    sc, root, _, _ = _resolve_root(scope, username)
    target = _resolve_path(sc, root, path, follow_leaf=True)
    if sc == "system":
        _assert_not_pseudo_fs(target)
    if not os.path.exists(target):
        raise ValidationError(f"文件不存在：{target}")
    return _entry_info(target, root, {}, {})


def files_read(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    path: Any,
) -> dict[str, Any]:
    sc, root, _, _ = _resolve_root(scope, username)
    target = _resolve_path(sc, root, path, follow_leaf=True)
    if sc == "system":
        _assert_not_pseudo_fs(target)
    if not os.path.isfile(target):
        raise ValidationError("目标不是普通文件")
    st = os.stat(target)
    if st.st_size > MAX_TEXT_EDIT_BYTES:
        raise ValidationError(
            f"文件超过在线编辑大小限制（{MAX_TEXT_EDIT_BYTES // (1024 * 1024)} MiB），请直接下载查看"
        )
    with open(target, "rb") as fh:
        raw = fh.read(MAX_TEXT_EDIT_BYTES + 1)
    if b"\x00" in raw[:8192]:
        return {
            "path": target,
            "name": os.path.basename(target),
            "size": st.st_size,
            "is_binary": True,
            "content": "",
            "mode_octal": f"{stat.S_IMODE(st.st_mode):04o}",
        }
    return {
        "path": target,
        "name": os.path.basename(target),
        "size": st.st_size,
        "is_binary": False,
        "content": raw.decode("utf-8", errors="replace"),
        "mode_octal": f"{stat.S_IMODE(st.st_mode):04o}",
        "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
    }


def files_write(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    path: Any,
    content: Any,
) -> dict[str, Any]:
    sc, root, uid, gid = _resolve_root(scope, username)
    if not isinstance(content, str):
        raise ValidationError("文件内容必须是文本")
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_TEXT_EDIT_BYTES:
        raise ValidationError(
            f"内容超过在线编辑大小限制（{MAX_TEXT_EDIT_BYTES // (1024 * 1024)} MiB）"
        )

    target = _resolve_path(sc, root, path, follow_leaf=False)
    if sc == "system":
        _assert_not_protected(target, "写入")
    if os.path.isdir(target):
        raise ValidationError("目标路径是一个目录，不能作为文件写入")
    if os.path.islink(target):
        # Resolve symlink inside root if editing existing link target
        resolved = _resolve_path(sc, root, path, follow_leaf=True)
        target = resolved

    mode = 0o644
    write_uid, write_gid = uid, gid
    if os.path.isfile(target):
        st = os.stat(target)
        mode = stat.S_IMODE(st.st_mode) or 0o644
        if sc == "system":
            write_uid, write_gid = st.st_uid, st.st_gid

    atomic_write_text(
        target,
        content,
        mode=mode,
        uid=write_uid,
        gid=write_gid,
        chown_fn=cfg.chown_fn,
    )
    return {
        "saved": True,
        "path": target,
        "size": len(encoded),
        "entry": _entry_info(target, root, {}, {}),
    }


def files_mkdir(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    parent_path: Any,
    name: Any,
) -> dict[str, Any]:
    sc, root, uid, gid = _resolve_root(scope, username)
    entry_name = validate_file_entry_name(name)
    parent = _resolve_path(sc, root, parent_path, follow_leaf=True)
    if sc == "system":
        _assert_not_pseudo_fs(parent)
    if not os.path.isdir(parent):
        raise ValidationError("父目录不存在")
    target = os.path.join(parent, entry_name)
    if os.path.lexists(target):
        raise ValidationError(f"目标已存在：{entry_name}")
    os.mkdir(target, 0o755)
    if sc == "user":
        cfg.chown_fn(target, uid, gid)
    return {"created": True, "path": target, "entry": _entry_info(target, root, {}, {})}


def files_touch(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    parent_path: Any,
    name: Any,
    content: str = "",
) -> dict[str, Any]:
    sc, root, uid, gid = _resolve_root(scope, username)
    entry_name = validate_file_entry_name(name)
    parent = _resolve_path(sc, root, parent_path, follow_leaf=True)
    if sc == "system":
        _assert_not_pseudo_fs(parent)
    if not os.path.isdir(parent):
        raise ValidationError("父目录不存在")
    target = os.path.join(parent, entry_name)
    if os.path.lexists(target):
        raise ValidationError(f"文件已存在：{entry_name}")
    atomic_write_text(
        target,
        content or "",
        mode=0o644,
        uid=uid,
        gid=gid,
        chown_fn=cfg.chown_fn,
    )
    return {"created": True, "path": target, "entry": _entry_info(target, root, {}, {})}


def files_rename(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    src_path: Any,
    dst_path: Any,
    overwrite: bool = False,
) -> dict[str, Any]:
    sc, root, _, _ = _resolve_root(scope, username)
    src = _resolve_path(sc, root, src_path, follow_leaf=False)
    dst = _resolve_path(sc, root, dst_path, follow_leaf=False)
    if src == root or dst == root:
        raise ValidationError("不可移动或覆盖根目录")
    if sc == "system":
        _assert_not_protected(src, "移动/重命名")
        _assert_not_protected(dst, "覆盖")
    if not os.path.lexists(src):
        raise ValidationError("源文件或目录不存在")
    if src == dst:
        return {"renamed": True, "path": dst, "entry": _entry_info(dst, root, {}, {})}
    if os.path.isdir(src) and not os.path.islink(src):
        if dst.startswith(src + os.sep):
            raise ValidationError("不能将目录移动到自身子目录中")
    if os.path.lexists(dst):
        if not overwrite:
            raise ValidationError("目标路径已存在")
        if os.path.isdir(dst) and not os.path.islink(dst):
            raise ValidationError("不能直接覆盖已存在的目录")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.move(src, dst)
    return {"renamed": True, "path": dst, "entry": _entry_info(dst, root, {}, {})}


def files_copy(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    src_path: Any,
    dst_path: Any,
) -> dict[str, Any]:
    sc, root, uid, gid = _resolve_root(scope, username)
    src = _resolve_path(sc, root, src_path, follow_leaf=False)
    dst = _resolve_path(sc, root, dst_path, follow_leaf=False)
    if sc == "system":
        _assert_not_pseudo_fs(src)
        _assert_not_protected(dst, "复制写入")
    if not os.path.lexists(src):
        raise ValidationError("源文件或目录不存在")
    if os.path.lexists(dst):
        raise ValidationError("目标路径已存在")
    if os.path.isdir(src) and not os.path.islink(src):
        if dst == src or dst.startswith(src + os.sep):
            raise ValidationError("不能将目录复制到自身子目录中")
        shutil.copytree(src, dst, symlinks=True)
    elif os.path.islink(src):
        os.symlink(os.readlink(src), dst)
    else:
        shutil.copy2(src, dst)
    if sc == "user":
        _chown_tree(cfg, dst, uid, gid)
    return {"copied": True, "path": dst, "entry": _entry_info(dst, root, {}, {})}


def files_delete(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    paths: Any,
) -> dict[str, Any]:
    sc, root, _, _ = _resolve_root(scope, username)
    if isinstance(paths, str):
        raw_list = [paths]
    elif isinstance(paths, list) and paths:
        raw_list = paths
    else:
        raise ValidationError("请选择至少一个待删除的文件或目录")
    if len(raw_list) > 200:
        raise ValidationError("单次最多删除 200 个条目")

    resolved_targets: list[str] = []
    for raw in raw_list:
        target = _resolve_path(sc, root, raw, follow_leaf=False)
        if target == root:
            raise ValidationError("禁止删除根目录")
        if sc == "system":
            _assert_not_protected(target, "删除")
        if not os.path.lexists(target):
            continue
        resolved_targets.append(target)

    deleted: list[str] = []
    for target in resolved_targets:
        if not os.path.lexists(target):
            continue
        if os.path.isdir(target) and not os.path.islink(target):
            shutil.rmtree(target)
        else:
            os.unlink(target)
        deleted.append(target)
    return {"deleted": deleted, "count": len(deleted)}


def files_chmod(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    path: Any,
    mode: Any,
    recursive: bool = False,
) -> dict[str, Any]:
    sc, root, _, _ = _resolve_root(scope, username)
    mode_int = validate_chmod_mode(mode)
    target = _resolve_path(sc, root, path, follow_leaf=True)
    if target == root and sc == "system":
        raise ValidationError("禁止修改根目录权限")
    if sc == "system":
        _assert_not_protected(target, "权限修改")
    if not os.path.exists(target):
        raise ValidationError("目标路径不存在")

    os.chmod(target, mode_int)
    changed = 1
    if recursive and os.path.isdir(target):
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            for name in (*dirnames, *filenames):
                p = os.path.join(dirpath, name)
                if not os.path.islink(p):
                    os.chmod(p, mode_int)
                    changed += 1
    return {
        "ok": True,
        "path": target,
        "mode_octal": f"{mode_int:04o}",
        "changed": changed,
        "entry": _entry_info(target, root, {}, {}),
    }


def files_compress(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    paths: Any,
    dest_dir: Any,
    archive_name: Any,
    fmt: Any = "zip",
) -> dict[str, Any]:
    sc, root, uid, gid = _resolve_root(scope, username)
    arch_fmt = validate_archive_format(fmt)
    name = validate_file_entry_name(archive_name)
    if arch_fmt == "zip" and not name.lower().endswith(".zip"):
        name += ".zip"
    elif arch_fmt == "tar.gz" and not (
        name.lower().endswith(".tar.gz") or name.lower().endswith(".tgz")
    ):
        name += ".tar.gz"

    if not isinstance(paths, list) or not paths:
        raise ValidationError("请选择至少一个要压缩的文件或目录")
    if len(paths) > 200:
        raise ValidationError("单次最多选择 200 个条目压缩")

    dst_parent = _resolve_path(sc, root, dest_dir, follow_leaf=True)
    if sc == "system":
        _assert_not_pseudo_fs(dst_parent)
    if not os.path.isdir(dst_parent):
        raise ValidationError("目标目录不存在")
    dest_path = os.path.join(dst_parent, name)
    if os.path.lexists(dest_path):
        raise ValidationError(f"压缩包已存在：{name}")

    sources: list[str] = []
    for raw in paths:
        src = _resolve_path(sc, root, raw, follow_leaf=False)
        if sc == "system":
            _assert_not_pseudo_fs(src)
        if not os.path.lexists(src):
            raise ValidationError(f"待压缩路径不存在：{raw}")
        sources.append(src)

    tmp_path = os.path.join(dst_parent, f".upanel-arch-{os.urandom(6).hex()}.tmp")
    file_count = 0
    total_bytes = 0

    try:
        if arch_fmt == "zip":
            with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for src in sources:
                    base = os.path.basename(src.rstrip(os.sep)) or "root"
                    if os.path.isdir(src) and not os.path.islink(src):
                        for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
                            rel_dir = os.path.relpath(dirpath, os.path.dirname(src))
                            if not dirnames and not filenames:
                                zf.writestr(rel_dir.rstrip("/") + "/", "")
                            for fn in filenames:
                                full = os.path.join(dirpath, fn)
                                if os.path.islink(full):
                                    continue
                                file_count += 1
                                total_bytes += os.path.getsize(full)
                                if file_count > _MAX_ARCHIVE_FILES or total_bytes > _MAX_ARCHIVE_BYTES:
                                    raise ValidationError("待压缩内容超过安全上限（10000 文件 / 512 MiB）")
                                arcname = os.path.join(rel_dir, fn)
                                zf.write(full, arcname)
                    elif os.path.isfile(src):
                        file_count += 1
                        total_bytes += os.path.getsize(src)
                        if total_bytes > _MAX_ARCHIVE_BYTES:
                            raise ValidationError("待压缩内容超过 512 MiB 上限")
                        zf.write(src, base)
        else:
            with tarfile.open(tmp_path, "w:gz") as tf:
                for src in sources:
                    base = os.path.basename(src.rstrip(os.sep)) or "root"
                    if os.path.isdir(src) and not os.path.islink(src):
                        for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
                            rel_dir = os.path.relpath(dirpath, os.path.dirname(src))
                            tf.add(dirpath, arcname=rel_dir, recursive=False)
                            for fn in filenames:
                                full = os.path.join(dirpath, fn)
                                if os.path.islink(full):
                                    continue
                                file_count += 1
                                total_bytes += os.path.getsize(full)
                                if file_count > _MAX_ARCHIVE_FILES or total_bytes > _MAX_ARCHIVE_BYTES:
                                    raise ValidationError("待压缩内容超过安全上限（10000 文件 / 512 MiB）")
                                tf.add(full, arcname=os.path.join(rel_dir, fn), recursive=False)
                    elif os.path.isfile(src):
                        file_count += 1
                        total_bytes += os.path.getsize(src)
                        if total_bytes > _MAX_ARCHIVE_BYTES:
                            raise ValidationError("待压缩内容超过 512 MiB 上限")
                        tf.add(src, arcname=base, recursive=False)

        os.chmod(tmp_path, 0o644)
        if sc == "user":
            cfg.chown_fn(tmp_path, uid, gid)
        os.replace(tmp_path, dest_path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise

    return {
        "compressed": True,
        "path": dest_path,
        "files": file_count,
        "entry": _entry_info(dest_path, root, {}, {}),
    }


def files_extract(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    archive_path: Any,
    dest_dir: Any = "",
) -> dict[str, Any]:
    sc, root, uid, gid = _resolve_root(scope, username)
    src = _resolve_path(sc, root, archive_path, follow_leaf=True)
    if sc == "system":
        _assert_not_pseudo_fs(src)
    if not os.path.isfile(src):
        raise ValidationError("压缩包文件不存在")

    if dest_dir and str(dest_dir).strip():
        target_dir = _resolve_path(sc, root, dest_dir, follow_leaf=False)
        if sc == "system":
            _assert_not_pseudo_fs(target_dir)
        os.makedirs(target_dir, mode=0o755, exist_ok=True)
        if sc == "user":
            cfg.chown_fn(target_dir, uid, gid)
    else:
        target_dir = os.path.dirname(src)
    real_dest = os.path.realpath(target_dir)
    if not _is_within(real_dest, root):
        raise ValidationError("解压目标目录越界")

    extracted_count = 0
    extracted_bytes = 0
    low = src.lower()

    def _safe_dest_member(member_name: str) -> str | None:
        raw = member_name.replace("\\", "/")
        if raw.startswith("/"):
            raise ValidationError(f"压缩包包含非法绝对路径：{member_name}")
        cleaned = raw
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        if not cleaned or cleaned == ".":
            return None
        parts = [p for p in cleaned.split("/") if p and p != "."]
        if not parts or any(p == ".." for p in parts):
            raise ValidationError(f"压缩包包含非法越界路径：{member_name}")
        norm = os.path.normpath("/".join(parts))
        if norm in (".", "..") or norm.startswith("..") or os.path.isabs(norm):
            raise ValidationError(f"压缩包包含非法越界路径：{member_name}")
        full = os.path.join(real_dest, norm)
        real_parent = os.path.realpath(os.path.dirname(full))
        if not _is_within(real_parent, real_dest):
            raise ValidationError(f"压缩包路径逃逸目标目录：{member_name}")
        return full

    if low.endswith(".zip"):
        with zipfile.ZipFile(src, "r") as zf:
            for info in zf.infolist():
                out_path = _safe_dest_member(info.filename)
                if out_path is None:
                    continue
                extracted_count += 1
                extracted_bytes += max(0, info.file_size)
                if extracted_count > _MAX_ARCHIVE_FILES or extracted_bytes > _MAX_ARCHIVE_BYTES:
                    raise ValidationError("解压内容超过安全上限（10000 文件 / 512 MiB）")
                if info.is_dir():
                    os.makedirs(out_path, mode=0o755, exist_ok=True)
                    if sc == "user":
                        cfg.chown_fn(out_path, uid, gid)
                else:
                    os.makedirs(os.path.dirname(out_path), mode=0o755, exist_ok=True)
                    with zf.open(info, "r") as src_fh, open(out_path, "wb") as out_fh:
                        shutil.copyfileobj(src_fh, out_fh, length=131072)
                    os.chmod(out_path, 0o644)
                    if sc == "user":
                        _chown_tree(cfg, out_path, uid, gid)
    elif any(low.endswith(sfx) for sfx in (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tar")):
        with tarfile.open(src, "r:*") as tf:
            for member in tf.getmembers():
                out_path = _safe_dest_member(member.name)
                if out_path is None:
                    continue
                extracted_count += 1
                extracted_bytes += max(0, member.size)
                if extracted_count > _MAX_ARCHIVE_FILES or extracted_bytes > _MAX_ARCHIVE_BYTES:
                    raise ValidationError("解压内容超过安全上限（10000 文件 / 512 MiB）")
                if member.isdir():
                    os.makedirs(out_path, mode=0o755, exist_ok=True)
                    if sc == "user":
                        cfg.chown_fn(out_path, uid, gid)
                elif member.isfile():
                    os.makedirs(os.path.dirname(out_path), mode=0o755, exist_ok=True)
                    fobj = tf.extractfile(member)
                    if fobj is None:
                        continue
                    with fobj, open(out_path, "wb") as out_fh:
                        shutil.copyfileobj(fobj, out_fh, length=131072)
                    os.chmod(out_path, (member.mode & 0o777) or 0o644)
                    if sc == "user":
                        cfg.chown_fn(out_path, uid, gid)
                elif member.issym():
                    link = member.linkname
                    if os.path.isabs(link):
                        raise ValidationError(f"压缩包包含不安全的绝对软链接：{member.name}")
                    resolved_link = os.path.realpath(
                        os.path.join(os.path.dirname(out_path), link)
                    )
                    if not _is_within(resolved_link, real_dest):
                        raise ValidationError(f"压缩包软链接指向目录外部：{member.name}")
                    os.makedirs(os.path.dirname(out_path), mode=0o755, exist_ok=True)
                    if os.path.lexists(out_path):
                        os.unlink(out_path)
                    os.symlink(link, out_path)
                    if sc == "user":
                        try:
                            os.lchown(out_path, uid, gid)
                        except OSError:
                            pass
    else:
        raise ValidationError("仅支持解压 .zip / .tar.gz / .tgz / .tar.xz / .tar.bz2 / .tar 格式")

    if sc == "user":
        # Ensure intermediate newly-created directories belong to the user
        _chown_tree(cfg, real_dest, uid, gid)

    return {
        "extracted": True,
        "dest_dir": real_dest,
        "files": extracted_count,
    }


def _prune_stale_uploads() -> None:
    now = time.monotonic()
    stale_ids = [
        k for k, v in _UPLOADS.items() if now - float(v.get("updated_at", 0)) > _UPLOAD_TTL_SEC
    ]
    for k in stale_ids:
        item = _UPLOADS.pop(k, None)
        if item:
            try:
                if os.path.exists(item["tmp_path"]):
                    os.unlink(item["tmp_path"])
            except OSError:
                pass


def files_upload_begin(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    dir_path: Any,
    filename: Any,
    overwrite: bool = True,
) -> dict[str, Any]:
    sc, root, uid, gid = _resolve_root(scope, username)
    fname = validate_file_entry_name(filename)
    parent = _resolve_path(sc, root, dir_path, follow_leaf=True)
    if sc == "system":
        _assert_not_pseudo_fs(parent)
    if not os.path.isdir(parent):
        raise ValidationError("上传目标目录不存在")
    dest_path = os.path.join(parent, fname)
    if sc == "system":
        _assert_not_protected(dest_path, "上传覆盖")
    if os.path.isdir(dest_path):
        raise ValidationError(f"存在同名目录，无法上传覆盖：{fname}")
    if os.path.lexists(dest_path) and not overwrite:
        raise ValidationError(f"文件已存在：{fname}")

    upload_id = uuid.uuid4().hex
    tmp_path = os.path.join(parent, f".upanel-upload-{upload_id}.part")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)

    with _UPLOAD_LOCK:
        _prune_stale_uploads()
        _UPLOADS[upload_id] = {
            "scope": sc,
            "root": root,
            "uid": uid,
            "gid": gid,
            "dest_path": dest_path,
            "tmp_path": tmp_path,
            "size": 0,
            "updated_at": time.monotonic(),
        }
    return {"upload_id": upload_id, "dest_path": dest_path}


def files_upload_chunk(
    cfg: WorkerConfig, *, upload_id: Any, data_b64: Any
) -> dict[str, Any]:
    if not isinstance(upload_id, str) or not upload_id:
        raise ValidationError("Missing upload_id")
    if not isinstance(data_b64, str):
        raise ValidationError("Missing chunk data")
    try:
        raw = base64.b64decode(data_b64, validate=True)
    except Exception as exc:
        raise ValidationError("Malformed base64 chunk") from exc
    if len(raw) > _MAX_CHUNK_BYTES:
        raise ValidationError("Chunk exceeds maximum size")

    with _UPLOAD_LOCK:
        sess = _UPLOADS.get(upload_id)
        if sess is None:
            raise ValidationError("上传会话已失效，请重新上传")
        new_size = int(sess["size"]) + len(raw)
        if new_size > _MAX_UPLOAD_BYTES:
            raise ValidationError(
                f"上传文件超过上限（{_MAX_UPLOAD_BYTES // (1024 * 1024)} MiB）"
            )
        with open(sess["tmp_path"], "ab") as fh:
            fh.write(raw)
        sess["size"] = new_size
        sess["updated_at"] = time.monotonic()
    return {"ok": True, "size": new_size}


def files_upload_finish(cfg: WorkerConfig, *, upload_id: Any) -> dict[str, Any]:
    if not isinstance(upload_id, str) or not upload_id:
        raise ValidationError("Missing upload_id")
    with _UPLOAD_LOCK:
        sess = _UPLOADS.pop(upload_id, None)
    if sess is None:
        raise ValidationError("上传会话不存在或已超时")

    tmp_path = sess["tmp_path"]
    dest_path = sess["dest_path"]
    try:
        os.chmod(tmp_path, 0o644)
        if sess["scope"] == "user":
            cfg.chown_fn(tmp_path, sess["uid"], sess["gid"])
        os.replace(tmp_path, dest_path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return {
        "uploaded": True,
        "path": dest_path,
        "size": sess["size"],
        "entry": _entry_info(dest_path, sess["root"], {}, {}),
    }


def files_upload_abort(cfg: WorkerConfig, *, upload_id: Any) -> dict[str, Any]:
    if isinstance(upload_id, str):
        with _UPLOAD_LOCK:
            sess = _UPLOADS.pop(upload_id, None)
        if sess:
            try:
                if os.path.exists(sess["tmp_path"]):
                    os.unlink(sess["tmp_path"])
            except OSError:
                pass
    return {"aborted": True}


def files_read_chunk(
    cfg: WorkerConfig,
    *,
    scope: Any,
    username: Any = None,
    path: Any,
    offset: Any = 0,
    length: Any = _MAX_CHUNK_BYTES,
) -> dict[str, Any]:
    sc, root, _, _ = _resolve_root(scope, username)
    target = _resolve_path(sc, root, path, follow_leaf=True)
    if sc == "system":
        _assert_not_pseudo_fs(target)
    if not os.path.isfile(target):
        raise ValidationError("下载目标不是普通文件")

    off = max(0, int(offset))
    req_len = max(1, min(_MAX_CHUNK_BYTES, int(length)))
    total_size = os.path.getsize(target)
    with open(target, "rb") as fh:
        fh.seek(off)
        data = fh.read(req_len)
    eof = (off + len(data)) >= total_size or len(data) == 0
    return {
        "data_b64": base64.b64encode(data).decode("ascii"),
        "bytes_read": len(data),
        "offset": off,
        "total_size": total_size,
        "eof": eof,
    }
