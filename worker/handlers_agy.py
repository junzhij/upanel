"""Per-user isolated agy-cli binary provisioning, version management, and settings.json.

SECURITY INVARIANT: This module NEVER opens or reads OAuth token files. It only
calls os.lstat() to check whether a non-empty token file exists.
"""

from __future__ import annotations

import datetime
import fcntl
import hashlib
import json
import os
import platform
import pty
import pwd
import re
import select
import shutil
import signal
import struct
import subprocess
import tarfile
import termios
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any

from shared.validators import (
    MAX_SETTINGS_JSON_BYTES,
    ValidationError,
    parse_agy_version_key,
    validate_agy_version,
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
_VER_SEARCH_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9._-]+)?")
_CHANGELOG_HEAD_RE = re.compile(r"^([0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9._-]+)?):\s*$")
_SHA512_RE = re.compile(r"^[0-9a-fA-F]{128}$")

_ALLOWED_DOWNLOAD_PREFIXES = (
    "https://storage.googleapis.com/antigravity-public/",
    "https://antigravity.google/",
)
_MAX_ARCHIVE_BYTES = 600 * 1024 * 1024  # 600 MiB ceiling
_MAX_BINARY_BYTES = 1024 * 1024 * 1024  # 1 GiB ceiling
_UPSTREAM_CACHE_TTL_SEC = 300.0
_LOGIN_TTL_SEC = 600.0
_MAX_LOGIN_SESSIONS = 20

_BASHRC_AU_BEGIN = "# >>> upanel agy auto-update >>>"
_BASHRC_AU_END = "# <<< upanel agy auto-update <<<"
_BASHRC_AU_LOCK_SNIPPET = (
    f"{_BASHRC_AU_BEGIN}\n"
    'export AGY_CLI_DISABLE_AUTO_UPDATE="1"\n'
    f"{_BASHRC_AU_END}\n"
)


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

_CACHE_LOCK = threading.Lock()
_BIN_VERSION_CACHE: dict[tuple[int, int, int, int], str] = {}
_UPSTREAM_CACHE: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
_PULL_LOCK = threading.Lock()


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def _versions_root(cfg: WorkerConfig) -> str:
    if cfg.agy_versions_dir:
        return cfg.agy_versions_dir
    seed_parent = os.path.dirname(cfg.agy_seed_bin) or "/opt/upanel/assets"
    return os.path.join(seed_parent, "agy-versions")


def detect_agy_platform() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        os_tag = "darwin"
    elif sys_name == "linux":
        os_tag = "linux"
    else:
        raise RuntimeError(f"Unsupported operating system for agy-cli: {sys_name}")

    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    else:
        raise RuntimeError(f"Unsupported CPU architecture for agy-cli: {machine}")

    if os_tag == "linux":
        if os.path.isfile("/lib/libc.musl-x86_64.so.1") or os.path.isfile(
            "/lib/libc.musl-aarch64.so.1"
        ):
            return f"linux_{arch}_musl"
    return f"{os_tag}_{arch}"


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
    expired = [
        sid
        for sid, s in _LOGIN_SESSIONS.items()
        if s.expires_at <= now or s.proc.poll() is not None
    ]
    for sid in expired:
        sess = _LOGIN_SESSIONS.pop(sid, None)
        if sess is not None:
            _close_login_session(sess)


def _user_env(
    pw: pwd.struct_passwd,
    *,
    include_systemd: bool = False,
    disable_auto_update: bool = False,
) -> dict[str, str]:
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
    if disable_auto_update:
        env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "1"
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


def _is_auto_update_disabled(pw: pwd.struct_passwd) -> bool:
    bashrc = os.path.join(pw.pw_dir, ".bashrc")
    if os.path.islink(bashrc) or not os.path.isfile(bashrc):
        return False
    try:
        with open(bashrc, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read(262_144)
    except OSError:
        return False
    return _BASHRC_AU_BEGIN in content and "AGY_CLI_DISABLE_AUTO_UPDATE" in content


def _write_rc_dropin(cfg: WorkerConfig, pw: pwd.struct_passwd, *, disable_auto_update: bool) -> None:
    dropin_dir = _safe_subdir_chain(
        cfg,
        pw.pw_dir,
        (".config", "systemd", "user", "antigravity-cli-daemon.service.d"),
        pw.pw_uid,
        pw.pw_gid,
        0o755,
    )
    lines = [
        "[Service]",
        'Environment="SSH_CONNECTION=127.0.0.1 1 127.0.0.1 22"',
    ]
    if disable_auto_update:
        lines.append('Environment="AGY_CLI_DISABLE_AUTO_UPDATE=1"')
    atomic_write_text(
        os.path.join(dropin_dir, "upanel-headless.conf"),
        "\n".join(lines) + "\n",
        mode=0o644,
        uid=pw.pw_uid,
        gid=pw.pw_gid,
        chown_fn=cfg.chown_fn,
    )


def _set_user_auto_update_files(
    cfg: WorkerConfig, pw: pwd.struct_passwd, *, enabled: bool
) -> None:
    bashrc = os.path.join(pw.pw_dir, ".bashrc")
    if os.path.islink(bashrc):
        raise ValidationError("Refusing to edit symlinked .bashrc")
    existing = ""
    if os.path.isfile(bashrc):
        with open(bashrc, "r", encoding="utf-8", errors="replace") as fh:
            existing = fh.read()

    has_block = _BASHRC_AU_BEGIN in existing and _BASHRC_AU_END in existing
    if not enabled:
        if has_block:
            before, rest = existing.split(_BASHRC_AU_BEGIN, 1)
            _, after = rest.split(_BASHRC_AU_END, 1)
            updated = before.rstrip("\n") + "\n\n" + _BASHRC_AU_LOCK_SNIPPET + after.lstrip("\n")
        else:
            sep = "\n\n" if existing and not existing.endswith("\n\n") else ""
            updated = existing.rstrip("\n") + sep + _BASHRC_AU_LOCK_SNIPPET
        atomic_write_text(
            bashrc,
            updated,
            mode=0o644,
            uid=pw.pw_uid,
            gid=pw.pw_gid,
            chown_fn=cfg.chown_fn,
        )
    elif has_block:
        before, rest = existing.split(_BASHRC_AU_BEGIN, 1)
        _, after = rest.split(_BASHRC_AU_END, 1)
        cleaned = (before.rstrip("\n") + "\n\n" + after.lstrip("\n")).strip("\n")
        updated = (cleaned + "\n") if cleaned else ""
        atomic_write_text(
            bashrc,
            updated,
            mode=0o644,
            uid=pw.pw_uid,
            gid=pw.pw_gid,
            chown_fn=cfg.chown_fn,
        )

    dropin_file = os.path.join(
        pw.pw_dir,
        ".config",
        "systemd",
        "user",
        "antigravity-cli-daemon.service.d",
        "upanel-headless.conf",
    )
    if not enabled or os.path.isfile(dropin_file):
        _write_rc_dropin(cfg, pw, disable_auto_update=not enabled)


def _copy_binary_atomic(
    cfg: WorkerConfig,
    src_bin: str,
    dst_bin: str,
    *,
    uid: int = 0,
    gid: int = 0,
    mode: int = 0o755,
) -> None:
    if os.path.islink(dst_bin):
        raise ValidationError(f"Refusing to overwrite symlink '{dst_bin}'")
    parent = os.path.dirname(dst_bin) or "."
    os.makedirs(parent, mode=0o755, exist_ok=True)
    tmp = os.path.join(parent, f".agy.tmp.{os.urandom(6).hex()}")
    try:
        proc = cfg.cmd_runner(["cp", "--reflink=auto", src_bin, tmp], timeout=120.0)
        if proc.returncode != 0:
            raise RuntimeError(f"cp failed: {(proc.stderr or proc.stdout).strip()}")
        if not os.path.exists(tmp) and os.path.isfile(src_bin):
            shutil.copyfile(src_bin, tmp)
        os.chmod(tmp, mode)
        cfg.chown_fn(tmp, uid, gid)
        os.replace(tmp, dst_bin)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _probe_binary_version(
    cfg: WorkerConfig,
    bin_path: str,
    *,
    uname: str | None = None,
    pw: pwd.struct_passwd | None = None,
) -> str:
    if os.path.islink(bin_path) or not (os.path.isfile(bin_path) and os.access(bin_path, os.X_OK)):
        return ""
    try:
        st = os.lstat(bin_path)
    except OSError:
        return ""
    cache_key = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
    with _CACHE_LOCK:
        cached = _BIN_VERSION_CACHE.get(cache_key)
    if cached:
        return cached

    if uname and pw is not None:
        argv = run_as_user_argv(
            uname,
            [bin_path, "--version"],
            _user_env(pw, disable_auto_update=True),
        )
        proc = cfg.cmd_runner(argv, timeout=10.0)
    else:
        proc = cfg.cmd_runner(
            [bin_path, "--version"],
            timeout=10.0,
            env={
                "HOME": "/tmp",
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "AGY_CLI_DISABLE_AUTO_UPDATE": "1",
            },
        )
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return ""
    first_line = _strip_ansi(proc.stdout).strip().splitlines()[0].strip()
    m = _VER_SEARCH_RE.search(first_line)
    ver = m.group(0) if m else first_line
    if ver:
        with _CACHE_LOCK:
            if len(_BIN_VERSION_CACHE) >= 256:
                _BIN_VERSION_CACHE.clear()
            _BIN_VERSION_CACHE[cache_key] = ver
    return ver


def _ensure_seed_cataloged(cfg: WorkerConfig) -> str:
    """Ensure the active seed binary (if present) is registered in agy_versions_dir."""
    if not os.path.isfile(cfg.agy_seed_bin) or os.path.islink(cfg.agy_seed_bin):
        return ""
    seed_ver = _probe_binary_version(cfg, cfg.agy_seed_bin)
    if not seed_ver:
        return ""
    try:
        clean_ver = validate_agy_version(seed_ver)
    except ValidationError:
        return seed_ver

    vroot = _versions_root(cfg)
    ver_dir = os.path.join(vroot, clean_ver)
    ver_bin = os.path.join(ver_dir, "agy")
    meta_path = os.path.join(ver_dir, "meta.json")
    if os.path.isfile(ver_bin) and not os.path.islink(ver_bin):
        return clean_ver

    try:
        os.makedirs(ver_dir, mode=0o755, exist_ok=True)
        _copy_binary_atomic(cfg, cfg.agy_seed_bin, ver_bin, uid=0, gid=0, mode=0o755)
        st = os.lstat(ver_bin)
        meta = {
            "version": clean_ver,
            "size": st.st_size,
            "sha512": "",
            "source": "seed",
            "installed_at": datetime.datetime.fromtimestamp(
                st.st_mtime, tz=datetime.timezone.utc
            )
            .replace(microsecond=0)
            .isoformat(),
        }
        atomic_write_text(
            meta_path,
            json.dumps(meta, indent=2) + "\n",
            mode=0o644,
            uid=0,
            gid=0,
            chown_fn=cfg.chown_fn,
        )
    except OSError:
        # Non-fatal if running in an unprivileged read-only test fixture
        pass
    return clean_ver


def _list_local_versions(cfg: WorkerConfig) -> tuple[str, list[dict[str, Any]]]:
    default_ver = _ensure_seed_cataloged(cfg)
    vroot = _versions_root(cfg)
    items: list[dict[str, Any]] = []
    if os.path.isdir(vroot) and not os.path.islink(vroot):
        for entry in os.listdir(vroot):
            if entry.startswith("."):
                continue
            try:
                ver = validate_agy_version(entry)
            except ValidationError:
                continue
            vdir = os.path.join(vroot, entry)
            vbin = os.path.join(vdir, "agy")
            if os.path.islink(vdir) or os.path.islink(vbin) or not os.path.isfile(vbin):
                continue
            try:
                st = os.lstat(vbin)
            except OSError:
                continue
            meta: dict[str, Any] = {}
            meta_file = os.path.join(vdir, "meta.json")
            if os.path.isfile(meta_file) and not os.path.islink(meta_file):
                try:
                    with open(meta_file, "r", encoding="utf-8") as fh:
                        loaded = json.load(fh)
                        if isinstance(loaded, dict):
                            meta = loaded
                except Exception:
                    meta = {}
            items.append(
                {
                    "version": ver,
                    "is_default": ver == default_ver,
                    "size": int(st.st_size),
                    "sha512": str(meta.get("sha512") or ""),
                    "source": str(meta.get("source") or "local"),
                    "installed_at": str(
                        meta.get("installed_at")
                        or datetime.datetime.fromtimestamp(
                            st.st_mtime, tz=datetime.timezone.utc
                        )
                        .replace(microsecond=0)
                        .isoformat()
                    ),
                }
            )
    items.sort(key=lambda x: parse_agy_version_key(x["version"]), reverse=True)
    return default_ver, items


def _fetch_json_url(url: str, *, timeout: float = 10.0) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "upanel-worker/0.1", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(1_048_576)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Manifest payload is not a JSON object")
    return data


def check_upstream_manifest(cfg: WorkerConfig, *, force: bool = False) -> dict[str, Any]:
    try:
        plat = detect_agy_platform()
    except Exception as exc:
        return {
            "ok": False,
            "platform": "",
            "latest_version": "",
            "url": "",
            "sha512": "",
            "checked_at": _utc_now_iso(),
            "error": str(exc),
        }

    base = cfg.agy_manifest_base_url.rstrip("/")
    cache_key = (base, plat)
    now = time.monotonic()
    if not force:
        with _CACHE_LOCK:
            hit = _UPSTREAM_CACHE.get(cache_key)
            if hit and (now - hit[0]) < _UPSTREAM_CACHE_TTL_SEC:
                return dict(hit[1])

    prev_ver = ""
    with _CACHE_LOCK:
        old = _UPSTREAM_CACHE.get(cache_key)
        if old:
            prev_ver = str(old[1].get("latest_version") or "")

    manifest_url = f"{base}/manifests/{plat}.json"
    try:
        data = _fetch_json_url(manifest_url, timeout=10.0)
        ver = validate_agy_version(data.get("version"))
        dl_url = str(data.get("url") or "").strip()
        sha512 = str(data.get("sha512") or "").strip().lower()
        if not any(dl_url.startswith(pref) for pref in _ALLOWED_DOWNLOAD_PREFIXES):
            raise ValueError("Manifest download URL is outside official allowlist")
        if not _SHA512_RE.fullmatch(sha512):
            raise ValueError("Manifest sha512 checksum is invalid")
        info = {
            "ok": True,
            "platform": plat,
            "latest_version": ver,
            "url": dl_url,
            "sha512": sha512,
            "checked_at": _utc_now_iso(),
            "error": "",
        }
        with _CACHE_LOCK:
            _UPSTREAM_CACHE[cache_key] = (now, info)
        return dict(info)
    except Exception as exc:
        return {
            "ok": False,
            "platform": plat,
            "latest_version": prev_ver,
            "url": "",
            "sha512": "",
            "checked_at": _utc_now_iso(),
            "error": str(exc),
        }


def _get_cached_upstream(cfg: WorkerConfig) -> dict[str, Any]:
    try:
        plat = detect_agy_platform()
    except Exception:
        plat = ""
    base = cfg.agy_manifest_base_url.rstrip("/")
    with _CACHE_LOCK:
        hit = _UPSTREAM_CACHE.get((base, plat))
        if hit:
            return dict(hit[1])
    return {
        "ok": False,
        "platform": plat,
        "latest_version": "",
        "url": "",
        "sha512": "",
        "checked_at": "",
        "error": "",
    }


def _download_to_file_sha512(url: str, dst_path: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "upanel-worker/0.1"})
    h = hashlib.sha512()
    total = 0
    with urllib.request.urlopen(req, timeout=180.0) as resp, open(dst_path, "wb") as out:
        while True:
            chunk = resp.read(262_144)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_ARCHIVE_BYTES:
                raise RuntimeError("Upstream archive exceeds maximum allowed size")
            h.update(chunk)
            out.write(chunk)
    return h.hexdigest().lower()


def _extract_agy_tarball(archive_path: str, dst_bin_path: str) -> None:
    with tarfile.open(archive_path, "r:gz") as tf:
        target_member: tarfile.TarInfo | None = None
        for m in tf.getmembers():
            norm_name = os.path.normpath(m.name).lstrip("./")
            if norm_name in ("antigravity", "agy"):
                if not m.isfile() or m.issym() or m.islnk():
                    raise RuntimeError("Refusing non-regular binary member in archive")
                if m.size <= 0 or m.size > _MAX_BINARY_BYTES:
                    raise RuntimeError("Archive binary member has invalid size")
                target_member = m
                break
        if target_member is None:
            raise RuntimeError("Could not find 'antigravity' binary inside upstream archive")
        reader = tf.extractfile(target_member)
        if reader is None:
            raise RuntimeError("Failed to read binary stream from archive")
        with reader, open(dst_bin_path, "wb") as out:
            shutil.copyfileobj(reader, out, length=262_144)


def agy_versions_list(
    cfg: WorkerConfig,
    *,
    check_upstream: bool = False,
    force_check: bool = False,
    usernames: Any = None,
) -> dict[str, Any]:
    default_ver, versions = _list_local_versions(cfg)
    upstream = (
        check_upstream_manifest(cfg, force=force_check)
        if check_upstream
        else _get_cached_upstream(cfg)
    )
    cached_set = {v["version"] for v in versions}
    latest_up = str(upstream.get("latest_version") or "")
    upstream_summary = {
        "ok": bool(upstream.get("ok")),
        "platform": str(upstream.get("platform") or ""),
        "latest_version": latest_up,
        "cached": bool(latest_up and latest_up in cached_set),
        "update_available": bool(
            latest_up
            and (
                not default_ver
                or parse_agy_version_key(latest_up) > parse_agy_version_key(default_ver)
            )
        ),
        "checked_at": str(upstream.get("checked_at") or ""),
        "error": str(upstream.get("error") or ""),
    }

    user_versions: list[dict[str, Any]] = []
    if isinstance(usernames, list):
        for raw_u in usernames[:200]:
            try:
                uname = validate_username(raw_u, allow_reserved=True)
                pw = pwd.getpwnam(uname)
            except (ValidationError, KeyError):
                continue
            ub = os.path.join(pw.pw_dir, ".local", "bin", "agy")
            inst = os.path.isfile(ub) and not os.path.islink(ub) and os.access(ub, os.X_OK)
            uver = _probe_binary_version(cfg, ub, uname=uname, pw=pw) if inst else ""
            user_versions.append(
                {
                    "username": uname,
                    "installed": inst,
                    "version": uver,
                    "auto_update": not _is_auto_update_disabled(pw),
                }
            )

    return {
        "default_version": default_ver,
        "seed_present": os.path.isfile(cfg.agy_seed_bin),
        "versions_dir": _versions_root(cfg),
        "versions": versions,
        "upstream": upstream_summary,
        "user_versions": user_versions,
    }


def agy_versions_set_default(cfg: WorkerConfig, version: Any) -> dict[str, Any]:
    ver = validate_agy_version(version)
    _ensure_seed_cataloged(cfg)
    vbin = os.path.join(_versions_root(cfg), ver, "agy")
    if os.path.islink(vbin) or not (os.path.isfile(vbin) and os.access(vbin, os.X_OK)):
        raise ValidationError(f"版本 {ver} 不存在于宿主机版本库中")
    _copy_binary_atomic(cfg, vbin, cfg.agy_seed_bin, uid=0, gid=0, mode=0o755)
    return agy_versions_list(cfg, check_upstream=False)


def agy_versions_remove(cfg: WorkerConfig, version: Any) -> dict[str, Any]:
    ver = validate_agy_version(version)
    default_ver, _ = _list_local_versions(cfg)
    if ver == default_ver:
        raise ValidationError(f"版本 {ver} 当前为平台默认版本，请先切换默认版本后再删除")
    vdir = os.path.join(_versions_root(cfg), ver)
    if os.path.islink(vdir) or not os.path.isdir(vdir):
        raise ValidationError(f"版本 {ver} 不存在于宿主机版本库中")
    shutil.rmtree(vdir)
    return agy_versions_list(cfg, check_upstream=False)


def agy_versions_pull(cfg: WorkerConfig, *, set_default: bool = True) -> dict[str, Any]:
    with _PULL_LOCK:
        logs: list[str] = []
        _ensure_seed_cataloged(cfg)
        manifest = check_upstream_manifest(cfg, force=True)
        if not manifest.get("ok"):
            raise RuntimeError(f"获取官方版本清单失败: {manifest.get('error') or '未知错误'}")

        ver = validate_agy_version(manifest["latest_version"])
        dl_url = str(manifest["url"])
        expected_sha = str(manifest["sha512"]).lower()
        plat = str(manifest["platform"])
        logs.append(f"Detected platform {plat}, official latest version: {ver}")

        vroot = _versions_root(cfg)
        os.makedirs(vroot, mode=0o755, exist_ok=True)
        ver_dir = os.path.join(vroot, ver)
        ver_bin = os.path.join(ver_dir, "agy")
        meta_path = os.path.join(ver_dir, "meta.json")

        if os.path.isfile(ver_bin) and not os.path.islink(ver_bin) and os.access(ver_bin, os.X_OK):
            logs.append(f"Version {ver} is already cached at {ver_bin}")
        else:
            staging_dir = os.path.join(vroot, f".staging.{os.urandom(6).hex()}")
            os.makedirs(staging_dir, mode=0o700, exist_ok=True)
            try:
                is_tgz = ".tar.gz" in dl_url
                payload_path = os.path.join(
                    staging_dir, "agy.tar.gz" if is_tgz else "agy.bin"
                )
                logs.append(f"Downloading {dl_url} ...")
                actual_sha = _download_to_file_sha512(dl_url, payload_path)
                if actual_sha != expected_sha:
                    raise RuntimeError(
                        f"SHA-512 校验失败 (expected {expected_sha[:16]}..., got {actual_sha[:16]}...)"
                    )
                logs.append("SHA-512 checksum verified.")

                extracted_path = os.path.join(staging_dir, "agy.extracted")
                if is_tgz:
                    _extract_agy_tarball(payload_path, extracted_path)
                else:
                    os.replace(payload_path, extracted_path)
                os.chmod(extracted_path, 0o755)

                probed = _probe_binary_version(cfg, extracted_path)
                if not probed:
                    raise RuntimeError("下载的二进制无法在当前主机执行 --version 校验")
                logs.append(f"Verified executable binary (--version -> {probed}).")

                os.makedirs(ver_dir, mode=0o755, exist_ok=True)
                _copy_binary_atomic(cfg, extracted_path, ver_bin, uid=0, gid=0, mode=0o755)
                st = os.lstat(ver_bin)
                meta = {
                    "version": ver,
                    "size": st.st_size,
                    "sha512": expected_sha,
                    "source": "upstream",
                    "platform": plat,
                    "installed_at": _utc_now_iso(),
                }
                atomic_write_text(
                    meta_path,
                    json.dumps(meta, indent=2) + "\n",
                    mode=0o644,
                    uid=0,
                    gid=0,
                    chown_fn=cfg.chown_fn,
                )
                logs.append(f"Cached version {ver} into {ver_bin}")
            finally:
                shutil.rmtree(staging_dir, ignore_errors=True)

        if set_default or not os.path.isfile(cfg.agy_seed_bin):
            _copy_binary_atomic(cfg, ver_bin, cfg.agy_seed_bin, uid=0, gid=0, mode=0o755)
            logs.append(f"Updated default platform seed binary to {ver}")

        res = agy_versions_list(cfg, check_upstream=False)
        res["pulled_version"] = ver
        res["log"] = "\n".join(logs)
        return res


def agy_status(
    cfg: WorkerConfig,
    username: Any,
    *,
    check_upstream: bool = False,
    force_check: bool = False,
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    pw = pwd.getpwnam(uname)
    bin_path = os.path.join(pw.pw_dir, ".local", "bin", "agy")
    settings_path = os.path.join(
        pw.pw_dir, ".gemini", "antigravity-cli", "settings.json"
    )
    installed = (
        os.path.isfile(bin_path)
        and not os.path.islink(bin_path)
        and os.access(bin_path, os.X_OK)
    )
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
    if installed:
        version = _probe_binary_version(cfg, bin_path, uname=uname, pw=pw)

        p_login = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                [bin_path, "login", "--status"],
                _user_env(pw, disable_auto_update=True),
            ),
            timeout=10.0,
        )
        login_out = _strip_ansi(
            (p_login.stdout or "") + "\n" + (p_login.stderr or "")
        ).strip()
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
                    _user_env(pw, include_systemd=True, disable_auto_update=True),
                ),
                timeout=10.0,
            )
            remote_control = parse_remote_control_status(
                (p_rc.stdout or "") + "\n" + (p_rc.stderr or ""),
                p_rc.returncode,
            )

    catalog = agy_versions_list(
        cfg, check_upstream=check_upstream, force_check=force_check
    )
    avail = [v["version"] for v in catalog["versions"]]
    default_ver = catalog["default_version"]
    upstream_ver = catalog["upstream"]["latest_version"]

    candidates = [v for v in [upstream_ver, default_ver, *avail] if v]
    best_ver = ""
    if candidates:
        best_ver = max(candidates, key=parse_agy_version_key)

    update_available = False
    if installed and version and best_ver:
        try:
            update_available = parse_agy_version_key(best_ver) > parse_agy_version_key(
                version
            )
        except Exception:
            update_available = False

    with _LOGIN_LOCK:
        _prune_login_sessions_locked(time.monotonic())
        pending = any(s.username == uname for s in _LOGIN_SESSIONS.values())

    return {
        "username": uname,
        "status": "ready" if installed else "not_installed",
        "installed": installed,
        "version": version,
        "default_version": default_ver,
        "latest_version": best_ver,
        "upstream_version": upstream_ver,
        "available_versions": avail,
        "update_available": update_available,
        "auto_update": not _is_auto_update_disabled(pw),
        "logged_in": logged_in,
        "account_info": account_info,
        "login_pending": pending,
        "remote_control": remote_control,
        "binary_path": bin_path,
        "settings_exists": os.path.isfile(settings_path)
        and not os.path.islink(settings_path),
    }


def agy_install(
    cfg: WorkerConfig,
    username: Any,
    *,
    overwrite: bool = False,
    version: Any = "",
    pin_version: bool | None = None,
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if uname == "root":
        raise ValidationError("Refusing to install agy for root")

    req_ver = ""
    if isinstance(version, str) and version.strip():
        req_ver = validate_agy_version(version, allow_latest=True)

    pw = pwd.getpwnam(uname)
    logs: list[str] = []

    bin_dir = _safe_subdir_chain(
        cfg, pw.pw_dir, (".local", "bin"), pw.pw_uid, pw.pw_gid, 0o755
    )
    dst = os.path.join(bin_dir, "agy")
    if os.path.islink(dst):
        raise ValidationError("Refusing to overwrite symlinked agy binary")

    # Capture active remote-control state before swapping binary so we can restart it
    was_rc_active = False
    prev_rc_name = ""
    if os.path.isfile(dst) and os.access(dst, os.X_OK) and os.path.exists(f"/run/user/{pw.pw_uid}/bus"):
        p_rc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                [dst, "remote-control", "status"],
                _user_env(pw, include_systemd=True, disable_auto_update=True),
            ),
            timeout=10.0,
        )
        rc_info = parse_remote_control_status(
            (p_rc.stdout or "") + "\n" + (p_rc.stderr or ""), p_rc.returncode
        )
        was_rc_active = bool(rc_info.get("active"))
        prev_rc_name = str(rc_info.get("instance_name") or "")

    _ensure_seed_cataloged(cfg)
    src_bin = ""
    ran_self_update = False

    if req_ver == "latest":
        overwrite = True
        manifest = check_upstream_manifest(cfg, force=True)
        if manifest.get("ok") and manifest.get("latest_version"):
            target_ver = manifest["latest_version"]
            candidate = os.path.join(_versions_root(cfg), target_ver, "agy")
            if not (os.path.isfile(candidate) and not os.path.islink(candidate)):
                pull_res = agy_versions_pull(
                    cfg, set_default=not os.path.isfile(cfg.agy_seed_bin)
                )
                if pull_res.get("log"):
                    logs.append(str(pull_res["log"]))
            src_bin = candidate
        elif os.path.isfile(dst) and os.access(dst, os.X_OK):
            logs.append("Upstream manifest unreachable; running 'agy update' directly...")
            p_up = cfg.cmd_runner(
                run_as_user_argv(uname, [dst, "update"], _user_env(pw)),
                timeout=180.0,
            )
            up_out = _strip_ansi((p_up.stdout or "") + "\n" + (p_up.stderr or "")).strip()
            if up_out:
                logs.append(up_out)
            if p_up.returncode != 0:
                raise RuntimeError(f"agy update failed: {up_out}")
            ran_self_update = True
        else:
            _, cached_list = _list_local_versions(cfg)
            if cached_list:
                src_bin = os.path.join(_versions_root(cfg), cached_list[0]["version"], "agy")
                logs.append(
                    f"Upstream unreachable; falling back to highest cached version {cached_list[0]['version']}"
                )
            else:
                raise RuntimeError(
                    f"无法连接官方更新源，且宿主机尚未缓存 agy 二进制 ({manifest.get('error')})"
                )
    elif req_ver:
        overwrite = True
        candidate = os.path.join(_versions_root(cfg), req_ver, "agy")
        if not (os.path.isfile(candidate) and not os.path.islink(candidate)):
            manifest = check_upstream_manifest(cfg, force=True)
            if manifest.get("ok") and manifest.get("latest_version") == req_ver:
                pull_res = agy_versions_pull(
                    cfg, set_default=not os.path.isfile(cfg.agy_seed_bin)
                )
                if pull_res.get("log"):
                    logs.append(str(pull_res["log"]))
            else:
                raise ValidationError(f"版本 {req_ver} 未在宿主机版本库中缓存")
        src_bin = candidate
    else:
        if not os.path.isfile(cfg.agy_seed_bin):
            raise RuntimeError(
                f"Seed agy binary not found at '{cfg.agy_seed_bin}'. "
                "Pull the latest version in Admin Settings or re-run deploy/install.sh."
            )
        src_bin = cfg.agy_seed_bin

    binary_changed = ran_self_update
    if not ran_self_update:
        if not os.path.exists(dst) or overwrite:
            _copy_binary_atomic(cfg, src_bin, dst, uid=pw.pw_uid, gid=pw.pw_gid, mode=0o755)
            logs.append(f"Installed agy binary to {dst}")
            binary_changed = True
        else:
            logs.append(f"Existing agy binary preserved at {dst}")

    p_inst = cfg.cmd_runner(
        run_as_user_argv(
            uname,
            [dst, "install", "--dir", bin_dir],
            {
                "HOME": pw.pw_dir,
                "USER": uname,
                "PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin",
                "AGY_CLI_DISABLE_AUTO_UPDATE": "1",
            },
        ),
        timeout=30.0,
    )
    if p_inst.stdout.strip():
        logs.append(_strip_ansi(p_inst.stdout).strip())
    if p_inst.stderr.strip():
        logs.append(_strip_ansi(p_inst.stderr).strip())
    if p_inst.returncode != 0:
        raise RuntimeError(
            f"agy install failed: {_strip_ansi(p_inst.stderr or p_inst.stdout).strip()}"
        )

    if pin_version is not None:
        _set_user_auto_update_files(cfg, pw, enabled=not bool(pin_version))
        logs.append(
            "Locked background auto-update (AGY_CLI_DISABLE_AUTO_UPDATE=1)"
            if pin_version
            else "Enabled background auto-update"
        )

    if was_rc_active and (binary_changed or pin_version is not None):
        try:
            _write_rc_dropin(cfg, pw, disable_auto_update=_is_auto_update_disabled(pw))
            cfg.cmd_runner(
                run_as_user_argv(
                    uname,
                    ["systemctl", "--user", "daemon-reload"],
                    _user_env(pw, include_systemd=True, disable_auto_update=True),
                ),
                timeout=15.0,
            )
            cfg.cmd_runner(
                run_as_user_argv(
                    uname,
                    [dst, "remote-control", "stop"],
                    _user_env(pw, include_systemd=True, disable_auto_update=True),
                ),
                timeout=20.0,
            )
            rc_start = [dst, "remote-control", "start"]
            if prev_rc_name:
                rc_start.extend(["--name", prev_rc_name])
            cfg.cmd_runner(
                run_as_user_argv(
                    uname,
                    rc_start,
                    _user_env(
                        pw,
                        include_systemd=True,
                        disable_auto_update=_is_auto_update_disabled(pw),
                    ),
                ),
                timeout=45.0,
            )
            logs.append("Restarted active remote-control daemon with updated binary")
        except Exception as exc:
            logs.append(f"Warning: failed to auto-restart remote-control daemon: {exc}")

    info = agy_status(cfg, uname)
    info["log"] = "\n".join(logs)
    return info


def agy_set_auto_update(
    cfg: WorkerConfig, username: Any, enabled: Any
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if uname == "root":
        raise ValidationError("Refusing to configure agy for root")
    pw = pwd.getpwnam(uname)
    allow_au = bool(enabled)
    _set_user_auto_update_files(cfg, pw, enabled=allow_au)

    bin_path = os.path.join(pw.pw_dir, ".local", "bin", "agy")
    if (
        os.path.isfile(bin_path)
        and not os.path.islink(bin_path)
        and os.access(bin_path, os.X_OK)
        and os.path.exists(f"/run/user/{pw.pw_uid}/bus")
    ):
        cfg.cmd_runner(
            run_as_user_argv(
                uname,
                ["systemctl", "--user", "daemon-reload"],
                _user_env(pw, include_systemd=True, disable_auto_update=True),
            ),
            timeout=15.0,
        )
        p_rc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                [bin_path, "remote-control", "status"],
                _user_env(pw, include_systemd=True, disable_auto_update=True),
            ),
            timeout=10.0,
        )
        rc_state = parse_remote_control_status(
            (p_rc.stdout or "") + "\n" + (p_rc.stderr or ""), p_rc.returncode
        )
        if rc_state.get("active"):
            cfg.cmd_runner(
                run_as_user_argv(
                    uname,
                    [bin_path, "remote-control", "stop"],
                    _user_env(pw, include_systemd=True, disable_auto_update=True),
                ),
                timeout=20.0,
            )
            rc_start = [bin_path, "remote-control", "start"]
            if rc_state.get("instance_name"):
                rc_start.extend(["--name", str(rc_state["instance_name"])])
            cfg.cmd_runner(
                run_as_user_argv(
                    uname,
                    rc_start,
                    _user_env(
                        pw,
                        include_systemd=True,
                        disable_auto_update=not allow_au,
                    ),
                ),
                timeout=45.0,
            )
    return agy_status(cfg, uname)


def parse_changelog_output(raw: str, *, limit: int = 12) -> list[dict[str, str]]:
    clean = _strip_ansi(raw)
    entries: list[dict[str, str]] = []
    cur_ver = ""
    cur_lines: list[str] = []
    for line in clean.splitlines():
        m = _CHANGELOG_HEAD_RE.match(line.strip())
        if m:
            if cur_ver:
                entries.append(
                    {"version": cur_ver, "notes": "\n".join(cur_lines).strip()}
                )
                if len(entries) >= limit:
                    return entries
            cur_ver = m.group(1)
            cur_lines = []
        elif cur_ver:
            cur_lines.append(line.rstrip())
    if cur_ver and len(entries) < limit:
        entries.append({"version": cur_ver, "notes": "\n".join(cur_lines).strip()})
    return entries


def agy_changelog(
    cfg: WorkerConfig, username: Any = None, *, limit: Any = 12
) -> dict[str, Any]:
    try:
        n = max(1, min(30, int(limit)))
    except (TypeError, ValueError):
        n = 12

    proc: subprocess.CompletedProcess[str] | None = None
    if isinstance(username, str) and username.strip():
        uname = validate_username(username, allow_reserved=True)
        pw = pwd.getpwnam(uname)
        ub = os.path.join(pw.pw_dir, ".local", "bin", "agy")
        if os.path.isfile(ub) and not os.path.islink(ub) and os.access(ub, os.X_OK):
            proc = cfg.cmd_runner(
                run_as_user_argv(
                    uname, [ub, "changelog"], _user_env(pw, disable_auto_update=True)
                ),
                timeout=15.0,
            )

    if proc is None:
        candidate_bin = ""
        if os.path.isfile(cfg.agy_seed_bin) and not os.path.islink(cfg.agy_seed_bin):
            candidate_bin = cfg.agy_seed_bin
        else:
            _, cached_list = _list_local_versions(cfg)
            if cached_list:
                candidate_bin = os.path.join(
                    _versions_root(cfg), cached_list[0]["version"], "agy"
                )
        if not candidate_bin:
            raise ValidationError("尚未安装或缓存任何 agy-cli 二进制，无法读取更新日志")
        proc = cfg.cmd_runner(
            [candidate_bin, "changelog"],
            timeout=15.0,
            env={
                "HOME": "/tmp",
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "AGY_CLI_DISABLE_AUTO_UPDATE": "1",
            },
        )

    out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    if proc.returncode != 0 and not out.strip():
        raise RuntimeError("读取 agy changelog 失败")
    return {"entries": parse_changelog_output(out, limit=n)}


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
    if os.path.islink(bin_path) or not (
        os.path.isfile(bin_path) and os.access(bin_path, os.X_OK)
    ):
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
            if stop_fn is not None and stop_fn(
                _strip_ansi(buf.decode("utf-8", errors="replace"))
            ):
                time.sleep(0.15)
                break
        elif proc.poll() is not None:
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
    del cfg
    uname, pw, bin_path = _require_installed_agy(username)

    with _LOGIN_LOCK:
        now = time.monotonic()
        _prune_login_sessions_locked(now)
        for sid in [k for k, s in _LOGIN_SESSIONS.items() if s.username == uname]:
            old = _LOGIN_SESSIONS.pop(sid, None)
            if old is not None:
                _close_login_session(old)
        if len(_LOGIN_SESSIONS) >= _MAX_LOGIN_SESSIONS:
            raise RuntimeError("Too many concurrent agy login sessions; try again shortly")

    master_fd, slave_fd = pty.openpty()
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 4096, 0, 0))
        attrs = termios.tcgetattr(slave_fd)
        attrs[3] = attrs[3] & ~termios.ECHO
        termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

        argv = run_as_user_argv(
            uname,
            [bin_path, "login", "--no-browser"],
            _user_env(pw, disable_auto_update=True),
        )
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
        stop_fn=lambda txt: bool(_URL_RE.search(txt))
        and ("paste" in txt.lower() or "enter" in txt.lower()),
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
            raise ValidationError(
                "Login session expired or not found; please start login again"
            )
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
        run_as_user_argv(
            uname, [bin_path, "logout"], _user_env(pw, disable_auto_update=True)
        ),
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
    locked = _is_auto_update_disabled(pw)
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

        _write_rc_dropin(cfg, pw, disable_auto_update=locked)

        rc_cmd = [bin_path, "remote-control", "start"]
        if instance_name:
            rc_cmd.extend(["--name", instance_name])
        proc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                rc_cmd,
                _user_env(pw, include_systemd=True, disable_auto_update=locked),
            ),
            timeout=60.0,
        )
    else:
        proc = cfg.cmd_runner(
            run_as_user_argv(
                uname,
                [bin_path, "remote-control", "stop"],
                _user_env(pw, include_systemd=True, disable_auto_update=True),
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
