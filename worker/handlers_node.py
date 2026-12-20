"""Multi-version Node.js runtime manager and per-user Node.js app hosting via systemd --user."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import pwd
import re
import shlex
import shutil
import tarfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from shared.validators import (
    NODE_VERSION_RE,
    ValidationError,
    parse_node_version_key,
    validate_container_env,
    validate_journal_lines,
    validate_journal_priority,
    validate_journal_since,
    validate_node_app_name,
    validate_node_app_op,
    validate_node_cmd,
    validate_node_version,
    validate_port,
    validate_systemd_unit,
    validate_username,
)
from worker import handlers_systemd
from worker.config import WorkerConfig, atomic_write_text, resolve_bin, run_as_user_argv

_BASHRC_BEGIN = "# >>> upanel node >>>"
_BASHRC_END = "# <<< upanel node <<<"
_BASHRC_VER_RE = re.compile(r'UPANEL_NODE_VERSION="([^"]+)"')
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_UPSTREAM_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_UPSTREAM_TTL_SEC = 900.0
_MAX_CMD_OUTPUT_BYTES = 524_288


def _node_arch() -> str:
    m = platform.machine().lower()
    if m in ("aarch64", "arm64"):
        return "arm64"
    if m in ("x86_64", "amd64"):
        return "x64"
    return m


def _versions_dir(cfg: WorkerConfig) -> str:
    if cfg.node_versions_dir:
        return cfg.node_versions_dir
    data_root = os.path.dirname(cfg.base_home.rstrip("/")) or "/mnt/data"
    return os.path.join(data_root, "upanel-node-versions")


def _detect_system_node(cfg: WorkerConfig) -> dict[str, Any]:
    node_bin = resolve_bin("node")
    if not (os.path.sep in node_bin and os.path.isfile(node_bin)):
        found = shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
        node_bin = found or ""
    if not node_bin:
        return {"installed": False, "version": "", "npm_version": "", "bin_dir": "", "path": ""}

    ver = ""
    npm_ver = ""
    bin_dir = os.path.dirname(node_bin)
    try:
        p = cfg.cmd_runner([node_bin, "-v"], timeout=5.0)
        if p.returncode == 0:
            ver = (p.stdout or "").strip().lstrip("vV")
    except Exception:
        pass
    npm_bin = os.path.join(bin_dir, "npm")
    if os.path.isfile(npm_bin):
        try:
            p2 = cfg.cmd_runner([npm_bin, "-v"], timeout=8.0)
            if p2.returncode == 0:
                npm_ver = (p2.stdout or "").strip()
        except Exception:
            pass
    return {
        "installed": bool(ver),
        "version": ver,
        "npm_version": npm_ver,
        "bin_dir": bin_dir,
        "path": node_bin,
    }


def _scan_installed_versions(cfg: WorkerConfig) -> list[dict[str, Any]]:
    vdir = _versions_dir(cfg)
    items: list[dict[str, Any]] = []
    if not os.path.isdir(vdir):
        return items
    try:
        entries = os.listdir(vdir)
    except OSError:
        return items

    for name in entries:
        if not NODE_VERSION_RE.fullmatch(name):
            continue
        root = os.path.join(vdir, name)
        node_bin = os.path.join(root, "bin", "node")
        if os.path.islink(root) or not os.path.isfile(node_bin):
            continue
        try:
            st = os.stat(node_bin)
            installed_at = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
        except OSError:
            installed_at = ""
        npm_bin = os.path.join(root, "bin", "npm")
        items.append(
            {
                "version": name,
                "bin_dir": os.path.join(root, "bin"),
                "node_path": node_bin,
                "has_npm": os.path.isfile(npm_bin),
                "installed_at": installed_at,
            }
        )
    items.sort(key=lambda x: parse_node_version_key(x["version"]), reverse=True)
    return items


def _fetch_upstream_catalog(
    cfg: WorkerConfig, *, force: bool = False
) -> dict[str, Any]:
    now = time.time()
    arch = _node_arch()
    if (
        not force
        and _UPSTREAM_CACHE.get("data") is not None
        and (now - float(_UPSTREAM_CACHE.get("ts") or 0.0)) < _UPSTREAM_TTL_SEC
    ):
        return _UPSTREAM_CACHE["data"]

    url = f"{cfg.node_dist_base_url.rstrip('/')}/index.json"
    req = urllib.request.Request(url, headers={"User-Agent": "Upanel-NodeManager/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            raw = resp.read(8 * 1024 * 1024)
        rows = json.loads(raw.decode("utf-8"))
        if not isinstance(rows, list):
            raise RuntimeError("Unexpected index.json format")
    except Exception as exc:
        return {
            "ok": False,
            "arch": arch,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "releases": [],
            "error": str(exc),
        }

    file_tag = f"linux-{arch}"
    seen_majors: set[int] = set()
    recommended: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        ver_raw = str(row.get("version") or "").lstrip("vV")
        if not NODE_VERSION_RE.fullmatch(ver_raw):
            continue
        files = row.get("files") or []
        if not isinstance(files, list) or file_tag not in files:
            continue
        major = parse_node_version_key(ver_raw)[0]
        if major < 18 or major in seen_majors:
            continue
        seen_majors.add(major)
        lts_raw = row.get("lts")
        recommended.append(
            {
                "version": ver_raw,
                "major": major,
                "lts": str(lts_raw) if isinstance(lts_raw, str) and lts_raw else "",
                "date": str(row.get("date") or ""),
                "npm": str(row.get("npm") or ""),
            }
        )
        if len(recommended) >= 6:
            break

    result = {
        "ok": True,
        "arch": arch,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "releases": recommended,
        "error": "",
    }
    _UPSTREAM_CACHE["ts"] = now
    _UPSTREAM_CACHE["data"] = result
    return result


def node_versions_list(
    cfg: WorkerConfig,
    *,
    check_upstream: bool = False,
    force_check: bool = False,
) -> dict[str, Any]:
    installed = _scan_installed_versions(cfg)
    installed_set = {v["version"] for v in installed}
    upstream = (
        _fetch_upstream_catalog(cfg, force=force_check)
        if (check_upstream or force_check)
        else (_UPSTREAM_CACHE.get("data") or {"ok": False, "arch": _node_arch(), "releases": [], "error": ""})
    )
    releases = []
    for rel in upstream.get("releases") or []:
        item = dict(rel)
        item["installed"] = item.get("version") in installed_set
        releases.append(item)
    upstream_out = dict(upstream)
    upstream_out["releases"] = releases

    return {
        "arch": _node_arch(),
        "versions_dir": _versions_dir(cfg),
        "system_node": _detect_system_node(cfg),
        "installed": installed,
        "upstream": upstream_out,
    }


def _safe_extract_tar(tar_path: str, dest_dir: str, strip_prefix: str) -> None:
    real_dest = os.path.realpath(dest_dir)
    os.makedirs(real_dest, mode=0o755, exist_ok=True)
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            name = member.name.replace("\\", "/")
            if name.startswith("/"):
                raise RuntimeError(f"Refusing absolute tar entry: {member.name}")
            while name.startswith("./"):
                name = name[2:]
            if strip_prefix and name.startswith(strip_prefix + "/"):
                rel = name[len(strip_prefix) + 1 :]
            elif strip_prefix and name == strip_prefix:
                continue
            else:
                rel = name
            if not rel:
                continue
            parts = [p for p in rel.split("/") if p and p != "."]
            if not parts or any(p == ".." for p in parts):
                raise RuntimeError(f"Refusing unsafe tar entry: {member.name}")
            norm_rel = os.path.normpath("/".join(parts))
            if norm_rel in (".", "..") or norm_rel.startswith("..") or os.path.isabs(norm_rel):
                raise RuntimeError(f"Refusing unsafe tar entry: {member.name}")
            target = os.path.join(real_dest, norm_rel)
            real_target = os.path.realpath(os.path.dirname(target))
            if real_target != real_dest and not real_target.startswith(real_dest + os.sep):
                raise RuntimeError(f"Tar entry escapes destination: {member.name}")

            if member.isdir():
                os.makedirs(target, mode=0o755, exist_ok=True)
            elif member.issym():
                link_target = member.linkname
                if os.path.isabs(link_target):
                    raise RuntimeError(f"Refusing absolute symlink in archive: {member.name}")
                resolved_link = os.path.realpath(
                    os.path.join(os.path.dirname(target), link_target)
                )
                if resolved_link != real_dest and not resolved_link.startswith(real_dest + os.sep):
                    raise RuntimeError(f"Archive symlink escapes destination: {member.name}")
                os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
                if os.path.lexists(target):
                    os.unlink(target)
                os.symlink(link_target, target)
            elif member.isfile():
                os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, open(target, "wb") as out_fh:
                    shutil.copyfileobj(src, out_fh, length=131072)
                os.chmod(target, (member.mode & 0o777) or 0o644)


def node_versions_install(cfg: WorkerConfig, version: Any) -> dict[str, Any]:
    ver = validate_node_version(version, allow_system=False)
    arch = _node_arch()
    vdir = _versions_dir(cfg)
    os.makedirs(vdir, mode=0o755, exist_ok=True)

    final_dir = os.path.join(vdir, ver)
    if os.path.isfile(os.path.join(final_dir, "bin", "node")):
        return {
            "installed": True,
            "already_installed": True,
            "version": ver,
            "bin_dir": os.path.join(final_dir, "bin"),
            "log": f"Node.js v{ver} 已存在于缓存目录 {final_dir}",
        }

    base_url = f"{cfg.node_dist_base_url.rstrip('/')}/v{ver}"
    logs: list[str] = [f"正在获取 Node.js v{ver} (linux-{arch}) 官方校验清单…"]

    shasums_url = f"{base_url}/SHASUMS256.txt"
    req = urllib.request.Request(shasums_url, headers={"User-Agent": "Upanel-NodeManager/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            shasums_text = resp.read(262_144).decode("utf-8", errors="replace")
    except Exception as exc:
        raise RuntimeError(f"无法获取 SHASUMS256.txt ({shasums_url})：{exc}") from exc

    shasum_map: dict[str, str] = {}
    for line in shasums_text.splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            shasum_map[parts[1]] = parts[0].lower()

    prefix = f"node-v{ver}-linux-{arch}"
    tar_filename = ""
    expected_sha = ""
    for ext in (".tar.xz", ".tar.gz"):
        cand = prefix + ext
        if cand in shasum_map:
            tar_filename = cand
            expected_sha = shasum_map[cand]
            break
    if not tar_filename:
        raise RuntimeError(f"官方发布清单中未找到适用于 linux-{arch} 的 v{ver} 二进制包")

    staging_root = os.path.join(vdir, f".staging-{ver}-{os.urandom(4).hex()}")
    os.makedirs(staging_root, mode=0o755, exist_ok=True)
    tar_path = os.path.join(staging_root, tar_filename)
    extract_dir = os.path.join(staging_root, "extract")

    try:
        dl_url = f"{base_url}/{tar_filename}"
        logs.append(f"正在下载 {dl_url} …")
        dl_req = urllib.request.Request(dl_url, headers={"User-Agent": "Upanel-NodeManager/1.0"})
        hasher = hashlib.sha256()
        total_bytes = 0
        with urllib.request.urlopen(dl_req, timeout=180.0) as resp, open(tar_path, "wb") as out:
            while True:
                chunk = resp.read(262_144)
                if not chunk:
                    break
                out.write(chunk)
                hasher.update(chunk)
                total_bytes += len(chunk)
        actual_sha = hasher.hexdigest().lower()
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"SHA-256 校验失败：期望 {expected_sha[:16]}…，实际 {actual_sha[:16]}…"
            )
        logs.append(f"下载完成（{total_bytes / (1024 * 1024):.1f} MiB），SHA-256 校验通过")

        logs.append(f"正在安全解压至 {final_dir} …")
        _safe_extract_tar(tar_path, extract_dir, prefix)

        extracted_node = os.path.join(extract_dir, "bin", "node")
        if not os.path.isfile(extracted_node):
            raise RuntimeError("解压结果缺少 bin/node 可执行文件")
        proc = cfg.cmd_runner([extracted_node, "-v"], timeout=10.0)
        if proc.returncode != 0:
            raise RuntimeError(f"Node 二进制自检失败：{(proc.stderr or proc.stdout).strip()}")
        ver_out = (proc.stdout or "").strip()
        logs.append(f"自检通过：{ver_out}")

        os.chmod(extract_dir, 0o755)
        if os.path.exists(final_dir):
            shutil.rmtree(final_dir)
        os.replace(extract_dir, final_dir)
        logs.append(f"Node.js v{ver} 安装完成，所有用户与托管应用立即可用")
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)

    return {
        "installed": True,
        "already_installed": False,
        "version": ver,
        "bin_dir": os.path.join(final_dir, "bin"),
        "log": "\n".join(logs),
    }


def node_versions_remove(cfg: WorkerConfig, version: Any) -> dict[str, Any]:
    ver = validate_node_version(version, allow_system=False)
    vdir = _versions_dir(cfg)
    target = os.path.join(vdir, ver)
    if os.path.islink(target) or not os.path.isdir(target):
        raise ValidationError(f"Node.js v{ver} 未安装在缓存目录中")
    real_vdir = os.path.realpath(vdir)
    real_target = os.path.realpath(target)
    if not real_target.startswith(real_vdir + os.sep):
        raise ValidationError("目标路径非法")
    shutil.rmtree(real_target)
    return {
        "removed": True,
        "version": ver,
        "installed": _scan_installed_versions(cfg),
    }


def _read_user_configured_version(pw: pwd.struct_passwd) -> str:
    bashrc = os.path.join(pw.pw_dir, ".bashrc")
    if not os.path.isfile(bashrc) or os.path.islink(bashrc):
        return "system"
    try:
        text = open(bashrc, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        return "system"
    if _BASHRC_BEGIN not in text or _BASHRC_END not in text:
        return "system"
    block = text.split(_BASHRC_BEGIN, 1)[1].split(_BASHRC_END, 1)[0]
    m = _BASHRC_VER_RE.search(block)
    return m.group(1).strip() if m else "system"


def _resolve_node_bin_dir(cfg: WorkerConfig, version: str) -> tuple[str, str]:
    """Return (resolved_version, bin_dir) for 'system' or a cached version."""
    ver = validate_node_version(version, allow_system=True)
    if ver == "system":
        sys_info = _detect_system_node(cfg)
        if not sys_info.get("bin_dir"):
            raise ValidationError("宿主机未安装系统 Node.js，请先在版本管理中下载一个 Node 版本")
        return "system", str(sys_info["bin_dir"])
    bin_dir = os.path.join(_versions_dir(cfg), ver, "bin")
    if not os.path.isfile(os.path.join(bin_dir, "node")):
        raise ValidationError(f"Node.js v{ver} 尚未安装，请先下载该版本")
    return ver, bin_dir


def node_user_status(cfg: WorkerConfig, username: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    pw = pwd.getpwnam(uname)
    configured = _read_user_configured_version(pw)
    sys_node = _detect_system_node(cfg)
    installed = _scan_installed_versions(cfg)

    effective_bin_dir = sys_node.get("bin_dir", "")
    effective_version = sys_node.get("version", "")
    if configured != "system":
        cand = os.path.join(_versions_dir(cfg), configured, "bin", "node")
        if os.path.isfile(cand):
            effective_bin_dir = os.path.dirname(cand)
            effective_version = configured
        else:
            configured = "system"

    return {
        "username": uname,
        "home_dir": pw.pw_dir,
        "default_version": configured,
        "effective_version": effective_version,
        "effective_bin_dir": effective_bin_dir,
        "system_node": sys_node,
        "installed_versions": installed,
    }


def node_user_set_default(
    cfg: WorkerConfig, username: Any, version: Any
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    ver = validate_node_version(version, allow_system=True)
    pw = pwd.getpwnam(uname)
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
        cleaned = (before.rstrip("\n") + "\n\n" + after.lstrip("\n")).strip("\n")
    else:
        cleaned = existing.rstrip("\n")

    if ver == "system":
        updated = (cleaned + "\n") if cleaned else ""
    else:
        _, bin_dir = _resolve_node_bin_dir(cfg, ver)
        snippet = (
            f"{_BASHRC_BEGIN}\n"
            f'export UPANEL_NODE_VERSION="{ver}"\n'
            f'export PATH="{bin_dir}:$PATH"\n'
            f"{_BASHRC_END}\n"
        )
        updated = (cleaned + "\n\n" + snippet) if cleaned else snippet

    atomic_write_text(
        bashrc,
        updated,
        mode=0o644,
        uid=pw.pw_uid,
        gid=pw.pw_gid,
        chown_fn=cfg.chown_fn,
    )
    return node_user_status(cfg, uname)


def _resolve_user_project_dir(pw: pwd.struct_passwd, raw_cwd: Any) -> str:
    real_home = os.path.realpath(pw.pw_dir)
    if raw_cwd is None or (isinstance(raw_cwd, str) and not raw_cwd.strip()):
        return real_home
    if not isinstance(raw_cwd, str):
        raise ValidationError("项目目录必须是字符串")
    s = raw_cwd.strip()
    if any(ord(ch) < 32 for ch in s) or len(s) > 512:
        raise ValidationError("项目目录路径非法")
    if s == "~":
        cand = real_home
    elif s.startswith("~/"):
        cand = os.path.join(real_home, s[2:])
    elif os.path.isabs(s):
        cand = s
    else:
        cand = os.path.join(real_home, s)
    resolved = os.path.realpath(cand)
    if resolved != real_home and not resolved.startswith(real_home + os.sep):
        raise ValidationError(f"项目目录必须位于用户家目录 ({pw.pw_dir}) 之内")
    return resolved


def node_inspect_dir(cfg: WorkerConfig, username: Any, cwd: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    pw = pwd.getpwnam(uname)
    proj_dir = _resolve_user_project_dir(pw, cwd)
    exists = os.path.isdir(proj_dir)

    result: dict[str, Any] = {
        "cwd": proj_dir,
        "exists": exists,
        "has_package_json": False,
        "package_name": "",
        "package_version": "",
        "scripts": {},
        "engines_node": "",
        "has_node_modules": False,
        "detected_pm": "npm",
        "suggested_name": "",
        "suggested_start_cmd": "",
        "suggested_build_cmd": "",
    }
    if not exists:
        return result

    result["has_node_modules"] = os.path.isdir(os.path.join(proj_dir, "node_modules"))
    if os.path.isfile(os.path.join(proj_dir, "pnpm-lock.yaml")):
        result["detected_pm"] = "pnpm"
    elif os.path.isfile(os.path.join(proj_dir, "yarn.lock")):
        result["detected_pm"] = "yarn"
    else:
        result["detected_pm"] = "npm"

    base_slug = re.sub(r"[^a-z0-9_-]+", "-", os.path.basename(proj_dir).lower()).strip("-_")[:40]
    result["suggested_name"] = base_slug or "node-app"

    pkg_path = os.path.join(proj_dir, "package.json")
    if os.path.isfile(pkg_path) and not os.path.islink(pkg_path):
        try:
            with open(pkg_path, "r", encoding="utf-8", errors="replace") as fh:
                pkg = json.loads(fh.read(262_144))
            if isinstance(pkg, dict):
                result["has_package_json"] = True
                pname = str(pkg.get("name") or "").strip()
                result["package_name"] = pname
                result["package_version"] = str(pkg.get("version") or "")
                if pname:
                    slug = re.sub(r"[^a-z0-9_-]+", "-", pname.split("/")[-1].lower()).strip("-_")[:40]
                    if slug:
                        result["suggested_name"] = slug
                scripts = pkg.get("scripts")
                if isinstance(scripts, dict):
                    clean_scripts = {
                        str(k): str(v)
                        for k, v in scripts.items()
                        if isinstance(k, str) and isinstance(v, str)
                    }
                    result["scripts"] = clean_scripts
                    pm = result["detected_pm"]
                    if "start" in clean_scripts:
                        result["suggested_start_cmd"] = f"{pm} run start"
                    elif "serve" in clean_scripts:
                        result["suggested_start_cmd"] = f"{pm} run serve"
                    elif "preview" in clean_scripts:
                        result["suggested_start_cmd"] = f"{pm} run preview"
                    elif "dev" in clean_scripts:
                        result["suggested_start_cmd"] = f"{pm} run dev"
                    if "build" in clean_scripts:
                        result["suggested_build_cmd"] = f"{pm} run build"
                engines = pkg.get("engines")
                if isinstance(engines, dict) and engines.get("node"):
                    result["engines_node"] = str(engines["node"])
                main_entry = pkg.get("main")
                if not result["suggested_start_cmd"] and isinstance(main_entry, str) and main_entry.strip():
                    result["suggested_start_cmd"] = f"node {main_entry.strip()}"
        except Exception:
            pass

    if not result["suggested_start_cmd"]:
        for entry in ("server.js", "app.js", "index.js", "main.js", "dist/index.js"):
            if os.path.isfile(os.path.join(proj_dir, entry)):
                result["suggested_start_cmd"] = f"node {entry}"
                break

    return result


def _systemd_quote_env(key: str, val: str) -> str:
    escaped = val.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'Environment="{key}={escaped}"'


def node_app_sync(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    uname = validate_username(params.get("username"), allow_reserved=True)
    app_name = validate_node_app_name(params.get("name"))
    pw = pwd.getpwnam(uname)
    cwd = _resolve_user_project_dir(pw, params.get("cwd"))
    if not os.path.isdir(cwd):
        raise ValidationError(f"项目目录不存在：{cwd}")

    ver, node_bin_dir = _resolve_node_bin_dir(cfg, params.get("node_version", "system"))
    start_cmd = validate_node_cmd(params.get("start_cmd"), required=True, label="启动命令")
    port_raw = params.get("port")
    port: int | None = None
    if port_raw is not None and str(port_raw).strip() != "":
        port = validate_port(port_raw, low=1024, high=65535)

    env_pairs = validate_container_env(params.get("env") or {})
    env_dict = dict(env_pairs)

    auto_start = bool(params.get("auto_start", True))
    start_now = bool(params.get("start_now", True))
    unit_name = f"upanel-node-{app_name}.service"

    path_parts = [node_bin_dir, f"{pw.pw_dir}/.local/bin", "/usr/local/bin", "/usr/bin", "/bin"]
    dedup_path = ":".join(dict.fromkeys(p for p in path_parts if p))

    lines = [
        "# Managed by Upanel Node Hosting — edit via Upanel to keep metadata in sync",
        "[Unit]",
        f"Description=Upanel Node App: {app_name}",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        f"WorkingDirectory={cwd}",
        _systemd_quote_env("HOME", pw.pw_dir),
        _systemd_quote_env("PATH", dedup_path),
    ]
    if "NODE_ENV" not in env_dict:
        lines.append(_systemd_quote_env("NODE_ENV", "production"))
    if port is not None and "PORT" not in env_dict:
        lines.append(_systemd_quote_env("PORT", str(port)))
    for k, v in env_pairs:
        lines.append(_systemd_quote_env(k, v))

    # systemd requires '%' escaped as '%%' inside ExecStart
    exec_bash = f"/bin/bash -lc {shlex.quote(start_cmd)}".replace("%", "%%")
    lines.extend(
        [
            f"ExecStart={exec_bash}",
            "Restart=on-failure",
            "RestartSec=3",
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )
    unit_content = "\n".join(lines)

    saved = handlers_systemd.systemd_save_unit(
        cfg,
        scope="user",
        username=uname,
        unit=unit_name,
        content=unit_content,
        enable=auto_start,
        start=start_now,
    )
    if not auto_start:
        try:
            handlers_systemd.systemd_action(
                cfg, scope="user", username=uname, unit=unit_name, op="disable"
            )
        except Exception:
            pass

    return {
        "synced": True,
        "unit_name": unit_name,
        "cwd": cwd,
        "node_version": ver,
        "node_bin_dir": node_bin_dir,
        "record": saved.get("inspect", {}).get("record", {}),
    }


def _assert_managed_node_unit(unit_name: Any) -> str:
    cleaned = validate_systemd_unit(unit_name, require_service=True, allow_template=False)
    if not cleaned.startswith("upanel-node-"):
        raise ValidationError("只能操作 Upanel 托管的 Node 服务单元 (upanel-node-*.service)")
    return cleaned


def node_app_status_batch(
    cfg: WorkerConfig, username: Any, unit_names: Any
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if not isinstance(unit_names, list):
        raise ValidationError("unit_names must be a list")
    validated = [_assert_managed_node_unit(u) for u in unit_names[:100]]
    statuses: dict[str, dict[str, Any]] = {}
    if not validated:
        return {"username": uname, "statuses": statuses}

    pw = pwd.getpwnam(uname)
    user_sd_dir = os.path.join(pw.pw_dir, ".config", "systemd", "user")
    bus_ok = os.path.exists(f"/run/user/{pw.pw_uid}/bus") or (
        cfg.cmd_runner is not handlers_systemd.default_cmd_runner
    )
    if bus_ok:
        proc = handlers_systemd._run_systemctl(
            cfg,
            "user",
            ["show", *validated, "-p", handlers_systemd._LIST_SHOW_PROPS, "--no-pager"],
            pw=pw,
            timeout=20.0,
        )
        for block in handlers_systemd._parse_show_blocks(proc.stdout or ""):
            uid_name = (block.get("Id") or "").strip()
            if uid_name:
                rec = handlers_systemd._build_unit_record(
                    block, scope="user", custom_dir=user_sd_dir
                )
                rec["unit_exists"] = os.path.isfile(os.path.join(user_sd_dir, uid_name))
                statuses[uid_name] = rec

    for u in validated:
        if u not in statuses:
            statuses[u] = {
                "unit": u,
                "active_state": "inactive",
                "sub_state": "dead",
                "unit_file_state": "",
                "main_pid": None,
                "memory_bytes": None,
                "active_since": "",
                "unit_exists": os.path.isfile(os.path.join(user_sd_dir, u)),
            }
    return {"username": uname, "statuses": statuses}


def node_app_action(
    cfg: WorkerConfig, username: Any, unit_name: Any, op: Any
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    unit = _assert_managed_node_unit(unit_name)
    operation = validate_node_app_op(op)
    return handlers_systemd.systemd_action(
        cfg, scope="user", username=uname, unit=unit, op=operation
    )


def node_app_logs(
    cfg: WorkerConfig,
    username: Any,
    unit_name: Any,
    *,
    lines: Any = 200,
    since: Any = "",
    priority: Any = "",
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    unit = _assert_managed_node_unit(unit_name)
    return handlers_systemd.systemd_logs(
        cfg,
        scope="user",
        username=uname,
        unit=unit,
        lines=validate_journal_lines(lines),
        since=validate_journal_since(since),
        priority=validate_journal_priority(priority),
    )


def node_app_run_cmd(
    cfg: WorkerConfig,
    *,
    username: Any,
    cwd: Any,
    node_version: Any = "system",
    command: Any,
    env: Any = None,
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    pw = pwd.getpwnam(uname)
    proj_dir = _resolve_user_project_dir(pw, cwd)
    if not os.path.isdir(proj_dir):
        raise ValidationError(f"项目目录不存在：{proj_dir}")
    ver, node_bin_dir = _resolve_node_bin_dir(cfg, node_version)
    cmd_str = validate_node_cmd(command, required=True, label="执行命令")
    env_pairs = validate_container_env(env or {})

    path_parts = [node_bin_dir, f"{pw.pw_dir}/.local/bin", "/usr/local/bin", "/usr/bin", "/bin"]
    run_env = {
        "HOME": pw.pw_dir,
        "USER": pw.pw_name,
        "LOGNAME": pw.pw_name,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "CI": "true",
        "PATH": ":".join(dict.fromkeys(p for p in path_parts if p)),
    }
    for k, v in env_pairs:
        run_env[k] = v

    argv = run_as_user_argv(
        uname,
        [resolve_bin("env"), f"--chdir={proj_dir}", "/bin/bash", "-lc", cmd_str],
        run_env,
    )
    proc = cfg.cmd_runner(argv, timeout=300.0)
    out = _ANSI_RE.sub("", (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
    if len(out.encode("utf-8", errors="ignore")) > _MAX_CMD_OUTPUT_BYTES:
        out = out.encode("utf-8", errors="ignore")[-_MAX_CMD_OUTPUT_BYTES:].decode(
            "utf-8", errors="replace"
        )
    header = f"$ cd {proj_dir} && {cmd_str}  (node={ver})\n"
    full_log = header + (out or "(无输出)")
    if proc.returncode != 0:
        raise RuntimeError(f"命令执行失败 (exit {proc.returncode})：\n{full_log[-4000:]}")
    return {"ok": True, "exit_code": 0, "node_version": ver, "log": full_log}


def node_app_delete(cfg: WorkerConfig, username: Any, unit_name: Any) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    unit = _assert_managed_node_unit(unit_name)
    pw = pwd.getpwnam(uname)
    target = os.path.join(pw.pw_dir, ".config", "systemd", "user", unit)
    if not os.path.isfile(target):
        return {"deleted": True, "unit": unit, "already_absent": True}
    return handlers_systemd.systemd_delete_unit(
        cfg, scope="user", username=uname, unit=unit
    )
