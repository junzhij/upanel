"""SSH authorized_keys validation and atomic synchronization."""

from __future__ import annotations

import os
import tempfile
from typing import Any

from shared.validators import (
    ValidationError,
    validate_ssh_pubkey_line,
    validate_username,
)
from worker.config import WorkerConfig, atomic_write_text


def validate_pubkey(cfg: WorkerConfig, raw_key: Any) -> dict[str, str]:
    key_type, normalized, comment = validate_ssh_pubkey_line(raw_key)
    fd, tmp_path = tempfile.mkstemp(prefix="upanel-key-", suffix=".pub")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(normalized + "\n")
        os.chmod(tmp_path, 0o600)
        proc = cfg.cmd_runner(["ssh-keygen", "-lf", tmp_path], timeout=10.0)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "invalid key").strip()
            raise ValidationError(f"ssh-keygen rejected public key: {detail}")
        parts = proc.stdout.strip().split()
        if len(parts) < 2 or not parts[1].startswith("SHA256:"):
            # Fallback to explicit SHA256 flag
            proc = cfg.cmd_runner(
                ["ssh-keygen", "-E", "sha256", "-lf", tmp_path], timeout=10.0
            )
            parts = proc.stdout.strip().split()
            if proc.returncode != 0 or len(parts) < 2:
                raise ValidationError("Unable to parse SSH key fingerprint")
        fingerprint = parts[1]
        bits = parts[0]
        return {
            "key_type": key_type,
            "public_key": normalized,
            "fingerprint": fingerprint,
            "bits": bits,
            "comment": comment,
        }
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def sync_authorized_keys(
    cfg: WorkerConfig, username: Any, keys: Any
) -> dict[str, Any]:
    uname = validate_username(username, allow_reserved=True)
    if uname in cfg.protected_users and uname == "root":
        raise ValidationError("Refusing to write authorized_keys for root")
    if not isinstance(keys, list):
        raise ValidationError("keys must be a list of public key strings")
    if len(keys) > 200:
        raise ValidationError("Too many SSH keys for a single user")

    normalized_lines: list[str] = []
    seen: set[str] = set()
    for raw in keys:
        _, normalized, _ = validate_ssh_pubkey_line(raw)
        if normalized not in seen:
            seen.add(normalized)
            normalized_lines.append(normalized)

    os.makedirs(cfg.auth_keys_dir, mode=0o755, exist_ok=True)
    target = os.path.join(cfg.auth_keys_dir, uname)
    if os.path.islink(target):
        raise ValidationError("Target authorized_keys path must not be a symlink")
    content = ("\n".join(normalized_lines) + "\n") if normalized_lines else ""
    atomic_write_text(
        target,
        content,
        mode=0o644,
        uid=0,
        gid=0,
        chown_fn=cfg.chown_fn,
    )
    return {"username": uname, "count": len(normalized_lines), "path": target}


def read_user_authorized_keys(
    cfg: WorkerConfig, home_dir: str
) -> list[dict[str, str]]:
    """Parse valid public keys from a user's existing ~/.ssh/authorized_keys."""
    if not os.path.isdir(home_dir) or os.path.islink(home_dir):
        return []
    ssh_dir = os.path.join(home_dir, ".ssh")
    if not os.path.isdir(ssh_dir) or os.path.islink(ssh_dir):
        return []
    ak_path = os.path.join(ssh_dir, "authorized_keys")
    if not os.path.isfile(ak_path) or os.path.islink(ak_path):
        return []

    results: list[dict[str, str]] = []
    seen_fp: set[str] = set()
    try:
        st = os.lstat(ak_path)
        if st.st_size > 1_048_576:
            return []
        with open(ak_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                try:
                    info = validate_pubkey(cfg, stripped)
                except ValidationError:
                    continue
                if info["fingerprint"] not in seen_fp:
                    seen_fp.add(info["fingerprint"])
                    results.append(info)
    except OSError:
        return []
    return results
