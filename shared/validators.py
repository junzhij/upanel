"""Strict input validators shared by the web API and privileged host worker.

Both layers invoke these validators independently so the worker never trusts
any unvalidated payload originating from the web container.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
from typing import Any

MAX_SETTINGS_JSON_BYTES = 262_144  # 256 KiB
MAX_PEM_BYTES = 131_072  # 128 KiB
MIN_PASSWORD_LEN = 10
MAX_PASSWORD_LEN = 256

USERNAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
CLIENT_MAX_BODY_RE = re.compile(r"^[1-9][0-9]{0,3}[kKmMgG]$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
ARCHIVE_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
KEY_TITLE_MAX_LEN = 100

RESERVED_USERNAMES = frozenset(
    {
        "root",
        "daemon",
        "bin",
        "sys",
        "sync",
        "games",
        "man",
        "lp",
        "mail",
        "news",
        "uucp",
        "proxy",
        "www-data",
        "backup",
        "list",
        "irc",
        "nobody",
        "nogroup",
        "systemd-network",
        "systemd-resolve",
        "systemd-timesync",
        "systemd-coredump",
        "messagebus",
        "sshd",
        "upanel",
        "docker",
        "sudo",
        "wheel",
        "adm",
        "admin",
        "administrator",
        "me",
        "all",
        "system",
        "operator",
        "guest",
        "ubuntu",
        "debian",
    }
)

ALLOWED_SSH_KEY_TYPES = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    }
)

ALLOWED_ROLES = frozenset({"superadmin", "admin", "user"})
ALLOWED_DOCKER_OPS = frozenset({"start", "stop", "restart"})
ALLOWED_CONTAINER_OPS = frozenset({"start", "stop", "restart", "remove"})
ALLOWED_RESTART_POLICIES = frozenset({"no", "always", "unless-stopped", "on-failure"})
ALLOWED_TLS_MODES = frozenset({"cf_origin", "http_only"})
ALLOWED_KEYGEN_TYPES = frozenset({"ed25519", "rsa", "ecdsa"})
ALLOWED_SYSTEMD_SCOPES = frozenset({"user", "system"})
ALLOWED_SYSTEMD_OPS = frozenset(
    {
        "start",
        "stop",
        "restart",
        "reload",
        "enable",
        "disable",
        "reset-failed",
        "daemon-reload",
    }
)
ALLOWED_JOURNAL_PRIORITIES = frozenset(
    {
        "",
        "0",
        "1",
        "2",
        "3",
        "4",
        "5",
        "6",
        "7",
        "emerg",
        "alert",
        "crit",
        "err",
        "warning",
        "notice",
        "info",
        "debug",
    }
)
SSH_HOST_ALIAS_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
DOCKER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
DOCKER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
DOCKER_IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:-]{0,254}$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
AGY_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9._-]+)?$")
SCREEN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SCREEN_SESSION_ID_RE = re.compile(r"^(?:[0-9]{1,9}\.)?[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SYSTEMD_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$")
JOURNAL_SINCE_RE = re.compile(r"^[A-Za-z0-9 :._+-]{1,64}$")
MAX_UNIT_FILE_BYTES = 65_536
NODE_VERSION_RE = re.compile(r"^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$")
NODE_APP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
ALLOWED_NODE_PM = frozenset({"npm", "pnpm", "yarn", "none"})
ALLOWED_NODE_APP_OPS = frozenset({"start", "stop", "restart", "enable", "disable"})
ALLOWED_FILE_SCOPES = frozenset({"user", "system"})
ALLOWED_ARCHIVE_FORMATS = frozenset({"zip", "tar.gz"})
CHMOD_MODE_RE = re.compile(r"^0?[0-7]{3,4}$")
MAX_TEXT_EDIT_BYTES = 2_097_152  # 2 MiB


class ValidationError(ValueError):
    """Raised when an input value violates a strict format or policy rule."""


def validate_username(username: Any, *, allow_reserved: bool = False) -> str:
    if not isinstance(username, str):
        raise ValidationError("Username must be a string")
    value = username.strip()
    if not USERNAME_RE.fullmatch(value):
        raise ValidationError(
            "Username must be 2-32 chars, start with a lowercase letter, "
            "and contain only lowercase letters, digits, '_' or '-'"
        )
    if not allow_reserved and value in RESERVED_USERNAMES:
        raise ValidationError(f"Username '{value}' is reserved")
    if value == "root":
        raise ValidationError("Username 'root' is forbidden")
    return value


def validate_home_dir(
    home_dir: Any, username: str, *, base_home: str = "/mnt/data/home"
) -> str:
    if not isinstance(home_dir, str):
        raise ValidationError("Home directory must be a string")
    uname = validate_username(username, allow_reserved=True)
    expected = os.path.normpath(os.path.join(base_home, uname))
    actual = os.path.normpath(home_dir.strip())
    if actual != expected or not os.path.isabs(actual):
        raise ValidationError(f"Home directory must equal '{expected}'")
    return actual


def validate_role(role: Any, *, allow_superadmin: bool = False) -> str:
    if not isinstance(role, str) or role not in ALLOWED_ROLES:
        raise ValidationError("Invalid role")
    if role == "superadmin" and not allow_superadmin:
        raise ValidationError("Cannot assign superadmin role")
    return role


def validate_password(password: Any) -> str:
    if not isinstance(password, str):
        raise ValidationError("Password must be a string")
    if len(password) < MIN_PASSWORD_LEN:
        raise ValidationError(f"Password must be at least {MIN_PASSWORD_LEN} characters")
    if len(password) > MAX_PASSWORD_LEN:
        raise ValidationError(f"Password must be at most {MAX_PASSWORD_LEN} characters")
    return password


def validate_display_name(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError("Display name must be a string")
    cleaned = value.strip()
    if len(cleaned) > 80 or any(ord(ch) < 32 for ch in cleaned):
        raise ValidationError("Display name contains invalid characters or is too long")
    return cleaned


def validate_email(value: Any, *, required: bool = False) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise ValidationError("Email is required")
        return ""
    if not isinstance(value, str):
        raise ValidationError("Email must be a string")
    cleaned = value.strip()
    if not EMAIL_RE.fullmatch(cleaned) or ".." in cleaned:
        raise ValidationError("Invalid email address")
    return cleaned


def validate_port(port: Any, *, low: int = 1024, high: int = 65535) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValidationError("Port must be an integer")
    if port < low or port > high:
        raise ValidationError(f"Port must be between {low} and {high}")
    return port


def validate_port_block(
    start: Any, end: Any, *, low: int = 1024, high: int = 65535
) -> tuple[int, int]:
    s = validate_port(start, low=low, high=high)
    e = validate_port(end, low=low, high=high)
    if e < s:
        raise ValidationError("port_end must be greater than or equal to port_start")
    if e - s > 10000:
        raise ValidationError("Port block size cannot exceed 10000")
    return s, e


def validate_subdomain_label(label: Any) -> str:
    if not isinstance(label, str):
        raise ValidationError("Subdomain label must be a string")
    value = label.strip().lower()
    if "." in value:
        raise ValidationError("Only single-level subdomain labels are allowed")
    if not DOMAIN_LABEL_RE.fullmatch(value):
        raise ValidationError(
            "Subdomain label must be 1-63 lowercase alphanumeric characters or hyphens, "
            "and cannot start or end with a hyphen"
        )
    return value


def validate_domain(domain: Any) -> str:
    if not isinstance(domain, str):
        raise ValidationError("Domain must be a string")
    value = domain.strip().lower()
    if value.endswith("."):
        value = value[:-1]
    if len(value) < 3 or len(value) > 253 or "." not in value:
        raise ValidationError("Domain must be a valid FQDN (e.g. app.example.com)")
    labels = value.split(".")
    if len(labels) < 2:
        raise ValidationError("Domain must contain at least two labels")
    for lbl in labels:
        if not DOMAIN_LABEL_RE.fullmatch(lbl):
            raise ValidationError(f"Invalid domain label '{lbl}'")
    if labels[-1].isdigit():
        raise ValidationError("Domain TLD cannot be all numeric")
    return value


def validate_client_max_body(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("client_max_body must be a string")
    cleaned = value.strip().lower()
    if not CLIENT_MAX_BODY_RE.fullmatch(cleaned):
        raise ValidationError("client_max_body must match e.g. 10m, 100m, 1g")
    return cleaned


def validate_key_title(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("Key title must be a string")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > KEY_TITLE_MAX_LEN:
        raise ValidationError(f"Key title must be 1-{KEY_TITLE_MAX_LEN} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValidationError("Key title contains control characters")
    return cleaned


def validate_ssh_pubkey_line(raw_line: Any) -> tuple[str, str, str]:
    """Validate and normalize a single OpenSSH public key line.

    Rejects authorized_keys option prefixes (such as command=, environment=,
    from=), multi-line input, and non-base64 key blobs.

    Returns:
        (key_type, normalized_key, comment)
        where normalized_key is strictly "<key_type> <base64>".
    """
    if not isinstance(raw_line, str):
        raise ValidationError("SSH public key must be a string")
    if "\n" in raw_line or "\r" in raw_line or "\x00" in raw_line:
        raise ValidationError("SSH public key must be a single line without control characters")
    stripped = raw_line.strip()
    if not stripped:
        raise ValidationError("SSH public key cannot be empty")
    if len(stripped) > 16384:
        raise ValidationError("SSH public key is too long")

    parts = stripped.split(None, 2)
    if len(parts) < 2:
        raise ValidationError("SSH public key must contain '<key-type> <base64>'")
    key_type, key_b64 = parts[0], parts[1]
    comment = parts[2].strip() if len(parts) == 3 else ""

    if key_type not in ALLOWED_SSH_KEY_TYPES:
        raise ValidationError(
            "Unsupported SSH key type or disallowed authorized_keys options prefix"
        )
    try:
        decoded = base64.b64decode(key_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValidationError("SSH public key data is not valid base64") from exc
    if len(decoded) < 16:
        raise ValidationError("SSH public key blob is unexpectedly short")

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in comment):
        comment = ""
    return key_type, f"{key_type} {key_b64}", comment[:128]


def validate_json_object(
    raw: Any, *, max_bytes: int = MAX_SETTINGS_JSON_BYTES
) -> tuple[dict[str, Any], str]:
    """Validate a JSON object (as str or dict) and return (parsed_dict, canonical_text)."""
    if isinstance(raw, dict):
        text = json.dumps(raw, indent=2, ensure_ascii=False)
    elif isinstance(raw, str):
        text = raw
    else:
        raise ValidationError("Settings must be a JSON object or JSON string")

    encoded = text.encode("utf-8")
    if len(encoded) > max_bytes:
        raise ValidationError(f"JSON payload exceeds maximum size of {max_bytes} bytes")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Invalid JSON: {exc.msg} (line {exc.lineno})") from exc
    if not isinstance(parsed, dict):
        raise ValidationError("Top-level JSON value must be an object")
    formatted = json.dumps(parsed, indent=2, ensure_ascii=False) + "\n"
    if len(formatted.encode("utf-8")) > max_bytes:
        raise ValidationError(f"Formatted JSON exceeds maximum size of {max_bytes} bytes")
    return parsed, formatted


def validate_pem_bundle(cert_pem: Any, key_pem: Any) -> tuple[str, str]:
    if not isinstance(cert_pem, str) or not isinstance(key_pem, str):
        raise ValidationError("Certificate and private key must be PEM strings")
    cert = cert_pem.strip() + "\n"
    key = key_pem.strip() + "\n"
    if len(cert.encode("utf-8")) > MAX_PEM_BYTES or len(key.encode("utf-8")) > MAX_PEM_BYTES:
        raise ValidationError("PEM input exceeds maximum allowed size")
    if "-----BEGIN CERTIFICATE-----" not in cert or "-----END CERTIFICATE-----" not in cert:
        raise ValidationError("Certificate does not look like valid PEM")
    if "-----BEGIN " not in key or "PRIVATE KEY-----" not in key:
        raise ValidationError("Private key does not look like valid PEM")
    return cert, key


def validate_docker_op(op: Any) -> str:
    if not isinstance(op, str) or op not in ALLOWED_DOCKER_OPS:
        raise ValidationError("Docker operation must be start, stop, or restart")
    return op


def validate_tls_mode(mode: Any) -> str:
    if not isinstance(mode, str) or mode not in ALLOWED_TLS_MODES:
        raise ValidationError("TLS mode must be cf_origin or http_only")
    return mode


def validate_keygen_type(key_type: Any) -> str:
    if not isinstance(key_type, str) or key_type.strip().lower() not in ALLOWED_KEYGEN_TYPES:
        raise ValidationError("Key type must be ed25519, rsa, or ecdsa")
    return key_type.strip().lower()


def validate_passphrase(passphrase: Any) -> str:
    if passphrase is None:
        return ""
    if not isinstance(passphrase, str):
        raise ValidationError("Passphrase must be a string")
    if len(passphrase) > 256 or any(ch in passphrase for ch in ("\x00", "\n", "\r")):
        raise ValidationError("Passphrase contains invalid characters or is too long")
    return passphrase


def validate_ssh_host_alias(alias: Any) -> str:
    if not isinstance(alias, str):
        raise ValidationError("Host alias must be a string")
    cleaned = alias.strip()
    if not SSH_HOST_ALIAS_RE.fullmatch(cleaned) or cleaned in (".", ".."):
        raise ValidationError(
            "Host alias must be 1-64 characters using only letters, digits, '.', '_' or '-'"
        )
    return cleaned


def validate_instance_name(name: Any) -> str:
    if name is None:
        return ""
    if not isinstance(name, str):
        raise ValidationError("Instance name must be a string")
    cleaned = name.strip()
    if not cleaned:
        return ""
    if not SSH_HOST_ALIAS_RE.fullmatch(cleaned) or cleaned in (".", ".."):
        raise ValidationError(
            "Instance name must be 1-64 characters using only letters, digits, '.', '_' or '-'"
        )
    return cleaned


def validate_agy_version(value: Any, *, allow_latest: bool = False) -> str:
    if not isinstance(value, str):
        raise ValidationError("Version must be a string")
    cleaned = value.strip()
    if allow_latest and cleaned.lower() == "latest":
        return "latest"
    if cleaned.startswith(("v", "V")) and len(cleaned) > 1 and cleaned[1].isdigit():
        cleaned = cleaned[1:]
    if not cleaned or len(cleaned) > 64 or ".." in cleaned or not AGY_VERSION_RE.fullmatch(cleaned):
        raise ValidationError("Invalid agy-cli version string (expected e.g. 1.5.32)")
    return cleaned


def parse_agy_version_key(version: str) -> tuple[int, int, int, int, str]:
    """Return a comparable sort key for semver strings (stable > prerelease)."""
    cleaned = version.strip().lstrip("vV")
    core, sep, suffix = cleaned.partition("-")
    parts = core.split(".")
    nums: list[int] = []
    for p in parts[:3]:
        try:
            nums.append(int(p))
        except ValueError:
            nums.append(0)
    while len(nums) < 3:
        nums.append(0)
    is_stable = 0 if sep else 1
    return (nums[0], nums[1], nums[2], is_stable, suffix)


def validate_docker_name(value: Any, *, label: str = "Name", required: bool = True) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise ValidationError(f"{label} is required")
        return ""
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string")
    cleaned = value.strip()
    if not DOCKER_NAME_RE.fullmatch(cleaned):
        raise ValidationError(
            f"{label} must be 1-63 chars starting with an alphanumeric character "
            "and containing only letters, digits, '_', '.' or '-'"
        )
    return cleaned


def validate_docker_identifier(value: Any, *, label: str = "Identifier") -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be a string")
    cleaned = value.strip()
    if not DOCKER_ID_RE.fullmatch(cleaned):
        raise ValidationError(f"Invalid {label.lower()}")
    return cleaned


def validate_docker_image_ref(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("Image reference must be a string")
    cleaned = value.strip()
    if not cleaned or ".." in cleaned or not DOCKER_IMAGE_REF_RE.fullmatch(cleaned):
        raise ValidationError("Invalid Docker image reference")
    return cleaned


def validate_container_op(op: Any) -> str:
    if not isinstance(op, str) or op not in ALLOWED_CONTAINER_OPS:
        raise ValidationError("Container action must be start, stop, restart, or remove")
    return op


def validate_restart_policy(value: Any) -> str:
    if value is None or value == "":
        return "unless-stopped"
    if not isinstance(value, str) or value not in ALLOWED_RESTART_POLICIES:
        raise ValidationError(
            "Restart policy must be no, always, unless-stopped, or on-failure"
        )
    return value


def validate_container_ports(
    items: Any,
    *,
    port_start: int | None = None,
    port_end: int | None = None,
) -> list[dict[str, Any]]:
    if items is None:
        return []
    if not isinstance(items, list):
        raise ValidationError("ports must be a list")
    if len(items) > 32:
        raise ValidationError("Too many port mappings (max 32)")

    normalized: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValidationError("Each port mapping must be an object")
        hp = validate_port(item.get("host_port"), low=1024, high=65535)
        if port_start is not None and port_end is not None:
            if hp < port_start or hp > port_end:
                raise ValidationError(
                    f"Host port {hp} is outside assigned range ({port_start}-{port_end})"
                )
        cp = validate_port(item.get("container_port"), low=1, high=65535)
        proto = str(item.get("protocol") or "tcp").strip().lower()
        if proto not in ("tcp", "udp"):
            raise ValidationError("Port protocol must be tcp or udp")
        bind_ip = str(item.get("bind_ip") or "127.0.0.1").strip()
        if bind_ip not in ("127.0.0.1", "0.0.0.0"):
            raise ValidationError("bind_ip must be 127.0.0.1 or 0.0.0.0")
        key = (bind_ip, hp, proto)
        if key in seen:
            raise ValidationError(f"Duplicate host port mapping {hp}/{proto}")
        seen.add(key)
        normalized.append(
            {
                "bind_ip": bind_ip,
                "host_port": hp,
                "container_port": cp,
                "protocol": proto,
            }
        )
    return normalized


def validate_container_env(raw: Any) -> list[tuple[str, str]]:
    if raw is None:
        return []
    pairs: list[tuple[str, str]] = []
    if isinstance(raw, dict):
        items = list(raw.items())
    elif isinstance(raw, list):
        items = []
        for entry in raw:
            if isinstance(entry, dict):
                items.append((entry.get("key"), entry.get("value", "")))
            elif isinstance(entry, str) and "=" in entry:
                k, v = entry.split("=", 1)
                items.append((k.strip(), v))
            else:
                raise ValidationError("Invalid environment variable entry")
    else:
        raise ValidationError("env must be an object or list")

    if len(items) > 64:
        raise ValidationError("Too many environment variables (max 64)")
    for k, v in items:
        if not isinstance(k, str) or not ENV_KEY_RE.fullmatch(k.strip()):
            raise ValidationError(f"Invalid environment variable name '{k}'")
        val = "" if v is None else str(v)
        if len(val) > 4096 or any(ch in val for ch in ("\x00", "\r", "\n")):
            raise ValidationError(f"Invalid value for environment variable '{k}'")
        pairs.append((k.strip(), val))
    return pairs


def validate_container_volumes(
    items: Any, *, home_dir: str
) -> list[dict[str, Any]]:
    if items is None:
        return []
    if not isinstance(items, list):
        raise ValidationError("volumes must be a list")
    if len(items) > 16:
        raise ValidationError("Too many volume mounts (max 16)")
    norm_home = os.path.normpath(home_dir)
    if not os.path.isabs(norm_home):
        raise ValidationError("Invalid user home_dir")

    mounts: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValidationError("Each volume mount must be an object")
        raw_src = item.get("source")
        raw_dst = item.get("target")
        ro = bool(item.get("readonly", False))
        if not isinstance(raw_src, str) or not raw_src.strip():
            raise ValidationError("Volume source is required")
        if not isinstance(raw_dst, str) or not raw_dst.strip():
            raise ValidationError("Volume target path is required")
        src = raw_src.strip()
        dst = os.path.normpath(raw_dst.strip())
        if (
            not dst.startswith("/")
            or dst == "/"
            or len(dst) > 255
            or any(ch in dst for ch in ("\x00", "\r", "\n", ":"))
        ):
            raise ValidationError(f"Invalid container mount path '{raw_dst}'")
        if dst in seen_targets:
            raise ValidationError(f"Duplicate container mount path '{dst}'")
        seen_targets.add(dst)

        # Named volume (no slash) vs home-directory bind path
        if "/" not in src and not src.startswith(".") and not src.startswith("~"):
            vol_name = validate_docker_name(src, label="Volume name")
            mounts.append(
                {"kind": "volume", "source": vol_name, "target": dst, "readonly": ro}
            )
        else:
            if any(ch in src for ch in ("\x00", "\r", "\n", ":")):
                raise ValidationError("Bind mount source contains invalid characters")
            if src == "~" or src.startswith("~/"):
                candidate = os.path.join(norm_home, src[2:])
            elif os.path.isabs(src):
                candidate = src
            else:
                candidate = os.path.join(norm_home, src)
            resolved = os.path.normpath(candidate)
            if resolved != norm_home and not resolved.startswith(norm_home + os.sep):
                raise ValidationError(
                    f"Bind mount source must reside within home directory ({norm_home})"
                )
            mounts.append(
                {"kind": "bind", "source": resolved, "target": dst, "readonly": ro}
            )
    return mounts


def validate_subnet_cidr(value: Any) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return ""
    if not isinstance(value, str):
        raise ValidationError("Subnet must be a CIDR string")
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ValidationError(f"Invalid subnet CIDR: {exc}") from exc
    return str(net)


def validate_ip_addr(value: Any) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return ""
    if not isinstance(value, str):
        raise ValidationError("IP address must be a string")
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address: {exc}") from exc
    return str(ip)


def is_subdomain_or_equal(candidate: str, base: str) -> bool:
    c = candidate.lower().rstrip(".")
    b = base.lower().rstrip(".")
    return c == b or c.endswith("." + b)


def validate_screen_name(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("Screen session name must be a string")
    cleaned = value.strip()
    if not SCREEN_NAME_RE.fullmatch(cleaned) or cleaned in (".", ".."):
        raise ValidationError(
            "会话名称需为 1-64 位字母/数字开头，仅支持字母、数字、'.'、'_'、'-'"
        )
    return cleaned


def validate_screen_session_id(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("Screen session id must be a string")
    cleaned = value.strip()
    if not SCREEN_SESSION_ID_RE.fullmatch(cleaned) or ".." in cleaned:
        raise ValidationError("Invalid screen session identifier")
    return cleaned


def validate_screen_cwd(value: Any, *, home_dir: str) -> str:
    norm_home = os.path.normpath(home_dir)
    if not os.path.isabs(norm_home):
        raise ValidationError("Invalid user home_dir")
    if value is None or (isinstance(value, str) and not value.strip()):
        return norm_home
    if not isinstance(value, str):
        raise ValidationError("Working directory must be a string")
    raw = value.strip()
    if len(raw) > 512 or any(ord(ch) < 32 for ch in raw):
        raise ValidationError("Working directory contains invalid characters or is too long")
    if raw == "~":
        return norm_home
    if raw.startswith("~/"):
        return os.path.normpath(os.path.join(norm_home, raw[2:]))
    if os.path.isabs(raw):
        return os.path.normpath(raw)
    return os.path.normpath(os.path.join(norm_home, raw))


def validate_screen_command(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError("Initial command must be a string")
    cleaned = value.strip()
    if len(cleaned) > 4096:
        raise ValidationError("Initial command is too long (max 4096 chars)")
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValidationError("Initial command must be a single line without NUL bytes")
    return cleaned


def validate_screen_send_text(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("Text to send must be a string")
    if len(value) > 4096:
        raise ValidationError("Input text too long (max 4096 chars)")
    if "\x00" in value:
        raise ValidationError("Input text cannot contain NUL bytes")
    return value


def validate_terminal_size(cols: Any, rows: Any) -> tuple[int, int]:
    if isinstance(cols, bool) or isinstance(rows, bool):
        raise ValidationError("Terminal dimensions must be integers")
    try:
        c = int(cols)
        r = int(rows)
    except (TypeError, ValueError) as exc:
        raise ValidationError("Terminal dimensions must be integers") from exc
    if not (20 <= c <= 400) or not (5 <= r <= 200):
        raise ValidationError("Terminal dimensions out of range (cols 20-400, rows 5-200)")
    return c, r


def validate_systemd_scope(value: Any) -> str:
    if not isinstance(value, str) or value.strip() not in ALLOWED_SYSTEMD_SCOPES:
        raise ValidationError("Systemd scope must be 'user' or 'system'")
    return value.strip()


def validate_systemd_unit(
    value: Any, *, require_service: bool = True, allow_template: bool = False
) -> str:
    if not isinstance(value, str):
        raise ValidationError("Unit name must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError("Unit name is required")
    if require_service and "." not in cleaned:
        cleaned = f"{cleaned}.service"
    if (
        not SYSTEMD_UNIT_RE.fullmatch(cleaned)
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
    ):
        raise ValidationError(
            "服务名称格式无效（仅支持字母、数字及 . _ @ : -，需以字母或数字开头）"
        )
    if require_service and not cleaned.endswith(".service"):
        raise ValidationError("仅支持 .service 类型的 systemd 服务单元")
    if not allow_template and cleaned.endswith("@.service"):
        raise ValidationError("不支持直接操作模板单元 (@.service)，请指定实例名")
    return cleaned


def validate_systemd_op(value: Any) -> str:
    if not isinstance(value, str) or value.strip() not in ALLOWED_SYSTEMD_OPS:
        raise ValidationError(f"Unsupported systemd operation: {value!r}")
    return value.strip()


def validate_systemd_unit_content(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("Unit file content must be a string")
    encoded = value.encode("utf-8")
    if not value.strip():
        raise ValidationError("服务单元文件内容不能为空")
    if len(encoded) > MAX_UNIT_FILE_BYTES:
        raise ValidationError(f"服务单元文件过大（上限 {MAX_UNIT_FILE_BYTES} 字节）")
    if "\x00" in value:
        raise ValidationError("服务单元文件不能包含 NUL 字节")
    lines = [ln.strip() for ln in value.splitlines()]
    if "[Service]" not in lines and "[Unit]" not in lines:
        raise ValidationError("服务单元文件须包含有效的 [Unit] 或 [Service] 段")
    return value.replace("\r\n", "\n").rstrip("\n") + "\n"


def validate_journal_lines(value: Any) -> int:
    if isinstance(value, bool):
        raise ValidationError("lines must be an integer")
    try:
        n = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("lines must be an integer") from exc
    if not (1 <= n <= 2000):
        raise ValidationError("lines must be between 1 and 2000")
    return n


def validate_journal_since(value: Any) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return ""
    if not isinstance(value, str):
        raise ValidationError("since must be a string")
    cleaned = value.strip()
    if cleaned.startswith("-") or not JOURNAL_SINCE_RE.fullmatch(cleaned):
        raise ValidationError("Invalid journal 'since' filter")
    return cleaned


def validate_journal_priority(value: Any) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return ""
    if not isinstance(value, str):
        raise ValidationError("priority must be a string")
    cleaned = value.strip().lower()
    if cleaned not in ALLOWED_JOURNAL_PRIORITIES:
        raise ValidationError("Invalid journal priority level")
    return cleaned


def validate_node_version(value: Any, *, allow_system: bool = True) -> str:
    if not isinstance(value, str):
        raise ValidationError("Node version must be a string")
    cleaned = value.strip()
    if allow_system and cleaned.lower() in ("", "system"):
        return "system"
    if cleaned.startswith("v") or cleaned.startswith("V"):
        cleaned = cleaned[1:]
    if not NODE_VERSION_RE.fullmatch(cleaned):
        raise ValidationError("Node 版本号格式无效（示例：22.14.0 或 system）")
    return cleaned


def parse_node_version_key(version: str) -> tuple[int, int, int]:
    cleaned = version.lstrip("vV")
    parts = cleaned.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return (0, 0, 0)
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def validate_node_app_name(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("Node app name must be a string")
    cleaned = value.strip().lower()
    if not NODE_APP_NAME_RE.fullmatch(cleaned):
        raise ValidationError("应用名称需为 1-48 位小写字母、数字、'_' 或 '-'，且以字母或数字开头")
    return cleaned


def validate_node_pm(value: Any) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return "npm"
    if not isinstance(value, str) or value.strip().lower() not in ALLOWED_NODE_PM:
        raise ValidationError("包管理器仅支持 npm、pnpm、yarn 或 none")
    return value.strip().lower()


def validate_node_app_op(value: Any) -> str:
    if not isinstance(value, str) or value.strip() not in ALLOWED_NODE_APP_OPS:
        raise ValidationError(f"不支持的 Node 应用操作：{value!r}")
    return value.strip()


def validate_node_cmd(value: Any, *, required: bool = False, label: str = "命令") -> str:
    if value is None:
        cleaned = ""
    elif isinstance(value, str):
        cleaned = value.strip()
    else:
        raise ValidationError(f"{label}必须是字符串")
    if required and not cleaned:
        raise ValidationError(f"{label}不能为空")
    if len(cleaned) > 2048:
        raise ValidationError(f"{label}过长（上限 2048 字符）")
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValidationError(f"{label}必须为单行且不能包含非法控制字符")
    return cleaned


def validate_file_scope(value: Any) -> str:
    if not isinstance(value, str) or value.strip() not in ALLOWED_FILE_SCOPES:
        raise ValidationError("文件管理作用域仅支持 user 或 system")
    return value.strip()


def validate_file_entry_name(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("名称必须是字符串")
    cleaned = value.strip()
    if (
        not cleaned
        or cleaned in (".", "..")
        or "/" in cleaned
        or "\\" in cleaned
        or len(cleaned) > 255
        or any(ord(ch) < 32 for ch in cleaned)
    ):
        raise ValidationError("文件或目录名称无效（不可包含 /、.. 或控制字符）")
    return cleaned


def validate_chmod_mode(value: Any) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        if 0 <= value <= 0o7777:
            return value
        raise ValidationError("权限数值超出范围")
    if not isinstance(value, str) or not CHMOD_MODE_RE.fullmatch(value.strip()):
        raise ValidationError("权限格式无效（请输入 3~4 位八进制，如 755 或 0644）")
    mode = int(value.strip(), 8)
    if not (0 <= mode <= 0o7777):
        raise ValidationError("权限数值超出范围")
    return mode


def validate_archive_format(value: Any) -> str:
    if not isinstance(value, str) or value.strip().lower() not in ALLOWED_ARCHIVE_FORMATS:
        raise ValidationError("压缩格式仅支持 zip 或 tar.gz")
    return value.strip().lower()
