"""Strict input validators shared by the web API and privileged host worker.

Both layers invoke these validators independently so the worker never trusts
any unvalidated payload originating from the web container.
"""

from __future__ import annotations

import base64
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
ALLOWED_TLS_MODES = frozenset({"cf_origin", "http_only"})
ALLOWED_KEYGEN_TYPES = frozenset({"ed25519", "rsa", "ecdsa"})
SSH_HOST_ALIAS_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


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


def is_subdomain_or_equal(candidate: str, base: str) -> bool:
    c = candidate.lower().rstrip(".")
    b = base.lower().rstrip(".")
    return c == b or c.endswith("." + b)
