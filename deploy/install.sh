#!/usr/bin/env bash
# Idempotent host installer / upgrader for upanel (run as root via sudo).
# All host-specific values (domains, admin username, emails, paths) are passed
# via environment variables or stored in /etc/upanel/upanel.env (0600).
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: deploy/install.sh must be run as root (e.g. sudo ./deploy/install.sh)" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
INSTALL_DIR="${UPANEL_INSTALL_DIR:-/opt/upanel}"
ENV_FILE="${UPANEL_ENV_FILE:-/etc/upanel/upanel.env}"

# Capture caller-supplied overrides before sourcing an existing env file
CLI_BASE_DOMAIN="${UPANEL_BASE_DOMAIN:-}"
CLI_PORTAL_FQDN="${UPANEL_PORTAL_FQDN:-}"
CLI_SSH_HOST="${UPANEL_SSH_HOST:-}"
CLI_ADMIN_USER="${UPANEL_ADMIN_USER:-}"
CLI_EXISTING_USERS="${UPANEL_EXISTING_USERS:-}"
CLI_PROTECTED_USERS="${UPANEL_PROTECTED_USERS:-}"
CLI_CERTBOT_EMAIL="${UPANEL_CERTBOT_EMAIL:-}"
CLI_AGY_SOURCE="${UPANEL_AGY_SOURCE:-}"
CLI_IMAGE="${UPANEL_IMAGE:-}"
CLI_BASE_HOME="${UPANEL_BASE_HOME:-}"
CLI_COOKIE_SECURE="${UPANEL_COOKIE_SECURE:-}"
CLI_PORTAL_URL="${UPANEL_PORTAL_URL:-}"
CLI_PULL_IMAGE="${UPANEL_PULL_IMAGE:-false}"
CLI_SKIP_APT="${UPANEL_SKIP_APT:-false}"
CLI_ALLOW_EMPTY_ADMIN_KEYS="${UPANEL_ALLOW_EMPTY_ADMIN_KEYS:-false}"

if [[ -f "${ENV_FILE}" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "${ENV_FILE}"
    set +a
fi

UPANEL_BASE_DOMAIN="${CLI_BASE_DOMAIN:-${UPANEL_BASE_DOMAIN:-}}"
UPANEL_PORTAL_FQDN="${CLI_PORTAL_FQDN:-${UPANEL_PORTAL_FQDN:-}}"
if [[ -z "${UPANEL_PORTAL_FQDN}" && -n "${UPANEL_BASE_DOMAIN}" ]]; then
    UPANEL_PORTAL_FQDN="portal.${UPANEL_BASE_DOMAIN}"
fi
UPANEL_SSH_HOST="${CLI_SSH_HOST:-${UPANEL_SSH_HOST:-${UPANEL_BASE_DOMAIN:-${UPANEL_PORTAL_FQDN}}}}"
UPANEL_ADMIN_USER="${CLI_ADMIN_USER:-${UPANEL_ADMIN_USER:-}}"
UPANEL_EXISTING_USERS="${CLI_EXISTING_USERS:-${UPANEL_EXISTING_USERS:-}}"
UPANEL_PROTECTED_USERS="${CLI_PROTECTED_USERS:-${UPANEL_PROTECTED_USERS:-}}"
UPANEL_CERTBOT_EMAIL="${CLI_CERTBOT_EMAIL:-${UPANEL_CERTBOT_EMAIL:-}}"
UPANEL_AGY_SOURCE="${CLI_AGY_SOURCE:-${UPANEL_AGY_SOURCE:-}}"
UPANEL_IMAGE="${CLI_IMAGE:-${UPANEL_IMAGE:-upanel-web:local}}"
UPANEL_BASE_HOME="${CLI_BASE_HOME:-${UPANEL_BASE_HOME:-/mnt/data/home}}"
UPANEL_COOKIE_SECURE="${CLI_COOKIE_SECURE:-${UPANEL_COOKIE_SECURE:-true}}"
UPANEL_PORTAL_URL="${CLI_PORTAL_URL:-${UPANEL_PORTAL_URL:-}}"
UPANEL_NGINX_CONTAINER="${UPANEL_NGINX_CONTAINER:-upanel-nginx}"

for required_var in UPANEL_BASE_DOMAIN UPANEL_PORTAL_FQDN UPANEL_ADMIN_USER UPANEL_CERTBOT_EMAIL; do
    if [[ -z "${!required_var}" ]]; then
        echo "ERROR: ${required_var} must be set (via env or ${ENV_FILE})" >&2
        exit 1
    fi
done

if ! id -u "${UPANEL_ADMIN_USER}" >/dev/null 2>&1; then
    echo "ERROR: Linux user '${UPANEL_ADMIN_USER}' does not exist on this host" >&2
    exit 1
fi

echo "==> Checking disk space"
df -h / "$(dirname "${UPANEL_BASE_HOME}")" 2>/dev/null || df -h /

if [[ "${CLI_SKIP_APT}" != "true" ]]; then
    echo "==> Installing host prerequisites"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq slirp4netns systemd-container certbot openssl uidmap dbus-user-session ca-certificates screen
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker is not installed on this host" >&2
    exit 1
fi

echo "==> Ensuring upanel system user/group"
if ! getent group upanel >/dev/null 2>&1; then
    if getent group "${UPANEL_GID:-990}" >/dev/null 2>&1; then
        groupadd --system upanel
    else
        groupadd --system --gid "${UPANEL_GID:-990}" upanel
    fi
fi
UPANEL_GID="$(getent group upanel | cut -d: -f3)"

if ! id -u upanel >/dev/null 2>&1; then
    if getent passwd "${UPANEL_UID:-990}" >/dev/null 2>&1; then
        useradd --system --gid upanel --no-create-home --shell /usr/sbin/nologin upanel
    else
        useradd --system --uid "${UPANEL_UID:-990}" --gid upanel --no-create-home --shell /usr/sbin/nologin upanel
    fi
fi
UPANEL_UID="$(id -u upanel)"

echo "==> Creating host directories"
mkdir -p \
    "${INSTALL_DIR}/assets" \
    /etc/upanel/nginx/conf.d \
    /etc/upanel/certs \
    /var/lib/upanel \
    /var/lib/upanel/prometheus \
    /var/lib/upanel/grafana \
    /var/www/certbot \
    /run/upanel \
    "${UPANEL_BASE_HOME}" \
    /mnt/data/upanel-archives \
    /etc/ssh/authorized_keys.d

chmod 0750 /etc/upanel
chmod 0755 /etc/upanel/nginx /etc/upanel/nginx/conf.d /etc/upanel/certs /var/www/certbot "${UPANEL_BASE_HOME}" /etc/ssh/authorized_keys.d
chmod 0700 /mnt/data/upanel-archives
chown -R "${UPANEL_UID}:${UPANEL_GID}" /var/lib/upanel
chmod 0750 /var/lib/upanel /var/lib/upanel/prometheus /var/lib/upanel/grafana
chown "root:${UPANEL_GID}" /run/upanel
chmod 0750 /run/upanel

if [[ "${REPO_DIR}" != "${INSTALL_DIR}" ]]; then
    echo "==> Syncing repository from ${REPO_DIR} to ${INSTALL_DIR}"
    if command -v rsync >/dev/null 2>&1; then
        rsync -a --delete \
            --exclude '.git' \
            --exclude 'assets' \
            --exclude '.venv' \
            --exclude '__pycache__' \
            "${REPO_DIR}/" "${INSTALL_DIR}/"
    else
        for item in shared worker web deploy docker-compose.yml .dockerignore .env.example README.md; do
            if [[ -e "${REPO_DIR}/${item}" ]]; then
                rm -rf "${INSTALL_DIR:?}/${item}"
                cp -a "${REPO_DIR}/${item}" "${INSTALL_DIR}/${item}"
            fi
        done
    fi
fi
chmod +x "${INSTALL_DIR}/deploy/install.sh" "${INSTALL_DIR}/deploy/reload-upanel-nginx.sh"

if [[ -n "${UPANEL_AGY_SOURCE}" ]]; then
    if [[ -f "${UPANEL_AGY_SOURCE}" ]]; then
        echo "==> Copying agy-cli seed binary"
        cp --reflink=auto -f "${UPANEL_AGY_SOURCE}" "${INSTALL_DIR}/assets/agy"
        chown root:root "${INSTALL_DIR}/assets/agy"
        chmod 0755 "${INSTALL_DIR}/assets/agy"
    else
        echo "WARNING: UPANEL_AGY_SOURCE='${UPANEL_AGY_SOURCE}' not found; skipping seed copy" >&2
    fi
fi

if [[ -z "${UPANEL_WORKER_TOKEN:-}" ]]; then
    UPANEL_WORKER_TOKEN="$(openssl rand -hex 32)"
fi

echo "==> Writing ${ENV_FILE} (mode 0600)"
umask 077
cat > "${ENV_FILE}.tmp" <<EOF
UPANEL_BASE_DOMAIN=${UPANEL_BASE_DOMAIN}
UPANEL_PORTAL_FQDN=${UPANEL_PORTAL_FQDN}
UPANEL_SSH_HOST=${UPANEL_SSH_HOST}
UPANEL_PORTAL_URL=${UPANEL_PORTAL_URL}
UPANEL_ADMIN_USER=${UPANEL_ADMIN_USER}
UPANEL_PROTECTED_USERS=${UPANEL_PROTECTED_USERS}
UPANEL_EXISTING_USERS=${UPANEL_EXISTING_USERS}
UPANEL_CERTBOT_EMAIL=${UPANEL_CERTBOT_EMAIL}
UPANEL_IMAGE=${UPANEL_IMAGE}
UPANEL_UID=${UPANEL_UID}
UPANEL_GID=${UPANEL_GID}
UPANEL_WORKER_TOKEN=${UPANEL_WORKER_TOKEN}
UPANEL_COOKIE_SECURE=${UPANEL_COOKIE_SECURE}
UPANEL_BASE_HOME=${UPANEL_BASE_HOME}
UPANEL_ARCHIVE_DIR=/mnt/data/upanel-archives
UPANEL_AGY_SOURCE=${UPANEL_AGY_SOURCE}
UPANEL_AGY_SEED_BIN=${INSTALL_DIR}/assets/agy
UPANEL_DB_PATH=/var/lib/upanel/upanel.db
UPANEL_WORKER_SOCK=/run/upanel/worker.sock
UPANEL_NGINX_CONTAINER=${UPANEL_NGINX_CONTAINER}
UPANEL_ENV_FILE=${ENV_FILE}
EOF
chown root:root "${ENV_FILE}.tmp"
chmod 0600 "${ENV_FILE}.tmp"
mv "${ENV_FILE}.tmp" "${ENV_FILE}"
umask 022

echo "==> Migrating existing SSH authorized_keys (with lockout circuit-breaker)"
PYTHONPATH="${INSTALL_DIR}" python3 - <<'PY' "${UPANEL_ADMIN_USER}" "${UPANEL_EXISTING_USERS}" "${CLI_ALLOW_EMPTY_ADMIN_KEYS}"
import os, pwd, sys
from worker.config import WorkerConfig
from worker.handlers_ssh import read_user_authorized_keys, sync_authorized_keys, validate_pubkey

admin_user = sys.argv[1]
explicit = [u.strip() for u in sys.argv[2].split(",") if u.strip()]
allow_empty = sys.argv[3].lower() == "true"
cfg = WorkerConfig()

targets = set(explicit)
targets.add(admin_user)
if not explicit:
    for entry in pwd.getpwall():
        if 1000 <= entry.pw_uid < 60000 and entry.pw_name not in ("nobody", "upanel"):
            targets.add(entry.pw_name)

admin_count = 0
for uname in sorted(targets):
    try:
        pw = pwd.getpwnam(uname)
    except KeyError:
        continue
    merged = {}
    # Preserve already-migrated managed keys if re-running install.sh
    managed_path = os.path.join(cfg.auth_keys_dir, uname)
    if os.path.isfile(managed_path) and not os.path.islink(managed_path):
        with open(managed_path, "r", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                try:
                    info = validate_pubkey(cfg, ln)
                    merged[info["fingerprint"]] = info["public_key"]
                except Exception:
                    pass
    for info in read_user_authorized_keys(cfg, pw.pw_dir):
        merged[info["fingerprint"]] = info["public_key"]
    sync_authorized_keys(cfg, uname, list(merged.values()))
    print(f"    {uname}: {len(merged)} valid key(s) -> {managed_path}")
    if uname == admin_user:
        admin_count = len(merged)

if admin_count == 0 and not allow_empty:
    print(
        f"ERROR: Admin user '{admin_user}' has 0 valid SSH public keys in "
        f"~/.ssh/authorized_keys or {cfg.auth_keys_dir}/{admin_user}. "
        "Aborting before modifying sshd_config.d to prevent SSH lockout!",
        file=sys.stderr,
    )
    sys.exit(2)
PY

echo "==> Installing sshd_config.d centralized AuthorizedKeysFile"
mkdir -p /etc/ssh/sshd_config.d
cp -f "${INSTALL_DIR}/deploy/95-upanel.conf.tmpl" /etc/ssh/sshd_config.d/95-upanel.conf
chmod 0644 /etc/ssh/sshd_config.d/95-upanel.conf
if ! sshd -t; then
    echo "ERROR: sshd -t failed; reverting 95-upanel.conf" >&2
    rm -f /etc/ssh/sshd_config.d/95-upanel.conf
    exit 1
fi
if systemctl is-active --quiet ssh; then
    systemctl reload ssh
elif systemctl is-active --quiet sshd; then
    systemctl reload sshd
fi

echo "==> Installing Certbot deploy hook and Nginx base configs"
mkdir -p /etc/letsencrypt/renewal-hooks/deploy
cp -f "${INSTALL_DIR}/deploy/reload-upanel-nginx.sh" /etc/letsencrypt/renewal-hooks/deploy/reload-upanel-nginx.sh
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/reload-upanel-nginx.sh

cp -f "${INSTALL_DIR}/deploy/nginx.conf" /etc/upanel/nginx/nginx.conf
cp -f "${INSTALL_DIR}/deploy/cloudflare-realip.conf" /etc/upanel/nginx/cloudflare-realip.conf
chmod 0644 /etc/upanel/nginx/nginx.conf /etc/upanel/nginx/cloudflare-realip.conf

if [[ ! -f /etc/upanel/nginx/conf.d/00-portal.conf ]]; then
    sed "s/__PORTAL_FQDN__/${UPANEL_PORTAL_FQDN}/g" \
        "${INSTALL_DIR}/deploy/portal-http.conf.tmpl" > /etc/upanel/nginx/conf.d/00-portal.conf
    chmod 0644 /etc/upanel/nginx/conf.d/00-portal.conf
fi

echo "==> Installing and starting upanel-worker.service"
cp -f "${INSTALL_DIR}/deploy/upanel-worker.service" /etc/systemd/system/upanel-worker.service
chmod 0644 /etc/systemd/system/upanel-worker.service
systemctl daemon-reload
systemctl enable --now upanel-worker.service
systemctl restart upanel-worker.service

for _ in $(seq 1 30); do
    if [[ -S /run/upanel/worker.sock ]]; then
        break
    fi
    sleep 0.25
done
if [[ ! -S /run/upanel/worker.sock ]]; then
    echo "ERROR: /run/upanel/worker.sock did not appear; inspect 'journalctl -u upanel-worker'" >&2
    exit 1
fi

echo "==> Starting upanel-web and upanel-nginx via Docker Compose"
if [[ "${CLI_PULL_IMAGE}" == "true" ]]; then
    docker compose --env-file "${ENV_FILE}" -f "${INSTALL_DIR}/docker-compose.yml" pull upanel-web upanel-nginx
    docker compose --env-file "${ENV_FILE}" -f "${INSTALL_DIR}/docker-compose.yml" up -d --no-build
else
    docker compose --env-file "${ENV_FILE}" -f "${INSTALL_DIR}/docker-compose.yml" up -d --build
fi

echo "==> Running idempotent bootstrap"
docker compose --env-file "${ENV_FILE}" -f "${INSTALL_DIR}/docker-compose.yml" exec -T upanel-web \
    python -m web.app.bootstrap

echo "==> Done! Keep your current SSH session open and verify SSH login in a NEW terminal before disconnecting."
