# upanel

Multi-user Linux onboarding/offboarding and self-service portal.

## Features

- **Privilege-separated architecture**:
  - `upanel-web` (FastAPI + SQLite WAL + zero-CDN SPA) runs as an unprivileged container (`cap_drop: ALL`, `no-new-privileges`).
  - `upanel-nginx` (Nginx 1.27 Alpine, `network_mode: host`) terminates ports `80/443` and proxies to `127.0.0.1`.
  - `upanel-worker` (pure Python 3 standard library) runs as a `root` host `systemd` service behind `/run/upanel/worker.sock` (`0660`), enforcing a strict action allowlist, constant-time 256-bit token auth, and independent input validation.
- **Standalone portal auth & one-time activation**:
  - Admins create accounts and share one-time expiring activation links; users set a portal password and optionally paste their first SSH key.
  - Linux accounts stay passwordless (`usermod -p '*'`) for SSH key-only login.
- **Centralized SSH key hosting**:
  - Writes `/etc/ssh/authorized_keys.d/%u` atomically (`0644 root:root`) via `/etc/ssh/sshd_config.d/95-upanel.conf`.
  - Rejects `authorized_keys` option prefixes (`command=`, `environment=`, etc.), verifies keys with `ssh-keygen -lf`, and supports admin-locked keys.
- **Root Nginx reverse proxy & TLS**:
  - Per-user contiguous port blocks (default 100 ports starting at `20000`, automatically released on hard offboarding).
  - Pre-configured base domains with **Cloudflare Origin Certificates** (15-year) and single-level subdomain claiming (first-come-first-served, reserved-label protection).
  - User-supplied custom domains with automated **Certbot HTTP-01 (webroot)** issuance and renewal hook.
- **One-click Rootless Docker**:
  - Enables `loginctl linger`, configures `DOCKERD_ROOTLESS_ROOTLESSKIT_DISABLE_HOST_LOOPBACK=true`, runs `dockerd-rootless-setuptool.sh install`, and writes `DOCKER_HOST` to `~/.bashrc`.
- **Isolated `agy-cli` management**:
  - Copies an independent `agy` binary per user (`cp --reflink=auto`) so users can run `agy update` independently.
  - Managed `~/.gemini/antigravity-cli/settings.json` editor with admin default template (merge / replace).
  - Checks version and whether a token file is non-empty via `os.lstat` without ever reading OAuth tokens.
- **Two-stage offboarding**:
  - **Suspend**: clears `authorized_keys`, locks account, stops Rootless Docker & Nginx routes, kills sessions, keeps home directory.
  - **Archive & Delete**: optional `.tar.gz` archive of the home directory, then removes OS user, keys, routes, and frees the port block.

## Quick Start (Debian / Ubuntu)

```bash
git clone https://github.com/<your-org>/upanel.git /opt/upanel
cd /opt/upanel

sudo \
  UPANEL_BASE_DOMAIN=example.com \
  UPANEL_PORTAL_FQDN=portal.example.com \
  UPANEL_ADMIN_USER=opsadmin \
  UPANEL_CERTBOT_EMAIL=admin@example.com \
  UPANEL_AGY_SOURCE=/path/to/agy \
  UPANEL_IMAGE=ghcr.io/<your-org>/upanel:latest \
  ./deploy/install.sh
```

> Pass `UPANEL_PULL_IMAGE=true` to pull the prebuilt GHCR image instead of building locally.

All host-specific configuration and the auto-generated `UPANEL_WORKER_TOKEN` are saved to `/etc/upanel/upanel.env` (`0600 root:root`). The installer prints a one-time 24-hour activation link for `UPANEL_ADMIN_USER`.

## Development & Tests

```bash
python3 -m venv .venv
.venv/bin/pip install -r web/requirements.txt pytest httpx
.venv/bin/pytest -v
```
