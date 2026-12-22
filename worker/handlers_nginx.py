"""Nginx reverse-proxy route rendering, TLS cert storage, and Certbot issuance."""

from __future__ import annotations

import os
import pwd
import tempfile
from datetime import datetime, timezone
from typing import Any

from shared.validators import (
    ValidationError,
    validate_client_max_body,
    validate_domain,
    validate_email,
    validate_pem_bundle,
    validate_port,
    validate_username,
)
from worker.config import WorkerConfig, atomic_write_text

_SECURITY_TLS_BLOCK = """\
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ssl_session_timeout 1d;
    ssl_session_cache shared:UpanelSSL:10m;
    ssl_session_tickets off;
"""

_ACME_LOCATION = """\
    location ^~ /.well-known/acme-challenge/ {
        root /var/www/certbot;
        default_type "text/plain";
        try_files $uri =404;
    }
"""


def _parse_openssl_enddate(output: str) -> str:
    # Example: "notAfter=Dec 17 05:00:00 2041 GMT"
    for line in output.splitlines():
        if line.startswith("notAfter="):
            raw = line.split("=", 1)[1].strip()
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
                try:
                    dt = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
                    return dt.isoformat()
                except ValueError:
                    continue
            return raw
    return ""


def _proxy_location_block(
    upstream: str,
    *,
    websocket: bool,
    client_max_body: str,
    sso_route_id: int | None = None,
    portal_upstream: str = "127.0.0.1:18000",
) -> str:
    ws_lines = ""
    if websocket:
        ws_lines = (
            "        proxy_http_version 1.1;\n"
            "        proxy_set_header Upgrade $http_upgrade;\n"
            "        proxy_set_header Connection $connection_upgrade;\n"
        )
    else:
        ws_lines = (
            "        proxy_http_version 1.1;\n"
            '        proxy_set_header Connection "";\n'
        )
    sso_helper_blocks = ""
    sso_auth_lines = ""
    sso_identity_headers = ""
    if sso_route_id is not None:
        sso_helper_blocks = _route_sso_locations(sso_route_id, portal_upstream)
        sso_auth_lines = (
            "        auth_request /_upanel_sso/verify;\n"
            "        auth_request_set $upanel_sso_user $upstream_http_x_upanel_user;\n"
            "        auth_request_set $upanel_sso_role $upstream_http_x_upanel_role;\n"
            "        auth_request_set $upanel_sso_email $upstream_http_x_upanel_email;\n"
            "        auth_request_set $upanel_sso_orig_method $upstream_http_x_upanel_orig_method;\n"
            "        error_page 401 = /_upanel_sso/gate;\n"
            "        error_page 403 = /_upanel_sso/forbidden;\n"
            "        proxy_intercept_errors off;\n"
        )
        sso_identity_headers = (
            "        proxy_set_header X-Upanel-User $upanel_sso_user;\n"
            "        proxy_set_header X-Upanel-Role $upanel_sso_role;\n"
            "        proxy_set_header X-Upanel-Email $upanel_sso_email;\n"
            "        proxy_set_header X-Forwarded-User $upanel_sso_user;\n"
            "        proxy_set_header Remote-User $upanel_sso_user;\n"
        )
    return (
        f"    client_max_body_size {client_max_body};\n"
        f"{sso_helper_blocks}"
        "    location / {\n"
        f"{sso_auth_lines}"
        f"        proxy_pass http://{upstream};\n"
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto $scheme;\n"
        f"{sso_identity_headers}"
        "        proxy_read_timeout 300s;\n"
        "        proxy_send_timeout 300s;\n"
        f"{ws_lines}"
        "    }\n"
    )


def _route_sso_locations(route_id: int, portal_upstream: str) -> str:
    return (
        "    location = /_upanel_sso/verify {\n"
        "        internal;\n"
        f"        proxy_pass http://{portal_upstream}/api/sso/verify;\n"
        "        proxy_pass_request_body off;\n"
        '        proxy_set_header Content-Length "";\n'
        "        proxy_set_header Cookie $http_cookie;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        f'        proxy_set_header X-Upanel-Route-Id "{route_id}";\n'
        "        proxy_set_header X-Original-Host $host;\n"
        "        proxy_set_header X-Original-Proto $scheme;\n"
        "        proxy_set_header X-Original-URI $request_uri;\n"
        "        proxy_set_header X-Original-Method $request_method;\n"
        "        proxy_set_header X-Original-Upgrade $http_upgrade;\n"
        "    }\n\n"
        "    location = /_upanel_sso/gate {\n"
        "        internal;\n"
        f"        proxy_pass http://{portal_upstream}/api/sso/gate;\n"
        "        proxy_pass_request_body off;\n"
        '        proxy_set_header Content-Length "";\n'
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto $scheme;\n"
        f'        proxy_set_header X-Upanel-Route-Id "{route_id}";\n'
        "        proxy_set_header X-Original-Host $host;\n"
        "        proxy_set_header X-Original-Proto $scheme;\n"
        "        proxy_set_header X-Original-URI $request_uri;\n"
        "        proxy_set_header X-Original-Method $upanel_sso_orig_method;\n"
        "        proxy_set_header X-Original-Upgrade $http_upgrade;\n"
        "    }\n\n"
        "    location = /_upanel_sso/forbidden {\n"
        "        internal;\n"
        f"        proxy_pass http://{portal_upstream}/api/sso/forbidden;\n"
        "        proxy_pass_request_body off;\n"
        '        proxy_set_header Content-Length "";\n'
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto $scheme;\n"
        f'        proxy_set_header X-Upanel-Route-Id "{route_id}";\n'
        "        proxy_set_header X-Original-Host $host;\n"
        "        proxy_set_header X-Original-Proto $scheme;\n"
        "        proxy_set_header X-Original-URI $request_uri;\n"
        "        proxy_set_header X-Original-Method $upanel_sso_orig_method;\n"
        "        proxy_set_header X-Upanel-User $upanel_sso_user;\n"
        "    }\n\n"
        "    location ^~ /_upanel_sso/ {\n"
        f"        proxy_pass http://{portal_upstream}/api/sso/route/{route_id}/;\n"
        "        proxy_http_version 1.1;\n"
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto $scheme;\n"
        f'        proxy_set_header X-Upanel-Route-Id "{route_id}";\n'
        "        proxy_set_header X-Original-Host $host;\n"
        "        proxy_set_header X-Original-Proto $scheme;\n"
        "    }\n\n"
    )


def _grafana_sso_locations(portal_upstream: str, grafana_upstream: str) -> str:
    return (
        "    location = /_upanel_auth_verify {\n"
        "        internal;\n"
        f"        proxy_pass http://{portal_upstream}/api/auth/nginx-verify;\n"
        "        proxy_pass_request_body off;\n"
        '        proxy_set_header Content-Length "";\n'
        "        proxy_set_header Cookie $http_cookie;\n"
        "        proxy_set_header X-Original-URI $request_uri;\n"
        "    }\n\n"
        "    location = /grafana {\n"
        "        return 302 $scheme://$host/grafana/;\n"
        "    }\n\n"
        "    location ^~ /grafana/ {\n"
        "        auth_request /_upanel_auth_verify;\n"
        "        auth_request_set $upanel_auth_user $upstream_http_x_upanel_user;\n"
        "        auth_request_set $upanel_grafana_role $upstream_http_x_upanel_grafana_role;\n"
        "        error_page 401 =302 /#/login;\n"
        f"        proxy_pass http://{grafana_upstream};\n"
        "        proxy_http_version 1.1;\n"
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto $scheme;\n"
        "        proxy_set_header X-WEBAUTH-USER $upanel_auth_user;\n"
        "        proxy_set_header X-WEBAUTH-ROLE $upanel_grafana_role;\n"
        "        proxy_set_header Upgrade $http_upgrade;\n"
        "        proxy_set_header Connection $connection_upgrade;\n"
        "        proxy_read_timeout 300s;\n"
        "    }\n"
    )


def render_portal_conf(
    portal_fqdn: str,
    *,
    upstream: str,
    grafana_upstream: str = "127.0.0.1:18300",
    cert_path: str | None = None,
    key_path: str | None = None,
) -> str:
    fqdn = validate_domain(portal_fqdn)
    headers = (
        '    add_header X-Content-Type-Options "nosniff" always;\n'
        '    add_header X-Frame-Options "DENY" always;\n'
        '    add_header Referrer-Policy "same-origin" always;\n'
    )
    grafana_block = _grafana_sso_locations(upstream, grafana_upstream)
    proxy = _proxy_location_block(upstream, websocket=True, client_max_body="100m")
    if cert_path and key_path:
        return (
            "# Managed by upanel — portal entrypoint\n"
            "server {\n"
            "    listen 80;\n"
            "    listen [::]:80;\n"
            f"    server_name {fqdn};\n"
            f"{_ACME_LOCATION}"
            "    location / {\n"
            "        return 301 https://$host$request_uri;\n"
            "    }\n"
            "}\n\n"
            "server {\n"
            "    listen 443 ssl;\n"
            "    listen [::]:443 ssl;\n"
            "    http2 on;\n"
            f"    server_name {fqdn};\n"
            f"    ssl_certificate {cert_path};\n"
            f"    ssl_certificate_key {key_path};\n"
            f"{_SECURITY_TLS_BLOCK}"
            f"{headers}"
            f"{grafana_block}"
            f"{proxy}"
            "}\n"
        )
    return (
        "# Managed by upanel — portal entrypoint (HTTP bootstrap)\n"
        "server {\n"
        "    listen 80;\n"
        "    listen [::]:80;\n"
        f"    server_name {fqdn};\n"
        f"{_ACME_LOCATION}"
        f"{headers}"
        f"{grafana_block}"
        f"{proxy}"
        "}\n"
    )


def render_route_conf(
    route: dict[str, Any], cfg: WorkerConfig
) -> tuple[int, str | None]:
    route_id = route.get("id")
    if isinstance(route_id, bool) or not isinstance(route_id, int) or route_id <= 0:
        raise ValidationError("Route id must be a positive integer")
    if not route.get("enabled", True):
        return route_id, None

    fqdn = validate_domain(route.get("fqdn"))
    target_port = validate_port(route.get("target_port"), low=1024, high=65535)
    websocket = bool(route.get("websocket", True))
    client_max_body = validate_client_max_body(route.get("client_max_body", "100m"))
    kind = route.get("kind")
    if kind not in ("subdomain", "custom"):
        raise ValidationError("Route kind must be subdomain or custom")

    tls_enabled = bool(route.get("tls_enabled", True))
    cert_path: str | None = None
    key_path: str | None = None
    container_cert: str | None = None
    container_key: str | None = None

    if tls_enabled:
        if kind == "subdomain":
            base_domain = validate_domain(route.get("base_domain"))
            c_host = os.path.join(cfg.certs_dir, base_domain, "fullchain.pem")
            k_host = os.path.join(cfg.certs_dir, base_domain, "privkey.pem")
            if os.path.isfile(c_host) and os.path.isfile(k_host):
                cert_path, key_path = c_host, k_host
                container_cert = f"/etc/upanel/certs/{base_domain}/fullchain.pem"
                container_key = f"/etc/upanel/certs/{base_domain}/privkey.pem"
        else:
            c_host = os.path.join(cfg.letsencrypt_dir, "live", fqdn, "fullchain.pem")
            k_host = os.path.join(cfg.letsencrypt_dir, "live", fqdn, "privkey.pem")
            if os.path.isfile(c_host) and os.path.isfile(k_host):
                cert_path, key_path = c_host, k_host
                container_cert = f"/etc/letsencrypt/live/{fqdn}/fullchain.pem"
                container_key = f"/etc/letsencrypt/live/{fqdn}/privkey.pem"

    sso_enabled = bool(route.get("sso_enabled", False))
    upstream = f"127.0.0.1:{target_port}"
    proxy = _proxy_location_block(
        upstream,
        websocket=websocket,
        client_max_body=client_max_body,
        sso_route_id=route_id if sso_enabled else None,
        portal_upstream=cfg.portal_upstream,
    )
    sso_tag = " [SSO]" if sso_enabled else ""

    if cert_path and key_path and container_cert and container_key:
        conf = (
            f"# Managed by upanel — route {route_id}{sso_tag}\n"
            "server {\n"
            "    listen 80;\n"
            "    listen [::]:80;\n"
            f"    server_name {fqdn};\n"
            f"{_ACME_LOCATION}"
            "    location / {\n"
            "        return 301 https://$host$request_uri;\n"
            "    }\n"
            "}\n\n"
            "server {\n"
            "    listen 443 ssl;\n"
            "    listen [::]:443 ssl;\n"
            "    http2 on;\n"
            f"    server_name {fqdn};\n"
            f"    ssl_certificate {container_cert};\n"
            f"    ssl_certificate_key {container_key};\n"
            f"{_SECURITY_TLS_BLOCK}"
            f"{proxy}"
            "}\n"
        )
    else:
        conf = (
            f"# Managed by upanel — route {route_id} (HTTP only){sso_tag}\n"
            "server {\n"
            "    listen 80;\n"
            "    listen [::]:80;\n"
            f"    server_name {fqdn};\n"
            f"{_ACME_LOCATION}"
            f"{proxy}"
            "}\n"
        )
    return route_id, conf


def check_port_owner(
    port: int,
    owner_username: str | None,
    *,
    proc_files: tuple[str, ...] = ("/proc/net/tcp", "/proc/net/tcp6"),
) -> None:
    """Refuse binding if port is actively listened on by another non-root UID."""
    if not owner_username:
        return
    uname = validate_username(owner_username, allow_reserved=True)
    try:
        expected_uid = pwd.getpwnam(uname).pw_uid
    except KeyError:
        return

    port_hex = f"{port:04X}"
    for path in proc_files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="ascii", errors="replace") as fh:
                lines = fh.readlines()[1:]
        except OSError:
            continue
        for line in lines:
            cols = line.split()
            if len(cols) < 8:
                continue
            local_addr = cols[1]
            state = cols[3]
            if state != "0A":  # TCP_LISTEN
                continue
            _, _, lport = local_addr.rpartition(":")
            if lport.upper() != port_hex:
                continue
            try:
                sock_uid = int(cols[7])
            except ValueError:
                continue
            if sock_uid != 0 and sock_uid != expected_uid:
                try:
                    other_name = pwd.getpwuid(sock_uid).pw_name
                except KeyError:
                    other_name = f"uid={sock_uid}"
                raise ValidationError(
                    f"Port {port} is currently listened on by another user ({other_name})"
                )


def _apply_conf_and_reload(
    cfg: WorkerConfig, filename: str, new_content: str | None
) -> dict[str, Any]:
    os.makedirs(cfg.nginx_conf_d, mode=0o755, exist_ok=True)
    target = os.path.join(cfg.nginx_conf_d, filename)
    had_prev = os.path.isfile(target)
    prev_content: str | None = None
    if had_prev:
        with open(target, "r", encoding="utf-8") as fh:
            prev_content = fh.read()

    try:
        if new_content is None:
            if had_prev:
                os.unlink(target)
        else:
            atomic_write_text(
                target,
                new_content,
                mode=0o644,
                uid=0,
                gid=0,
                chown_fn=cfg.chown_fn,
            )

        test_proc = cfg.cmd_runner(
            ["docker", "exec", cfg.nginx_container, "nginx", "-t"],
            timeout=15.0,
        )
        if test_proc.returncode != 0:
            err = (test_proc.stderr or test_proc.stdout or "nginx -t failed").strip()
            raise RuntimeError(f"nginx configuration test failed: {err}")

        reload_proc = cfg.cmd_runner(
            ["docker", "exec", cfg.nginx_container, "nginx", "-s", "reload"],
            timeout=15.0,
        )
        if reload_proc.returncode != 0:
            err = (
                reload_proc.stderr or reload_proc.stdout or "nginx reload failed"
            ).strip()
            raise RuntimeError(f"nginx reload failed: {err}")
    except Exception:
        # Roll back to prior state
        try:
            if had_prev and prev_content is not None:
                atomic_write_text(
                    target,
                    prev_content,
                    mode=0o644,
                    uid=0,
                    gid=0,
                    chown_fn=cfg.chown_fn,
                )
            elif not had_prev and os.path.exists(target):
                os.unlink(target)
        except OSError:
            pass
        raise

    return {"file": target, "active": new_content is not None}


def sync_route(cfg: WorkerConfig, params: dict[str, Any]) -> dict[str, Any]:
    route = params.get("route")
    if not isinstance(route, dict):
        raise ValidationError("route must be an object")
    owner_username = params.get("owner_username")
    if route.get("enabled", True) and owner_username:
        port = validate_port(route.get("target_port"), low=1024, high=65535)
        check_port_owner(port, owner_username)
    route_id, content = render_route_conf(route, cfg)
    return _apply_conf_and_reload(cfg, f"route-{route_id}.conf", content)


def delete_route(cfg: WorkerConfig, route_id: Any) -> dict[str, Any]:
    if isinstance(route_id, bool) or not isinstance(route_id, int) or route_id <= 0:
        raise ValidationError("route_id must be a positive integer")
    return _apply_conf_and_reload(cfg, f"route-{route_id}.conf", None)


def sync_portal(
    cfg: WorkerConfig, portal_fqdn: Any, base_domain: Any = None
) -> dict[str, Any]:
    fqdn = validate_domain(portal_fqdn)
    container_cert: str | None = None
    container_key: str | None = None
    if base_domain:
        bd = validate_domain(base_domain)
        c_host = os.path.join(cfg.certs_dir, bd, "fullchain.pem")
        k_host = os.path.join(cfg.certs_dir, bd, "privkey.pem")
        if os.path.isfile(c_host) and os.path.isfile(k_host):
            container_cert = f"/etc/upanel/certs/{bd}/fullchain.pem"
            container_key = f"/etc/upanel/certs/{bd}/privkey.pem"
    conf = render_portal_conf(
        fqdn,
        upstream=cfg.portal_upstream,
        grafana_upstream=cfg.grafana_upstream,
        cert_path=container_cert,
        key_path=container_key,
    )
    res = _apply_conf_and_reload(cfg, "00-portal.conf", conf)
    res["tls_active"] = bool(container_cert and container_key)
    return res


def write_cert(
    cfg: WorkerConfig, domain: Any, cert_pem: Any, key_pem: Any
) -> dict[str, str]:
    dom = validate_domain(domain)
    cert, key = validate_pem_bundle(cert_pem, key_pem)
    with tempfile.TemporaryDirectory(prefix="upanel-cert-") as td:
        c_tmp = os.path.join(td, "fullchain.pem")
        k_tmp = os.path.join(td, "privkey.pem")
        with open(c_tmp, "w", encoding="utf-8") as fh:
            fh.write(cert)
        with open(k_tmp, "w", encoding="utf-8") as fh:
            fh.write(key)
        os.chmod(k_tmp, 0o600)

        p_cert = cfg.cmd_runner(
            ["openssl", "x509", "-in", c_tmp, "-noout", "-enddate", "-pubkey"],
            timeout=10.0,
        )
        if p_cert.returncode != 0:
            raise ValidationError(
                f"Invalid X.509 certificate: {(p_cert.stderr or '').strip()}"
            )
        p_key = cfg.cmd_runner(
            ["openssl", "pkey", "-in", k_tmp, "-pubout"],
            timeout=10.0,
        )
        if p_key.returncode != 0:
            raise ValidationError(
                f"Invalid private key: {(p_key.stderr or '').strip()}"
            )

        cert_lines = p_cert.stdout.splitlines()
        cert_pub_lines = [ln for ln in cert_lines if not ln.startswith("notAfter=")]
        cert_pub = "\n".join(cert_pub_lines).strip()
        key_pub = p_key.stdout.strip()
        if not cert_pub or cert_pub != key_pub:
            raise ValidationError("Certificate public key does not match private key")

        expires_at = _parse_openssl_enddate(p_cert.stdout)

    dest_dir = os.path.join(cfg.certs_dir, dom)
    os.makedirs(dest_dir, mode=0o755, exist_ok=True)
    cert_path = os.path.join(dest_dir, "fullchain.pem")
    key_path = os.path.join(dest_dir, "privkey.pem")
    atomic_write_text(cert_path, cert, mode=0o644, uid=0, gid=0, chown_fn=cfg.chown_fn)
    atomic_write_text(key_path, key, mode=0o600, uid=0, gid=0, chown_fn=cfg.chown_fn)
    return {
        "domain": dom,
        "cert_path": f"/etc/upanel/certs/{dom}/fullchain.pem",
        "key_path": f"/etc/upanel/certs/{dom}/privkey.pem",
        "expires_at": expires_at,
    }


def issue_custom_cert(
    cfg: WorkerConfig, fqdn: Any, email: Any
) -> dict[str, str]:
    dom = validate_domain(fqdn)
    mail = validate_email(email, required=True)
    os.makedirs(cfg.certbot_webroot, mode=0o755, exist_ok=True)
    proc = cfg.cmd_runner(
        [
            "certbot",
            "certonly",
            "--webroot",
            "-w",
            cfg.certbot_webroot,
            "-d",
            dom,
            "--non-interactive",
            "--agree-tos",
            "-m",
            mail,
            "--keep-until-expiring",
        ],
        timeout=120.0,
    )
    log = "\n".join(filter(None, [proc.stdout.strip(), proc.stderr.strip()]))
    if proc.returncode != 0:
        raise RuntimeError(f"certbot failed (exit {proc.returncode}): {log}")

    cert_host = os.path.join(cfg.letsencrypt_dir, "live", dom, "fullchain.pem")
    expires_at = ""
    if os.path.isfile(cert_host):
        p_exp = cfg.cmd_runner(
            ["openssl", "x509", "-in", cert_host, "-noout", "-enddate"],
            timeout=10.0,
        )
        if p_exp.returncode == 0:
            expires_at = _parse_openssl_enddate(p_exp.stdout)
    return {
        "fqdn": dom,
        "cert_path": f"/etc/letsencrypt/live/{dom}/fullchain.pem",
        "key_path": f"/etc/letsencrypt/live/{dom}/privkey.pem",
        "expires_at": expires_at,
        "log": log,
    }
