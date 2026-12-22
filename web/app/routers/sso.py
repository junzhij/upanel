"""Per-route reverse proxy SSO gateway, auto-injected login UI, and Nginx auth_request."""

from __future__ import annotations

import html
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from web.app.config import Settings
from web.app.db import record_audit, utc_now
from web.app.deps import get_client_ip, get_db, get_settings
from web.app.security import generate_token, sha256_hex, verify_password
from web.app.services import (
    create_session,
    get_route_with_domain,
    parse_json_str_list,
    set_session_cookie,
)

router = APIRouter(tags=["sso"])

_SSO_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]

_SSO_MODE_LABELS = {
    "owner_or_admin": "仅路由所有者与管理员",
    "all_users": "所有 Upanel 活跃用户",
    "admin_only": "仅管理员",
    "allowlist": "所有者、管理员及白名单用户",
}


def _sanitize_next_uri(raw: str | None) -> str:
    if not raw or not isinstance(raw, str):
        return "/"
    val = raw.strip()
    if (
        not val.startswith("/")
        or val.startswith("//")
        or val.startswith("/\\")
        or len(val) > 2048
        or any(ch in val for ch in ("\r", "\n", "\x00"))
    ):
        return "/"
    # Prevent loops back into internal SSO endpoints
    if val == "/_upanel_sso" or val.startswith("/_upanel_sso/"):
        return "/"
    return val


def _strip_host_port(raw_host: str | None) -> str:
    if not raw_host:
        return ""
    host = raw_host.strip().lower()
    if host.startswith("["):
        end = host.find("]")
        return host[1:end] if end != -1 else host
    return host.split(":", 1)[0]


def _route_has_active_tls(route_row: sqlite3.Row) -> bool:
    if not bool(route_row["tls_enabled"]):
        return False
    if route_row["kind"] == "subdomain":
        return route_row["base_tls_mode"] == "cf_origin"
    return route_row["cert_status"] == "issued"


def _route_expected_scheme(route_row: sqlite3.Row, proto_hint: str | None = None) -> str:
    if _route_has_active_tls(route_row):
        return "https"
    if (proto_hint or "").strip().lower() == "https":
        return "https"
    return "http"


def _load_active_sso_route(conn: sqlite3.Connection, route_id: int) -> sqlite3.Row | None:
    if route_id <= 0:
        return None
    row = get_route_with_domain(conn, route_id)
    if row is None:
        return None
    if not bool(row["enabled"]) or not bool(row["sso_enabled"]):
        return None
    if row["owner_status"] not in ("active", "pending"):
        return None
    if row["kind"] == "subdomain" and row["base_enabled"] == 0:
        return None
    return row


def _is_user_authorized_for_route(
    route_row: sqlite3.Row, user_row: sqlite3.Row
) -> tuple[bool, str]:
    if user_row["status"] != "active":
        return False, "账号当前不可用"
    role = str(user_row["role"])
    is_admin = role in ("superadmin", "admin")
    is_owner = int(user_row["id"]) == int(route_row["user_id"])
    mode = str(route_row["sso_mode"] or "owner_or_admin")
    policy_label = _SSO_MODE_LABELS.get(mode, _SSO_MODE_LABELS["owner_or_admin"])
    if mode == "all_users":
        return True, policy_label
    if mode == "admin_only":
        return is_admin, policy_label
    if mode == "allowlist":
        allowed = set(parse_json_str_list(route_row["sso_allowed_users"]))
        return (is_admin or is_owner or str(user_row["username"]) in allowed), policy_label
    return (is_admin or is_owner), policy_label


def _path_matches_bypass(orig_uri: str, bypass_paths: list[str]) -> bool:
    if not bypass_paths:
        return False
    raw_path = urlsplit(orig_uri or "/").path or "/"
    decoded = unquote(raw_path)
    for candidate in (raw_path, decoded):
        if ".." in candidate or "\\" in candidate or "\x00" in candidate or "//" in candidate:
            return False
    for prefix in bypass_paths:
        if not prefix or prefix == "/":
            continue
        norm = prefix.rstrip("/")
        if decoded == norm or decoded.startswith(norm + "/"):
            return True
    return False


def _is_browser_navigation(
    request: Request, orig_method: str, orig_upgrade: str = ""
) -> bool:
    if orig_method.strip().upper() not in ("GET", "HEAD"):
        return False
    if orig_upgrade.strip().lower() == "websocket":
        return False
    if (request.headers.get("x-requested-with") or "").strip().lower() == "xmlhttprequest":
        return False
    sec_mode = (request.headers.get("sec-fetch-mode") or "").strip().lower()
    sec_dest = (request.headers.get("sec-fetch-dest") or "").strip().lower()
    if sec_mode == "navigate" or sec_dest == "document":
        return True
    if sec_mode in ("cors", "no-cors", "same-origin") or sec_dest in (
        "empty",
        "script",
        "style",
        "image",
        "font",
        "fetch",
        "worker",
        "audio",
        "video",
    ):
        return False
    accept = (request.headers.get("accept") or "").lower()
    if "text/html" in accept or "application/xhtml+xml" in accept:
        return True
    if "application/json" in accept or "text/event-stream" in accept:
        return False
    # Default for bare GET (e.g. curl or minimal clients without JSON Accept)
    return True


def _resolve_portal_session(
    conn: sqlite3.Connection, settings: Settings, request: Request
) -> tuple[sqlite3.Row, str, str] | None:
    raw_token = request.cookies.get(settings.cookie_name)
    if not raw_token:
        return None
    sid = sha256_hex(raw_token)
    row = conn.execute(
        """
        SELECT s.id AS session_id, s.expires_at AS session_expires_at, u.*
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.id = ?
        """,
        (sid,),
    ).fetchone()
    if row is None:
        return None
    try:
        expires = datetime.fromisoformat(row["session_expires_at"])
    except ValueError:
        expires = datetime.min.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        conn.execute("DELETE FROM sessions WHERE id = ?", (sid,))
        conn.commit()
        return None
    if row["status"] != "active":
        return None
    return row, str(row["session_id"]), str(row["session_expires_at"])


def _verify_proxy_grant(
    conn: sqlite3.Connection,
    settings: Settings,
    request: Request,
    route_row: sqlite3.Row,
) -> tuple[sqlite3.Row, str] | None:
    raw_grant = request.cookies.get(settings.sso_cookie_name)
    if not raw_grant:
        return None
    gh = sha256_hex(raw_grant)
    row = conn.execute(
        """
        SELECT g.token_hash AS grant_hash, g.expires_at AS grant_expires_at,
               s.expires_at AS session_expires_at, u.*
        FROM sso_grants g
        JOIN sessions s ON s.id = g.session_id
        JOIN users u ON u.id = g.user_id
        WHERE g.token_hash = ? AND g.route_id = ? AND g.fqdn = ?
        """,
        (gh, int(route_row["id"]), str(route_row["fqdn"])),
    ).fetchone()
    if row is None:
        return None
    now = datetime.now(timezone.utc)
    try:
        g_exp = datetime.fromisoformat(row["grant_expires_at"])
        s_exp = datetime.fromisoformat(row["session_expires_at"])
    except ValueError:
        g_exp = datetime.min.replace(tzinfo=timezone.utc)
        s_exp = g_exp
    if g_exp <= now or s_exp <= now:
        conn.execute("DELETE FROM sso_grants WHERE token_hash = ?", (gh,))
        conn.commit()
        return None
    if row["status"] != "active":
        return None
    return row, gh


def _mint_sso_ticket(
    conn: sqlite3.Connection,
    settings: Settings,
    *,
    route_row: sqlite3.Row,
    session_id: str,
    user_id: int,
    next_uri: str,
) -> str:
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    conn.execute("DELETE FROM sso_tickets WHERE expires_at <= ?", (now_iso,))
    raw_ticket = generate_token(32)
    expires_at = (now_dt + timedelta(seconds=max(15, settings.sso_ticket_ttl_sec))).isoformat()
    conn.execute(
        """
        INSERT INTO sso_tickets
            (token_hash, route_id, session_id, user_id, fqdn, next_uri, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            sha256_hex(raw_ticket),
            int(route_row["id"]),
            session_id,
            user_id,
            str(route_row["fqdn"]),
            next_uri,
            expires_at,
            now_iso,
        ),
    )
    return raw_ticket


def _build_authorize_url(
    settings: Settings,
    *,
    route_id: int,
    next_uri: str,
    proto: str,
    reauth: bool = False,
) -> str:
    portal_base = settings.build_portal_base_url(https_hint=settings.cookie_secure)
    q = f"route_id={route_id}&next={quote(next_uri, safe='')}&proto={quote(proto, safe='')}"
    if reauth:
        q += "&reauth=1"
    return f"{portal_base}/sso/authorize?{q}"


def _build_callback_url(route_row: sqlite3.Row, scheme: str, raw_ticket: str) -> str:
    return f"{scheme}://{route_row['fqdn']}/_upanel_sso/callback?ticket={quote(raw_ticket, safe='')}"


def _parse_route_id_header(request: Request) -> int:
    raw = (request.headers.get("x-upanel-route-id") or "").strip()
    try:
        val = int(raw)
        return val if val > 0 else 0
    except ValueError:
        return 0


# ---------------------------------------------------------------------------
# Self-contained Zero-CDN SSO HTML Templates
# ---------------------------------------------------------------------------

_SSO_BASE_CSS = """
:root {
  --bg: #f4f6fb;
  --surface: #ffffff;
  --surface-subtle: #f8f9fc;
  --border: rgba(15, 23, 42, 0.09);
  --border-strong: rgba(15, 23, 42, 0.16);
  --text: #0f172a;
  --muted: #64748b;
  --accent: #5b5bf6;
  --accent-hover: #4949e6;
  --accent-soft: rgba(91, 91, 246, 0.10);
  --danger: #dc2626;
  --danger-soft: rgba(220, 38, 38, 0.09);
  --ok: #059669;
  --ok-soft: rgba(5, 150, 105, 0.10);
  --shadow: 0 22px 54px -18px rgba(15, 23, 42, 0.16), 0 2px 6px rgba(15, 23, 42, 0.05);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0c0e14;
    --surface: #141824;
    --surface-subtle: #1a1f2e;
    --border: rgba(148, 163, 184, 0.14);
    --border-strong: rgba(148, 163, 184, 0.24);
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #7477ff;
    --accent-hover: #8689ff;
    --accent-soft: rgba(116, 119, 255, 0.16);
    --danger: #f87171;
    --danger-soft: rgba(248, 113, 113, 0.14);
    --ok: #34d399;
    --ok-soft: rgba(52, 211, 153, 0.14);
    --shadow: 0 28px 64px -20px rgba(0, 0, 0, 0.65), 0 2px 8px rgba(0, 0, 0, 0.35);
  }
}
:root[data-theme="light"] {
  --bg: #f4f6fb; --surface: #ffffff; --surface-subtle: #f8f9fc;
  --border: rgba(15, 23, 42, 0.09); --border-strong: rgba(15, 23, 42, 0.16);
  --text: #0f172a; --muted: #64748b; --accent: #5b5bf6; --accent-hover: #4949e6;
  --accent-soft: rgba(91, 91, 246, 0.10); --danger: #dc2626; --danger-soft: rgba(220, 38, 38, 0.09);
  --ok: #059669; --ok-soft: rgba(5, 150, 105, 0.10);
  --shadow: 0 22px 54px -18px rgba(15, 23, 42, 0.16), 0 2px 6px rgba(15, 23, 42, 0.05);
}
:root[data-theme="dark"] {
  --bg: #0c0e14; --surface: #141824; --surface-subtle: #1a1f2e;
  --border: rgba(148, 163, 184, 0.14); --border-strong: rgba(148, 163, 184, 0.24);
  --text: #f1f5f9; --muted: #94a3b8; --accent: #7477ff; --accent-hover: #8689ff;
  --accent-soft: rgba(116, 119, 255, 0.16); --danger: #f87171; --danger-soft: rgba(248, 113, 113, 0.14);
  --ok: #34d399; --ok-soft: rgba(52, 211, 153, 0.14);
  --shadow: 0 28px 64px -20px rgba(0, 0, 0, 0.65), 0 2px 8px rgba(0, 0, 0, 0.35);
}
* { box-sizing: border-box; }
html, body {
  margin: 0; padding: 0; min-height: 100%;
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  background: var(--bg); color: var(--text);
  -webkit-font-smoothing: antialiased;
}
.sso-wrap {
  position: relative; min-height: 100vh; display: flex; align-items: center; justify-content: center;
  padding: 24px 16px; overflow: hidden;
}
.sso-grid {
  position: fixed; inset: 0; pointer-events: none; z-index: 0;
  background-image:
    radial-gradient(640px 420px at 18% 12%, var(--accent-soft), transparent 70%),
    radial-gradient(560px 380px at 85% 88%, var(--ok-soft), transparent 70%),
    linear-gradient(to right, var(--border) 1px, transparent 1px),
    linear-gradient(to bottom, var(--border) 1px, transparent 1px);
  background-size: 100% 100%, 100% 100%, 36px 36px, 36px 36px;
  mask-image: radial-gradient(circle at 50% 45%, black 42%, transparent 92%);
}
.sso-card {
  position: relative; z-index: 1; width: 100%; max-width: 420px;
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 20px; padding: 30px 28px 24px; box-shadow: var(--shadow);
}
.sso-brand {
  display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px;
}
.sso-brand-left { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; letter-spacing: -0.01em; }
.sso-mark {
  width: 30px; height: 30px; border-radius: 9px;
  background: linear-gradient(135deg, var(--accent), #8b5cf6);
  color: #fff; display: inline-flex; align-items: center; justify-content: center;
  font-weight: 800; font-size: 15px; box-shadow: 0 6px 16px -4px rgba(91, 91, 246, 0.5);
}
.sso-pill {
  display: inline-flex; align-items: center; gap: 5px; font-size: 11px; font-weight: 600;
  padding: 4px 9px; border-radius: 999px; background: var(--accent-soft); color: var(--accent);
}
.sso-pill.danger { background: var(--danger-soft); color: var(--danger); }
.sso-pill.ok { background: var(--ok-soft); color: var(--ok); }
h1 { margin: 0 0 6px; font-size: 21px; font-weight: 700; letter-spacing: -0.02em; }
.sub { margin: 0 0 18px; font-size: 13px; color: var(--muted); line-height: 1.55; }
.target-box {
  display: flex; align-items: flex-start; gap: 11px; padding: 12px 14px;
  border-radius: 13px; background: var(--surface-subtle); border: 1px solid var(--border);
  margin-bottom: 20px;
}
.target-icon {
  width: 32px; height: 32px; border-radius: 9px; flex: 0 0 auto;
  background: var(--accent-soft); color: var(--accent);
  display: inline-flex; align-items: center; justify-content: center;
}
.target-meta { min-width: 0; flex: 1; }
.target-host {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 13.5px; font-weight: 600; word-break: break-all;
}
.target-detail {
  margin-top: 3px; font-size: 12px; color: var(--muted);
  display: flex; flex-wrap: wrap; gap: 6px; align-items: center;
}
.mono-chip {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11px; padding: 1px 6px; border-radius: 6px;
  background: var(--surface); border: 1px solid var(--border);
  max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.field { margin-bottom: 14px; }
.field label { display: block; font-size: 12.5px; font-weight: 600; margin-bottom: 6px; color: var(--text); }
.input-wrap { position: relative; }
.field input {
  width: 100%; height: 42px; padding: 0 13px; border-radius: 11px;
  border: 1px solid var(--border-strong); background: var(--surface-subtle); color: var(--text);
  font-size: 14px; outline: none; transition: border-color .15s, box-shadow .15s, background .15s;
}
.field input:focus {
  border-color: var(--accent); background: var(--surface);
  box-shadow: 0 0 0 3px var(--accent-soft);
}
.pw-toggle {
  position: absolute; right: 8px; top: 50%; transform: translateY(-50%);
  border: none; background: transparent; color: var(--muted); cursor: pointer;
  padding: 5px 7px; font-size: 12px; border-radius: 7px;
}
.pw-toggle:hover { color: var(--text); background: var(--border); }
.err-box {
  display: none; margin-bottom: 14px; padding: 10px 12px; border-radius: 10px;
  background: var(--danger-soft); color: var(--danger); font-size: 12.5px; line-height: 1.5;
}
.err-box.show { display: block; }
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  height: 42px; padding: 0 16px; border-radius: 11px; font-size: 14px; font-weight: 600;
  border: 1px solid var(--border-strong); background: var(--surface-subtle); color: var(--text);
  text-decoration: none; cursor: pointer; transition: transform .12s, background .15s, border-color .15s;
}
.btn:hover { background: var(--border); }
.btn:active { transform: scale(0.99); }
.btn-primary {
  width: 100%; border-color: transparent; background: var(--accent); color: #fff;
  box-shadow: 0 8px 20px -6px rgba(91, 91, 246, 0.55);
}
.btn-primary:hover { background: var(--accent-hover); }
.btn-primary:disabled { opacity: 0.72; cursor: wait; }
.btn-row { display: flex; flex-direction: column; gap: 10px; margin-top: 18px; }
.foot {
  margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--border);
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  font-size: 11.5px; color: var(--muted);
}
.foot a { color: var(--accent); text-decoration: none; font-weight: 500; }
.foot a:hover { text-decoration: underline; }
.spinner {
  width: 15px; height: 15px; border-radius: 50%;
  border: 2px solid rgba(255,255,255,0.35); border-top-color: #fff;
  animation: spin 0.7s linear infinite; display: inline-block;
}
@keyframes spin { to { transform: rotate(360deg); } }
@keyframes shake {
  0%, 100% { transform: translateX(0); }
  20% { transform: translateX(-7px); }
  45% { transform: translateX(6px); }
  70% { transform: translateX(-4px); }
}
.shake { animation: shake 0.36s cubic-bezier(0.36, 0.07, 0.19, 0.97); }
"""

_THEME_SYNC_SCRIPT = """<script>
(function(){
  try {
    var t = localStorage.getItem("upanel_theme");
    if (t === "dark" || t === "light") document.documentElement.setAttribute("data-theme", t);
  } catch (e) {}
})();
</script>"""


def _render_sso_login_html(
    *,
    route_id: int,
    fqdn: str,
    next_uri: str,
    proto: str,
    policy_label: str,
    portal_base: str,
    error_message: str = "",
    prefill_username: str = "",
    current_username: str = "",
) -> str:
    esc = lambda s: html.escape(str(s), quote=True)
    path_chip = (
        f'<span class="mono-chip" title="{esc(next_uri)}">{esc(next_uri)}</span>'
        if next_uri and next_uri != "/"
        else ""
    )
    reauth_note = (
        f'<p class="sub">当前已登录账号 <strong style="color:var(--text)">{esc(current_username)}</strong>，输入其他 Upanel 账号以切换身份。</p>'
        if current_username
        else '<p class="sub">该反向代理已启用 Upanel SSO 保护，请使用 Upanel 账号登录以继续访问。</p>'
    )
    err_cls = "err-box show" if error_message else "err-box"
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Upanel SSO 登录 — {esc(fqdn)}</title>
  {_THEME_SYNC_SCRIPT}
  <style>{_SSO_BASE_CSS}</style>
</head>
<body>
  <div class="sso-wrap">
    <div class="sso-grid" aria-hidden="true"></div>
    <form class="sso-card" id="sso-form" method="post" action="/sso/authorize">
      <div class="sso-brand">
        <div class="sso-brand-left">
          <span class="sso-mark">U</span>
          <span>Upanel SSO</span>
        </div>
        <span class="sso-pill">统一身份认证</span>
      </div>
      <h1>验证身份以继续</h1>
      {reauth_note}
      <div class="target-box">
        <div class="target-icon" aria-hidden="true">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
            <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
          </svg>
        </div>
        <div class="target-meta">
          <div class="target-host">{esc(fqdn)}</div>
          <div class="target-detail">
            <span>策略：{esc(policy_label)}</span>
            {path_chip}
          </div>
        </div>
      </div>
      <input type="hidden" name="route_id" value="{route_id}" />
      <input type="hidden" name="next" value="{esc(next_uri)}" />
      <input type="hidden" name="proto" value="{esc(proto)}" />
      <div class="field">
        <label for="sso-user">用户名</label>
        <input id="sso-user" name="username" type="text" autocomplete="username" value="{esc(prefill_username)}" placeholder="输入 Upanel 用户名" autofocus required />
      </div>
      <div class="field">
        <label for="sso-pass">密码</label>
        <div class="input-wrap">
          <input id="sso-pass" name="password" type="password" autocomplete="current-password" placeholder="输入密码" style="padding-right:52px" required />
          <button type="button" class="pw-toggle" id="pw-toggle" aria-label="显示或隐藏密码">显示</button>
        </div>
      </div>
      <div id="sso-err" class="{err_cls}" role="alert">{esc(error_message)}</div>
      <button class="btn btn-primary" id="sso-submit" type="submit">登录并进入服务</button>
      <div class="foot">
        <span>一次登录 · 全站反代免密通行</span>
        <a href="{esc(portal_base)}/">Upanel 工作台 →</a>
      </div>
    </form>
  </div>
  <script>
  (function(){{
    var form = document.getElementById("sso-form");
    var errEl = document.getElementById("sso-err");
    var btn = document.getElementById("sso-submit");
    var pw = document.getElementById("sso-pass");
    var tog = document.getElementById("pw-toggle");
    if (tog && pw) {{
      tog.onclick = function() {{
        var show = pw.type === "password";
        pw.type = show ? "text" : "password";
        tog.textContent = show ? "隐藏" : "显示";
      }};
    }}
    if (!form) return;
    form.addEventListener("submit", async function(e) {{
      e.preventDefault();
      errEl.classList.remove("show");
      errEl.textContent = "";
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span>正在验证…';
      try {{
        var res = await fetch("/sso/authorize", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json", "Accept": "application/json" }},
          credentials: "same-origin",
          body: JSON.stringify({{
            route_id: Number(form.elements.route_id.value),
            next: form.elements.next.value,
            proto: form.elements.proto.value,
            username: form.elements.username.value.trim(),
            password: form.elements.password.value
          }})
        }});
        var data = await res.json().catch(function(){{ return {{}}; }});
        if (res.ok && data.redirect_url) {{
          window.location.replace(data.redirect_url);
          return;
        }}
        errEl.textContent = data.detail || ("登录失败（HTTP " + res.status + "）");
        errEl.classList.add("show");
        form.classList.remove("shake");
        void form.offsetWidth;
        form.classList.add("shake");
      }} catch (err) {{
        errEl.textContent = "网络请求失败，请稍后重试";
        errEl.classList.add("show");
      }} finally {{
        btn.disabled = false;
        btn.textContent = "登录并进入服务";
      }}
    }});
  }})();
  </script>
</body>
</html>"""


def _render_sso_status_html(
    *,
    title: str,
    pill_text: str,
    pill_kind: str,
    heading: str,
    message: str,
    fqdn: str = "",
    detail_line: str = "",
    primary_label: str = "",
    primary_href: str = "",
    secondary_label: str = "",
    secondary_href: str = "",
    portal_base: str = "/",
) -> str:
    esc = lambda s: html.escape(str(s), quote=True)
    target_html = ""
    if fqdn:
        target_html = f"""
      <div class="target-box">
        <div class="target-icon" aria-hidden="true">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
          </svg>
        </div>
        <div class="target-meta">
          <div class="target-host">{esc(fqdn)}</div>
          <div class="target-detail">{esc(detail_line)}</div>
        </div>
      </div>"""
    buttons = []
    if primary_label and primary_href:
        buttons.append(
            f'<a class="btn btn-primary" href="{esc(primary_href)}">{esc(primary_label)}</a>'
        )
    if secondary_label and secondary_href:
        buttons.append(
            f'<a class="btn" href="{esc(secondary_href)}">{esc(secondary_label)}</a>'
        )
    btn_html = f'<div class="btn-row">{"".join(buttons)}</div>' if buttons else ""
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{esc(title)}</title>
  {_THEME_SYNC_SCRIPT}
  <style>{_SSO_BASE_CSS}</style>
</head>
<body>
  <div class="sso-wrap">
    <div class="sso-grid" aria-hidden="true"></div>
    <div class="sso-card">
      <div class="sso-brand">
        <div class="sso-brand-left">
          <span class="sso-mark">U</span>
          <span>Upanel SSO</span>
        </div>
        <span class="sso-pill {esc(pill_kind)}">{esc(pill_text)}</span>
      </div>
      <h1>{esc(heading)}</h1>
      <p class="sub">{esc(message)}</p>
      {target_html}
      {btn_html}
      <div class="foot">
        <span>Upanel 反向代理认证网关</span>
        <a href="{esc(portal_base)}/">Upanel 工作台 →</a>
      </div>
    </div>
  </div>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Internal Nginx auth_request Endpoints
# ---------------------------------------------------------------------------


@router.api_route("/api/sso/verify", methods=_SSO_METHODS)
def sso_nginx_verify(
    request: Request,
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    orig_method = (request.headers.get("x-original-method") or "GET").strip().upper()
    base_headers = {
        "Cache-Control": "no-store",
        "X-Upanel-Orig-Method": orig_method,
    }
    route_id = _parse_route_id_header(request)
    orig_host = _strip_host_port(request.headers.get("x-original-host") or request.headers.get("host"))
    orig_uri = request.headers.get("x-original-uri") or "/"

    route_row = _load_active_sso_route(conn, route_id)
    if route_row is None or (orig_host and orig_host != str(route_row["fqdn"]).lower()):
        return Response(status_code=status.HTTP_401_UNAUTHORIZED, headers=base_headers)

    bypass_paths = parse_json_str_list(route_row["sso_bypass_paths"])
    if _path_matches_bypass(orig_uri, bypass_paths):
        # Intentionally omit X-Upanel-User/Role/Email so Nginx strips any client-forged headers
        return Response(status_code=status.HTTP_204_NO_CONTENT, headers=base_headers)

    verified = _verify_proxy_grant(conn, settings, request, route_row)
    if verified is None:
        return Response(status_code=status.HTTP_401_UNAUTHORIZED, headers=base_headers)

    user_row, _grant_hash = verified
    allowed, _policy_label = _is_user_authorized_for_route(route_row, user_row)
    username = str(user_row["username"])
    if not allowed:
        return Response(
            status_code=status.HTTP_403_FORBIDDEN,
            headers={**base_headers, "X-Upanel-User": username},
        )

    email = str(user_row["email"] or "")
    try:
        email.encode("latin-1")
    except UnicodeEncodeError:
        email = ""

    return Response(
        status_code=status.HTTP_204_NO_CONTENT,
        headers={
            **base_headers,
            "X-Upanel-User": username,
            "X-Upanel-Role": str(user_row["role"]),
            "X-Upanel-Email": email,
        },
    )


@router.api_route("/api/sso/gate", methods=_SSO_METHODS)
def sso_nginx_gate(
    request: Request,
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    route_id = _parse_route_id_header(request)
    orig_uri = _sanitize_next_uri(request.headers.get("x-original-uri"))
    orig_proto = (
        request.headers.get("x-original-proto")
        or request.headers.get("x-forwarded-proto")
        or "https"
    )
    orig_method = (request.headers.get("x-original-method") or "GET").strip().upper()
    orig_upgrade = request.headers.get("x-original-upgrade") or request.headers.get("upgrade") or ""

    route_row = _load_active_sso_route(conn, route_id)
    if route_row is None:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "SSO route unavailable"},
            headers={"Cache-Control": "no-store"},
        )

    scheme = _route_expected_scheme(route_row, orig_proto)
    authorize_url = _build_authorize_url(
        settings, route_id=route_id, next_uri=orig_uri, proto=scheme
    )
    if _is_browser_navigation(request, orig_method, orig_upgrade):
        return RedirectResponse(
            url=authorize_url,
            status_code=status.HTTP_302_FOUND,
            headers={"Cache-Control": "no-store"},
        )
    return JSONResponse(
        status_code=status.HTTP_401_UNAUTHORIZED,
        content={
            "detail": "Upanel SSO authentication required",
            "sso_login_url": authorize_url,
        },
        headers={
            "Cache-Control": "no-store",
            "WWW-Authenticate": 'Bearer realm="Upanel SSO"',
        },
    )


@router.api_route("/api/sso/forbidden", methods=_SSO_METHODS)
def sso_nginx_forbidden(
    request: Request,
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    route_id = _parse_route_id_header(request)
    orig_uri = _sanitize_next_uri(request.headers.get("x-original-uri"))
    orig_proto = (
        request.headers.get("x-original-proto")
        or request.headers.get("x-forwarded-proto")
        or "https"
    )
    orig_method = (request.headers.get("x-original-method") or "GET").strip().upper()
    username = (request.headers.get("x-upanel-user") or "").strip()

    route_row = _load_active_sso_route(conn, route_id)
    portal_base = settings.build_portal_base_url(https_hint=settings.cookie_secure)
    if route_row is None:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"detail": "Access denied"},
            headers={"Cache-Control": "no-store"},
        )

    scheme = _route_expected_scheme(route_row, orig_proto)
    switch_url = _build_authorize_url(
        settings, route_id=route_id, next_uri=orig_uri, proto=scheme, reauth=True
    )
    policy_label = _SSO_MODE_LABELS.get(
        str(route_row["sso_mode"] or "owner_or_admin"),
        _SSO_MODE_LABELS["owner_or_admin"],
    )

    if _is_browser_navigation(request, orig_method):
        who = f"当前登录账号「{username}」" if username else "当前登录账号"
        page = _render_sso_status_html(
            title=f"无权访问 — {route_row['fqdn']}",
            pill_text="403 访问受限",
            pill_kind="danger",
            heading="暂无访问权限",
            message=f"{who}不在该反向代理路由的 SSO 允许范围内。您可以切换其他有权限的 Upanel 账号重新登录。",
            fqdn=str(route_row["fqdn"]),
            detail_line=f"访问策略：{policy_label}",
            primary_label="切换账号登录",
            primary_href=switch_url,
            secondary_label="退出当前站点认证",
            secondary_href="/_upanel_sso/logout",
            portal_base=portal_base,
        )
        return HTMLResponse(
            content=page,
            status_code=status.HTTP_403_FORBIDDEN,
            headers={"Cache-Control": "no-store"},
        )

    return JSONResponse(
        status_code=status.HTTP_403_FORBIDDEN,
        content={
            "detail": "Access denied by route SSO policy",
            "username": username,
            "policy": str(route_row["sso_mode"] or "owner_or_admin"),
            "switch_account_url": switch_url,
        },
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# Central Portal SSO Authorization & Auto-Injected Login Page
# ---------------------------------------------------------------------------


@router.get("/sso/authorize", response_class=HTMLResponse)
def sso_authorize_get(
    request: Request,
    route_id: int = Query(..., ge=1),
    next: str = Query("/"),
    proto: str = Query(""),
    reauth: int = Query(0),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    portal_base = settings.build_portal_base_url(https_hint=settings.cookie_secure)
    route_row = _load_active_sso_route(conn, route_id)
    if route_row is None:
        page = _render_sso_status_html(
            title="Upanel SSO — 路由不可用",
            pill_text="未启用",
            pill_kind="danger",
            heading="认证目标不可用",
            message="该反向代理路由不存在、已停用，或尚未开启 SSO 认证模块。",
            primary_label="返回 Upanel 工作台",
            primary_href=f"{portal_base}/",
            portal_base=portal_base,
        )
        return HTMLResponse(
            content=page,
            status_code=status.HTTP_404_NOT_FOUND,
            headers={"Cache-Control": "no-store"},
        )

    next_uri = _sanitize_next_uri(next)
    scheme = _route_expected_scheme(route_row, proto)
    policy_label = _SSO_MODE_LABELS.get(
        str(route_row["sso_mode"] or "owner_or_admin"),
        _SSO_MODE_LABELS["owner_or_admin"],
    )

    session_info = _resolve_portal_session(conn, settings, request)
    if session_info is not None and reauth != 1:
        user_row, session_id, _exp = session_info
        allowed, policy_label = _is_user_authorized_for_route(route_row, user_row)
        if allowed:
            raw_ticket = _mint_sso_ticket(
                conn,
                settings,
                route_row=route_row,
                session_id=session_id,
                user_id=int(user_row["id"]),
                next_uri=next_uri,
            )
            conn.commit()
            cb_url = _build_callback_url(route_row, scheme, raw_ticket)
            return RedirectResponse(
                url=cb_url,
                status_code=status.HTTP_302_FOUND,
                headers={"Cache-Control": "no-store"},
            )

        switch_url = _build_authorize_url(
            settings, route_id=route_id, next_uri=next_uri, proto=scheme, reauth=True
        )
        page = _render_sso_status_html(
            title=f"无权访问 — {route_row['fqdn']}",
            pill_text="403 访问受限",
            pill_kind="danger",
            heading="暂无访问权限",
            message=f"当前已登录账号「{user_row['username']}」不在该反向代理路由的 SSO 允许范围内。",
            fqdn=str(route_row["fqdn"]),
            detail_line=f"访问策略：{policy_label}",
            primary_label="切换其他账号登录",
            primary_href=switch_url,
            secondary_label="返回 Upanel 工作台",
            secondary_href=f"{portal_base}/",
            portal_base=portal_base,
        )
        return HTMLResponse(
            content=page,
            status_code=status.HTTP_403_FORBIDDEN,
            headers={"Cache-Control": "no-store"},
        )

    current_username = str(session_info[0]["username"]) if session_info is not None else ""
    login_html = _render_sso_login_html(
        route_id=route_id,
        fqdn=str(route_row["fqdn"]),
        next_uri=next_uri,
        proto=scheme,
        policy_label=policy_label,
        portal_base=portal_base,
        current_username=current_username,
    )
    return HTMLResponse(
        content=login_html,
        status_code=status.HTTP_200_OK,
        headers={"Cache-Control": "no-store"},
    )


@router.post("/sso/authorize")
async def sso_authorize_post(
    request: Request,
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    content_type = (request.headers.get("content-type") or "").lower()
    wants_json = "application/json" in content_type or "application/json" in (
        request.headers.get("accept") or ""
    ).lower()

    # Basic same-origin check when Origin header is present
    origin = (request.headers.get("origin") or "").strip()
    if origin:
        origin_host = _strip_host_port(urlsplit(origin).netloc)
        req_host = _strip_host_port(request.headers.get("host"))
        allowed_hosts = {settings.portal_fqdn.lower()}
        if req_host:
            allowed_hosts.add(req_host)
        if origin_host not in allowed_hosts:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Cross-origin SSO login rejected"
            )

    if "application/json" in content_type:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Invalid JSON payload")
        raw_route_id = body.get("route_id", 0)
        raw_next = str(body.get("next") or "/")
        raw_proto = str(body.get("proto") or "")
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
    else:
        form = await request.form()
        raw_route_id = form.get("route_id", "0")
        raw_next = str(form.get("next") or "/")
        raw_proto = str(form.get("proto") or "")
        username = str(form.get("username") or "").strip()
        password = str(form.get("password") or "")

    try:
        route_id = int(raw_route_id)
    except (ValueError, TypeError):
        route_id = 0

    portal_base = settings.build_portal_base_url(https_hint=settings.cookie_secure)
    route_row = _load_active_sso_route(conn, route_id)
    if route_row is None:
        if wants_json:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": "该反向代理路由未开启 SSO 或已停用"},
                headers={"Cache-Control": "no-store"},
            )
        return HTMLResponse(
            content=_render_sso_status_html(
                title="Upanel SSO — 路由不可用",
                pill_text="未启用",
                pill_kind="danger",
                heading="认证目标不可用",
                message="该反向代理路由不存在、已停用，或尚未开启 SSO 认证模块。",
                primary_label="返回 Upanel 工作台",
                primary_href=f"{portal_base}/",
                portal_base=portal_base,
            ),
            status_code=status.HTTP_404_NOT_FOUND,
            headers={"Cache-Control": "no-store"},
        )

    next_uri = _sanitize_next_uri(raw_next)
    scheme = _route_expected_scheme(route_row, raw_proto)
    policy_label = _SSO_MODE_LABELS.get(
        str(route_row["sso_mode"] or "owner_or_admin"),
        _SSO_MODE_LABELS["owner_or_admin"],
    )

    def _error_reply(msg: str, code: int) -> Response:
        if wants_json:
            return JSONResponse(
                status_code=code,
                content={"detail": msg},
                headers={"Cache-Control": "no-store"},
            )
        return HTMLResponse(
            content=_render_sso_login_html(
                route_id=route_id,
                fqdn=str(route_row["fqdn"]),
                next_uri=next_uri,
                proto=scheme,
                policy_label=policy_label,
                portal_base=portal_base,
                error_message=msg,
                prefill_username=username,
            ),
            status_code=code,
            headers={"Cache-Control": "no-store"},
        )

    ip = get_client_ip(request)
    limiter = request.app.state.rate_limiter
    ip_key = f"ip:{ip}"
    pair_key = f"pair:{ip}:{username}"
    if limiter.is_limited(ip_key) or limiter.is_limited(pair_key):
        return _error_reply("登录失败次数过多，请稍后再试。", status.HTTP_429_TOO_MANY_REQUESTS)

    user_row = conn.execute(
        "SELECT * FROM users WHERE username = ? AND status != 'deleted'", (username,)
    ).fetchone()
    if user_row is None or not verify_password(password, user_row["password_hash"]):
        limiter.record_failure(ip_key)
        limiter.record_failure(pair_key)
        return _error_reply("用户名或密码错误。", status.HTTP_401_UNAUTHORIZED)
    if user_row["status"] != "active":
        return _error_reply(
            f"该账号当前状态为 '{user_row['status']}'，暂无法登录。",
            status.HTTP_403_FORBIDDEN,
        )

    limiter.reset(pair_key)
    raw_session, _csrf = create_session(
        conn, settings, user_id=int(user_row["id"]), ip_address=ip
    )
    session_id = sha256_hex(raw_session)
    record_audit(
        conn,
        actor_user_id=int(user_row["id"]),
        actor_username=str(user_row["username"]),
        action="auth.sso_login",
        target=str(route_row["fqdn"]),
        detail={"route_id": route_id},
        ip_address=ip,
    )

    allowed, policy_label = _is_user_authorized_for_route(route_row, user_row)
    if not allowed:
        conn.commit()
        msg = f"账号「{user_row['username']}」已完成登录，但无权访问 {route_row['fqdn']}（策略：{policy_label}）。"
        resp = _error_reply(msg, status.HTTP_403_FORBIDDEN)
        set_session_cookie(resp, settings, raw_session)
        return resp

    raw_ticket = _mint_sso_ticket(
        conn,
        settings,
        route_row=route_row,
        session_id=session_id,
        user_id=int(user_row["id"]),
        next_uri=next_uri,
    )
    record_audit(
        conn,
        actor_user_id=int(user_row["id"]),
        actor_username=str(user_row["username"]),
        action="sso.authorize",
        target=str(route_row["fqdn"]),
        detail={"route_id": route_id},
        ip_address=ip,
    )
    conn.commit()

    cb_url = _build_callback_url(route_row, scheme, raw_ticket)
    if wants_json:
        resp = JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"ok": True, "redirect_url": cb_url},
            headers={"Cache-Control": "no-store"},
        )
    else:
        resp = RedirectResponse(
            url=cb_url,
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Cache-Control": "no-store"},
        )
    set_session_cookie(resp, settings, raw_session)
    return resp


# ---------------------------------------------------------------------------
# Per-Route Public SSO Endpoints (proxied by Nginx from /_upanel_sso/*)
# ---------------------------------------------------------------------------


@router.get("/api/sso/route/{route_id}/callback")
def sso_route_callback(
    route_id: int,
    request: Request,
    ticket: str = Query(""),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    route_row = _load_active_sso_route(conn, route_id)
    if route_row is None:
        raise HTTPException(status_code=404, detail="SSO route unavailable")

    req_host = _strip_host_port(
        request.headers.get("x-original-host") or request.headers.get("host")
    )
    if req_host != str(route_row["fqdn"]).lower():
        raise HTTPException(status_code=403, detail="Host mismatch for SSO callback")

    proto_hint = (
        request.headers.get("x-original-proto")
        or request.headers.get("x-forwarded-proto")
        or "https"
    )
    scheme = _route_expected_scheme(route_row, proto_hint)

    def _retry_redirect() -> Response:
        retry_url = _build_authorize_url(
            settings, route_id=route_id, next_uri="/", proto=scheme
        )
        return RedirectResponse(
            url=retry_url,
            status_code=status.HTTP_302_FOUND,
            headers={"Cache-Control": "no-store"},
        )

    if not ticket or len(ticket) < 16:
        return _retry_redirect()

    th = sha256_hex(ticket.strip())
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()

    try:
        conn.execute("BEGIN IMMEDIATE")
        tok = conn.execute(
            """
            SELECT t.*, s.expires_at AS session_expires_at, u.username, u.role, u.status AS user_status
            FROM sso_tickets t
            JOIN sessions s ON s.id = t.session_id
            JOIN users u ON u.id = t.user_id
            WHERE t.token_hash = ? AND t.route_id = ? AND t.fqdn = ?
            """,
            (th, route_id, str(route_row["fqdn"])),
        ).fetchone()
        if tok is None:
            conn.rollback()
            return _retry_redirect()

        cur = conn.execute("DELETE FROM sso_tickets WHERE token_hash = ?", (th,))
        if cur.rowcount != 1:
            conn.rollback()
            return _retry_redirect()

        try:
            t_exp = datetime.fromisoformat(tok["expires_at"])
            s_exp = datetime.fromisoformat(tok["session_expires_at"])
        except ValueError:
            t_exp = datetime.min.replace(tzinfo=timezone.utc)
            s_exp = t_exp

        if t_exp <= now_dt or s_exp <= now_dt or tok["user_status"] != "active":
            conn.commit()
            return _retry_redirect()

        user_row = conn.execute(
            "SELECT * FROM users WHERE id = ?", (int(tok["user_id"]),)
        ).fetchone()
        if user_row is None:
            conn.commit()
            return _retry_redirect()

        allowed, _policy = _is_user_authorized_for_route(route_row, user_row)
        if not allowed:
            conn.commit()
            return RedirectResponse(
                url=_build_authorize_url(
                    settings,
                    route_id=route_id,
                    next_uri=_sanitize_next_uri(tok["next_uri"]),
                    proto=scheme,
                ),
                status_code=status.HTTP_302_FOUND,
                headers={"Cache-Control": "no-store"},
            )

        raw_grant = generate_token(32)
        grant_exp_iso = str(tok["session_expires_at"])
        conn.execute(
            """
            INSERT INTO sso_grants
                (token_hash, route_id, session_id, user_id, fqdn, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sha256_hex(raw_grant),
                route_id,
                str(tok["session_id"]),
                int(tok["user_id"]),
                str(route_row["fqdn"]),
                grant_exp_iso,
                now_iso,
            ),
        )
        next_uri = _sanitize_next_uri(tok["next_uri"])
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise

    remaining = max(60, int((s_exp - now_dt).total_seconds()))
    resp = RedirectResponse(
        url=next_uri,
        status_code=status.HTTP_302_FOUND,
        headers={"Cache-Control": "no-store"},
    )
    resp.set_cookie(
        key=settings.sso_cookie_name,
        value=raw_grant,
        max_age=remaining,
        httponly=True,
        samesite="lax",
        secure=(scheme == "https"),
        path="/",
    )
    return resp


@router.get("/api/sso/route/{route_id}/login")
def sso_route_login(
    route_id: int,
    request: Request,
    next: str = Query("/"),
    reauth: int = Query(0),
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    route_row = _load_active_sso_route(conn, route_id)
    if route_row is None:
        raise HTTPException(status_code=404, detail="SSO route unavailable")
    proto_hint = (
        request.headers.get("x-original-proto")
        or request.headers.get("x-forwarded-proto")
        or "https"
    )
    scheme = _route_expected_scheme(route_row, proto_hint)
    authorize_url = _build_authorize_url(
        settings,
        route_id=route_id,
        next_uri=_sanitize_next_uri(next),
        proto=scheme,
        reauth=(reauth == 1),
    )
    return RedirectResponse(
        url=authorize_url,
        status_code=status.HTTP_302_FOUND,
        headers={"Cache-Control": "no-store"},
    )


@router.get("/api/sso/route/{route_id}/logout", response_class=HTMLResponse)
def sso_route_logout(
    route_id: int,
    request: Request,
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    route_row = get_route_with_domain(conn, route_id)
    raw_grant = request.cookies.get(settings.sso_cookie_name)
    if raw_grant:
        conn.execute(
            "DELETE FROM sso_grants WHERE token_hash = ? AND route_id = ?",
            (sha256_hex(raw_grant), route_id),
        )
        conn.commit()

    fqdn = str(route_row["fqdn"]) if route_row is not None else ""
    proto_hint = (
        request.headers.get("x-original-proto")
        or request.headers.get("x-forwarded-proto")
        or "https"
    )
    scheme = _route_expected_scheme(route_row, proto_hint) if route_row is not None else "https"
    portal_base = settings.build_portal_base_url(https_hint=settings.cookie_secure)
    relogin_url = "/_upanel_sso/login?reauth=1"

    page = _render_sso_status_html(
        title=f"已退出登录 — {fqdn or 'Upanel SSO'}",
        pill_text="已退出",
        pill_kind="ok",
        heading="已退出此站点的 SSO 会话",
        message="本地访问令牌已清除。如需彻底退出所有站点与面板，请前往 Upanel 工作台退出登录。",
        fqdn=fqdn,
        detail_line="站点认证 Cookie 已销毁",
        primary_label="重新登录此站点",
        primary_href=relogin_url,
        secondary_label="前往 Upanel 工作台",
        secondary_href=f"{portal_base}/",
        portal_base=portal_base,
    )
    resp = HTMLResponse(
        content=page,
        status_code=status.HTTP_200_OK,
        headers={"Cache-Control": "no-store"},
    )
    resp.delete_cookie(
        key=settings.sso_cookie_name,
        path="/",
        httponly=True,
        samesite="lax",
        secure=(scheme == "https"),
    )
    return resp


@router.get("/api/sso/route/{route_id}/me")
def sso_route_me(
    route_id: int,
    request: Request,
    settings: Settings = Depends(get_settings),
    conn: sqlite3.Connection = Depends(get_db),
) -> JSONResponse:
    route_row = _load_active_sso_route(conn, route_id)
    if route_row is None:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"authenticated": False, "detail": "SSO route unavailable"},
            headers={"Cache-Control": "no-store"},
        )
    req_host = _strip_host_port(
        request.headers.get("x-original-host") or request.headers.get("host")
    )
    if req_host and req_host != str(route_row["fqdn"]).lower():
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"authenticated": False, "detail": "Host mismatch"},
            headers={"Cache-Control": "no-store"},
        )
    verified = _verify_proxy_grant(conn, settings, request, route_row)
    if verified is None:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"authenticated": False},
            headers={"Cache-Control": "no-store"},
        )
    user_row, _gh = verified
    allowed, _policy = _is_user_authorized_for_route(route_row, user_row)
    if not allowed:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"authenticated": True, "authorized": False, "username": str(user_row["username"])},
            headers={"Cache-Control": "no-store"},
        )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "authenticated": True,
            "authorized": True,
            "username": str(user_row["username"]),
            "display_name": str(user_row["display_name"] or user_row["username"]),
            "role": str(user_row["role"]),
            "email": str(user_row["email"] or ""),
            "route_fqdn": str(route_row["fqdn"]),
            "logout_url": "/_upanel_sso/logout",
        },
        headers={"Cache-Control": "no-store"},
    )
