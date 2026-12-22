const state = {
  me: null,
  csrf: "",
  portalFqdn: "",
  sshHost: "",
  baseDomain: "",
  section: "overview", // overview | telemetry | terminal | files | node | ssh | routes | docker | databases | systemd | agy | admin-users | admin-domains | admin-systemd | admin-settings
  sidebarPinned: localStorage.getItem("upanel_sidebar_pinned") !== "false",
  telemetryWindow: "15m",
  telemetryLive: true,
  telemetryTimer: null,
  terminalActiveSession: null,
  terminalFontSize: Math.max(11, Math.min(20, Number(localStorage.getItem("upanel_term_font") || 13))),
  terminalRuntime: null,
  filesScope: "user", // user | system
  filesPath: "",
  filesShowHidden: true,
  filesSearchQuery: "",
  nodeTab: "apps", // apps | versions
  nodePrefillCwd: "",
  systemdScope: "user",
  systemdFilter: "all",
  systemdQuery: "",
  systemdIncludeTransient: false,
  dockerTab: "containers", // containers | images | networks
  dockerQuery: "",
  databaseEngineFilter: "all", // all | mysql | mongo | postgres
  databaseQuery: "",
  impersonate: null,
  targetProfile: null,
  activeJobPoller: null,
  modalOnClose: null,
  modalBackdropClose: true,
};

const appEl = document.getElementById("app");
const modalRoot = document.getElementById("modal-root");
const toastRoot = document.getElementById("toast-root");

const ICONS = {
  overview: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="9" rx="1.8"/><rect x="14" y="3" width="7" height="5" rx="1.8"/><rect x="14" y="12" width="7" height="9" rx="1.8"/><rect x="3" y="16" width="7" height="5" rx="1.8"/></svg>`,
  telemetry: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="m7 15 4-4 3 3 6-7"/></svg>`,
  terminal: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2.5"/><path d="m7 9 3 3-3 3"/><line x1="13" y1="15" x2="17" y2="15"/></svg>`,
  files: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/></svg>`,
  node: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 3 7v10l9 5 9-5V7l-9-5Z"/><path d="M9.5 14.5V9.5l5 5V9.5"/></svg>`,
  ssh: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="4.5"/></svg>`,
  routes: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8"/><path d="M3.6 15h16.8"/><path d="M12 3a14.5 14.5 0 0 0 0 18"/><path d="M12 3a14.5 14.5 0 0 1 0 18"/></svg>`,
  docker: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.3 7 12 12 20.7 7"/><line x1="12" y1="22" x2="12" y2="12"/></svg>`,
  databases: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.66 3.58 3 8 3s8-1.34 8-3V5"/><path d="M4 11v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6"/></svg>`,
  systemd: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r="1"/><circle cx="7" cy="17" r="1"/><line x1="11" y1="7" x2="17" y2="7"/><line x1="11" y1="17" x2="17" y2="17"/></svg>`,
  agy: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
  "admin-users": `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
  "admin-domains": `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  "admin-systemd": `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 2 7l10 5 10-5-10-5z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/></svg>`,
  "admin-settings": `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>`,
  refresh: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>`,
  theme: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`,
  lock: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
  logout: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>`,
  pin: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 17v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></svg>`,
  pinFilled: `<svg viewBox="0 0 24 24" fill="currentColor" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 17v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></svg>`,
  menu: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/></svg>`,
  sun: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`,
  close: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6 6 18M6 6l12 12"/></svg>`,
  check: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>`,
  alert: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M12 7v6M12 17h.01"/></svg>`,
};

const prefersReducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const themeIcon = () => `<span class="ico-moon">${ICONS.theme}</span><span class="ico-sun">${ICONS.sun}</span>`;

function esc(val) {
  return String(val ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function fmtBytes(n) {
  if (typeof n !== "number" || Number.isNaN(n)) return "-";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = Math.max(0, n);
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function fmtRate(bps) {
  if (typeof bps !== "number" || Number.isNaN(bps)) return "0 B/s";
  const units = ["B/s", "KB/s", "MB/s", "GB/s"];
  let v = Math.max(0, bps);
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i === 0 ? 0 : v >= 100 ? 0 : 1)} ${units[i]}`;
}

function fmtDuration(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  if (days > 0) return `${days}天 ${hours}小时`;
  if (hours > 0) return `${hours}小时 ${mins}分`;
  return `${mins}分钟`;
}

function fmtTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("zh-CN", { hour12: false });
}

function isAdmin() {
  return state.me && (state.me.role === "admin" || state.me.role === "superadmin");
}

function targetSlug() {
  return encodeURIComponent(state.impersonate || "me");
}

function statusBadge(st) {
  const map = {
    active: ["badge-success badge-dot", "正常"],
    ready: ["badge-success badge-dot", "运行中"],
    running: ["badge-success badge-dot", "运行中"],
    attached: ["badge-success badge-dot", "已接入"],
    detached: ["badge-info badge-dot", "后台持久运行"],
    activating: ["badge-info badge-dot", "启动中"],
    deactivating: ["badge-warning badge-dot", "停止中"],
    inactive: ["", "未运行"],
    succeeded: ["badge-success", "已完成"],
    issued: ["badge-success", "已签发"],
    inherited: ["badge-success", "泛域 TLS"],
    cf_origin: ["badge-success", "CF 源站证书"],
    pending: ["badge-warning badge-dot", "待激活"],
    initializing: ["badge-info badge-dot", "初始化中"],
    creating: ["badge-info badge-dot", "创建中"],
    starting: ["badge-info badge-dot", "启动中"],
    installing: ["badge-info badge-dot", "安装中"],
    restarting: ["badge-info badge-dot", "重启中"],
    queued: ["badge-info", "排队中"],
    paused: ["badge-warning badge-dot", "已暂停"],
    unmanaged: ["badge-warning", "待纳管"],
    http_only: ["badge-warning", "HTTP"],
    stopped: ["badge-warning badge-dot", "已停止"],
    exited: ["", "已退出"],
    missing: ["badge-danger badge-dot", "容器缺失"],
    created: ["badge-info", "已创建"],
    suspended: ["badge-danger badge-dot", "已冻结"],
    dead: ["badge-danger badge-dot", "异常"],
    failed: ["badge-danger", "失败"],
    error: ["badge-danger badge-dot", "异常"],
    not_initialized: ["", "未初始化"],
    not_installed: ["", "未安装"],
    none: ["", "未配置"],
  };
  const [cls, label] = map[st] || ["", st || "-"];
  return `<span class="badge ${cls}">${esc(label)}</span>`;
}

function roleBadge(role) {
  if (role === "superadmin") return `<span class="badge badge-info">超级管理员</span>`;
  if (role === "admin") return `<span class="badge badge-info">管理员</span>`;
  return `<span class="badge">用户</span>`;
}

function toast(msg, kind = "ok") {
  const ms = kind === "err" ? 5600 : 3600;
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.setAttribute("role", kind === "err" ? "alert" : "status");
  el.style.setProperty("--toast-ms", `${ms}ms`);
  const icon = document.createElement("span");
  icon.className = "toast-icon";
  icon.innerHTML = kind === "err" ? ICONS.alert : ICONS.check;
  const text = document.createElement("span");
  text.className = "toast-msg";
  text.textContent = msg;
  const bar = document.createElement("span");
  bar.className = "toast-progress";
  el.append(icon, text, bar);
  toastRoot.appendChild(el);
  while (toastRoot.children.length > 5) toastRoot.firstElementChild.remove();

  let removed = false;
  const dismiss = () => {
    if (removed) return;
    removed = true;
    el.style.setProperty("--toast-h", `${el.offsetHeight}px`);
    el.classList.add("leaving");
    const done = () => el.remove();
    el.addEventListener("animationend", done, { once: true });
    setTimeout(done, 450);
  };
  bar.addEventListener("animationend", dismiss, { once: true });
  el.addEventListener("click", dismiss);
  if (prefersReducedMotion()) setTimeout(dismiss, ms);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("已复制");
  } catch {
    toast("复制失败，请手动选中复制", "err");
  }
}

async function api(path, opts = {}) {
  const method = (opts.method || "GET").toUpperCase();
  const headers = { ...(opts.headers || {}) };
  let body = opts.body;
  if (body !== undefined && typeof body !== "string") {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  if (!["GET", "HEAD", "OPTIONS"].includes(method) && state.csrf) {
    headers["X-CSRF-Token"] = state.csrf;
  }
  const resp = await fetch(path, { method, headers, body, credentials: "same-origin" });
  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }
  if (!resp.ok) {
    const detail = data?.detail || `HTTP ${resp.status}`;
    const err = new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    err.status = resp.status;
    throw err;
  }
  return data;
}

function downloadText(filename, content) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* Modal System */
function openModal(title, bodyHtml, { onMount, onClose = null, backdropClose = true, size = "" } = {}) {
  state.modalOnClose = null;
  state.modalBackdropClose = backdropClose;
  const sizeCls = size === "lg" ? "modal-lg" : size === "sm" ? "modal-sm" : "";
  modalRoot.innerHTML = `
    <div class="modal-card ${sizeCls}">
      <div class="modal-head">
        <h3>${esc(title)}</h3>
        <button type="button" class="modal-close" id="modal-close-x" aria-label="关闭">${ICONS.close}</button>
      </div>
      <div id="modal-body">${bodyHtml}</div>
    </div>
  `;
  modalRoot.classList.remove("hidden");
  document.body.style.overflow = "hidden";
  state.modalOnClose = onClose;
  document.getElementById("modal-close-x").onclick = closeModal;
  modalRoot.onclick = (e) => {
    if (backdropClose && e.target === modalRoot) closeModal();
  };
  if (onMount) onMount(document.getElementById("modal-body"));
}

function closeModal() {
  if (state.activeJobPoller) {
    clearInterval(state.activeJobPoller);
    state.activeJobPoller = null;
  }
  const cb = state.modalOnClose;
  state.modalOnClose = null;
  const card = modalRoot.querySelector(".modal-card");
  if (card && !modalRoot.classList.contains("hidden") && !prefersReducedMotion()) {
    // Move the live card into a non-interactive ghost layer so it can animate out
    // while the real modal root is synchronously cleared (keeps old semantics).
    card.querySelectorAll("[id]").forEach((n) => n.removeAttribute("id"));
    const ghost = document.createElement("div");
    ghost.className = "modal-ghost";
    ghost.setAttribute("aria-hidden", "true");
    ghost.appendChild(card);
    document.body.appendChild(ghost);
    const drop = () => ghost.remove();
    ghost.addEventListener("animationend", (e) => { if (e.target === ghost) drop(); });
    setTimeout(drop, 320);
  }
  modalRoot.classList.add("hidden");
  modalRoot.innerHTML = "";
  document.body.style.overflow = "";
  if (cb) cb();
}

window.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  if (!modalRoot.classList.contains("hidden") && state.modalBackdropClose) {
    closeModal();
    return;
  }
  const shell = document.getElementById("bento-shell");
  if (shell) {
    shell.classList.remove("sb-mobile-open", "sb-float-open");
  }
});

function confirmModal({
  title,
  message,
  confirmText = "确认",
  danger = false,
  extraCheckLabel = "",
  extraCheckDefault = false,
}) {
  return new Promise((resolve) => {
    let settled = false;
    openModal(
      title,
      `
        <p style="margin:0 0 14px;color:var(--text-secondary)">${esc(message)}</p>
        ${
          extraCheckLabel
            ? `<div class="field"><label class="inline-check"><input type="checkbox" id="cfm-extra" ${extraCheckDefault ? "checked" : ""} /> ${esc(extraCheckLabel)}</label></div>`
            : ""
        }
        <div class="row" style="justify-content:flex-end">
          <button type="button" class="btn" id="cfm-cancel">取消</button>
          <button type="button" class="btn ${danger ? "btn-danger" : "btn-primary"}" id="cfm-ok">${esc(confirmText)}</button>
        </div>
      `,
      {
        size: "sm",
        onClose: () => {
          if (!settled) resolve({ confirmed: false, extra: false });
        },
        onMount: () => {
          document.getElementById("cfm-cancel").onclick = () => {
            settled = true;
            closeModal();
            resolve({ confirmed: false, extra: false });
          };
          document.getElementById("cfm-ok").onclick = () => {
            const extra = Boolean(document.getElementById("cfm-extra")?.checked);
            settled = true;
            closeModal();
            resolve({ confirmed: true, extra });
          };
        },
      }
    );
  });
}

function openJobModal(jobId, title, onDone) {
  openModal(
    title,
    `
      <div class="row-between" style="margin-bottom:8px">
        <span class="mono muted">任务 #${esc(jobId.slice(0, 10))}</span>
        <span id="job-modal-status">${statusBadge("queued")}</span>
      </div>
      <div id="job-modal-log" class="terminal-box" style="min-height:160px;max-height:400px">等待执行…</div>
      <div class="row" style="justify-content:flex-end;margin-top:14px">
        <button class="btn btn-primary" id="job-modal-ok" disabled>完成</button>
      </div>
    `,
    {
      size: "lg",
      backdropClose: false,
      onMount: () => {
        const okBtn = document.getElementById("job-modal-ok");
        okBtn.onclick = () => {
          closeModal();
          if (onDone) onDone();
        };
        const poll = async () => {
          try {
            const { job } = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
            const stEl = document.getElementById("job-modal-status");
            const logEl = document.getElementById("job-modal-log");
            if (!stEl || !logEl) return;
            stEl.innerHTML = statusBadge(job.status);
            const combined = [job.output_log, job.error_message ? `ERROR: ${job.error_message}` : ""]
              .filter(Boolean)
              .join("\n\n");
            logEl.textContent = combined || "正在执行中，请稍候…";
            logEl.scrollTop = logEl.scrollHeight;
            if (job.status === "succeeded" || job.status === "failed") {
              clearInterval(state.activeJobPoller);
              state.activeJobPoller = null;
              okBtn.disabled = false;
              state.modalBackdropClose = true;
              toast(
                job.status === "succeeded" ? `${title}已完成` : `${title}失败：${job.error_message}`,
                job.status === "succeeded" ? "ok" : "err"
              );
            }
          } catch (err) {
            clearInterval(state.activeJobPoller);
            state.activeJobPoller = null;
            okBtn.disabled = false;
            state.modalBackdropClose = true;
            toast(err.message, "err");
          }
        };
        poll();
        state.activeJobPoller = setInterval(poll, 1400);
      },
    }
  );
}

/* SSH Config Helpers */
function buildSshConfig({ alias, host, user, port, identityFile }) {
  const safe = (s, fallback) => String(s || fallback).replace(/[\r\n\0]/g, "").trim() || fallback;
  const a = safe(alias, `upanel-${user}`);
  const h = safe(host, state.sshHost || "example.com");
  const u = safe(user, "user");
  const p = Number(port) > 0 && Number(port) <= 65535 ? Number(port) : 22;
  const idf = safe(identityFile, "~/.ssh/id_ed25519");
  return [
    `Host ${a}`,
    `    HostName ${h}`,
    `    User ${u}`,
    `    Port ${p}`,
    `    IdentityFile ${idf}`,
    `    IdentitiesOnly yes`,
    `    ServerAliveInterval 60`,
    `    ServerAliveCountMax 3`,
    "",
  ].join("\n");
}

function safeHeredocTag(text, base) {
  let tag = base;
  let i = 1;
  while (text.includes(tag)) {
    tag = `${base}_${i++}`;
  }
  return tag;
}

function psAssignText(varName, text) {
  const normalized = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const withNl = normalized.endsWith("\n") ? normalized : `${normalized}\n`;
  if (!/^'@/m.test(withNl)) {
    return `${varName} = @'\n${withNl}'@\n${varName} = ${varName}.Replace("\`r\`n", "\`n") + "\`n"`;
  }
  const bytes = new TextEncoder().encode(withNl);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return `${varName} = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${btoa(bin)}'))`;
}

function buildSshSetupCommands({ alias, cfg, identityFile, privateKey = "", filename = "", embedKey = false }) {
  const safeAlias = String(alias || "upanel").replace(/[^A-Za-z0-9._-]/g, "") || "upanel";
  const rawIdf = String(identityFile || "~/.ssh/id_ed25519").replace(/[\r\n\0'"]/g, "").trim() || "~/.ssh/id_ed25519";
  const shIdfExpr = rawIdf.startsWith("~/") ? `"$HOME/"'${rawIdf.slice(2)}'` : `'${rawIdf}'`;
  const psIdfExpr = rawIdf.startsWith("~/")
    ? `Join-Path $HOME '${rawIdf.slice(2).replaceAll("/", "\\")}'`
    : `'${rawIdf}'`;

  const cleanKey = String(privateKey || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n").trim();
  const hasKey = Boolean(embedKey && cleanKey);
  const keyText = hasKey ? `${cleanKey}\n` : "";
  const keyTag = safeHeredocTag(keyText, "UPANEL_SSH_KEY_EOF");
  const cfgTag = safeHeredocTag(cfg, "UPANEL_SSH_CFG_EOF");

  const shLines = ["mkdir -p ~/.ssh && chmod 700 ~/.ssh"];
  const psLines = ['New-Item -ItemType Directory -Force -Path "$HOME\\.ssh" | Out-Null'];

  if (hasKey) {
    shLines.push(`mkdir -p "$(dirname ${shIdfExpr})"`);
    shLines.push(`(umask 077 && cat <<'${keyTag}' > ${shIdfExpr}\n${keyText}${keyTag}\n) && chmod 600 ${shIdfExpr}`);
    psLines.push(`$keyPath = ${psIdfExpr}`);
    psLines.push(`New-Item -ItemType Directory -Force -Path (Split-Path -Parent $keyPath) | Out-Null`);
    psLines.push(psAssignText("$keyBody", keyText));
    psLines.push(`[IO.File]::WriteAllText($keyPath, $keyBody, [Text.UTF8Encoding]::new($false))`);
  } else if (filename) {
    const safeFn = String(filename).replace(/[^A-Za-z0-9._-]/g, "");
    shLines.push(`mkdir -p "$(dirname ${shIdfExpr})"`);
    shLines.push(`mv ~/Downloads/${safeFn} ${shIdfExpr} && chmod 600 ${shIdfExpr}`);
    psLines.push(`$keyPath = ${psIdfExpr}`);
    psLines.push(`Move-Item "$HOME\\Downloads\\${safeFn}" $keyPath -Force`);
  }

  shLines.push(`cat <<'${cfgTag}' >> ~/.ssh/config\n\n${cfg}${cfgTag}`);
  shLines.push("chmod 600 ~/.ssh/config");
  shLines.push(`ssh ${safeAlias}`);

  psLines.push(`$cfgPath = Join-Path $HOME '.ssh\\config'`);
  psLines.push(psAssignText("$cfgBody", `\n${cfg}`));
  psLines.push(`[IO.File]::AppendAllText($cfgPath, $cfgBody, [Text.UTF8Encoding]::new($false))`);
  psLines.push(`ssh ${safeAlias}`);

  return { sh: shLines.join("\n"), ps: psLines.join("\n") };
}

function openSshConfigModal({ username, defaultAlias, defaultIdentityFile, defaultPrivateKey = "" }) {
  openModal(
    "生成 SSH 客户端配置",
    `
      <div class="grid-2">
        <div class="field"><label>Host 别名</label><input id="sc-alias" type="text" value="${esc(defaultAlias || `upanel-${username}`)}" /></div>
        <div class="field"><label>主机地址 (HostName)</label><input id="sc-host" type="text" value="${esc(state.sshHost)}" /></div>
      </div>
      <div class="grid-2">
        <div class="field"><label>用户名 (User)</label><input id="sc-user" type="text" value="${esc(username)}" /></div>
        <div class="field"><label>端口 (Port)</label><input id="sc-port" type="number" min="1" max="65535" value="22" /></div>
      </div>
      <div class="field"><label>私钥路径 (IdentityFile)</label><input id="sc-id" type="text" value="${esc(defaultIdentityFile || "~/.ssh/id_ed25519")}" /></div>
      <div class="field">
        <label for="sc-priv">私钥内容（可选，填写后包含在下方一键配置命令中）</label>
        <textarea id="sc-priv" class="code-input" style="min-height:84px" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;...&#10;-----END OPENSSH PRIVATE KEY-----">${esc(defaultPrivateKey)}</textarea>
      </div>
      <div class="field">
        <div class="row-between"><label style="margin:0">~/.ssh/config 片段</label>
          <div class="row">
            <button type="button" class="btn btn-xs" id="sc-copy">复制</button>
            <button type="button" class="btn btn-xs" id="sc-dl">下载</button>
          </div>
        </div>
        <div id="sc-preview" class="code-box"></div>
      </div>
      <div class="field">
        <div class="tabs" style="margin-bottom:8px">
          <button type="button" class="tab-btn active" data-sc-os="sh">macOS / Linux</button>
          <button type="button" class="tab-btn" data-sc-os="ps">Windows PowerShell</button>
        </div>
        <div id="sc-cmd" class="terminal-box" style="max-height:180px"></div>
        <div class="row-between" style="margin-top:8px">
          <span id="sc-hint" class="muted small"></span>
          <button type="button" class="btn btn-sm btn-primary" id="sc-copy-cmd">复制一键命令</button>
        </div>
      </div>
    `,
    {
      size: "lg",
      onMount: (body) => {
        let osTab = "sh";
        let curCfg = "";
        let curCmds = { sh: "", ps: "" };
        const refresh = () => {
          const alias = document.getElementById("sc-alias").value.trim() || `upanel-${username}`;
          const host = document.getElementById("sc-host").value.trim() || state.sshHost;
          const user = document.getElementById("sc-user").value.trim() || username;
          const port = document.getElementById("sc-port").value;
          const identityFile = document.getElementById("sc-id").value.trim() || "~/.ssh/id_ed25519";
          const priv = document.getElementById("sc-priv").value;
          const hasPriv = Boolean(priv.trim());
          curCfg = buildSshConfig({ alias, host, user, port, identityFile });
          curCmds = buildSshSetupCommands({
            alias,
            cfg: curCfg,
            identityFile,
            privateKey: priv,
            embedKey: hasPriv,
          });
          document.getElementById("sc-preview").textContent = curCfg;
          document.getElementById("sc-cmd").textContent = osTab === "sh" ? curCmds.sh : curCmds.ps;
          document.getElementById("sc-hint").textContent = hasPriv
            ? "命令将写入私钥文件并追加客户端配置"
            : "命令将追加 Host 配置至 ~/.ssh/config";
        };
        ["sc-alias", "sc-host", "sc-user", "sc-port", "sc-id", "sc-priv"].forEach((id) => {
          document.getElementById(id).oninput = refresh;
        });
        body.querySelectorAll("[data-sc-os]").forEach((t) => {
          t.onclick = () => {
            osTab = t.dataset.scOs;
            body.querySelectorAll("[data-sc-os]").forEach((x) => x.classList.toggle("active", x === t));
            refresh();
          };
        });
        refresh();
        document.getElementById("sc-copy").onclick = () => copyText(curCfg);
        document.getElementById("sc-dl").onclick = () => downloadText("ssh_config", curCfg);
        document.getElementById("sc-copy-cmd").onclick = () => copyText(osTab === "sh" ? curCmds.sh : curCmds.ps);
      },
    }
  );
}

function openGeneratedKeyResultModal(res, username) {
  openModal(
    "SSH 密钥对已生成",
    `
      <p class="small muted" style="margin-top:0">
        请下载私钥或使用下方一键配置命令完成本地配置；关闭窗口后无法再次查看此私钥。
      </p>
      <div class="row-between" style="margin-bottom:10px">
        <span class="mono small muted">${esc(res.key.fingerprint)}</span>
        <div class="row">
          <button type="button" class="btn btn-sm btn-primary" id="gk-dl-priv">下载私钥 (${esc(res.filename)})</button>
          <button type="button" class="btn btn-sm" id="gk-copy-priv">复制私钥</button>
        </div>
      </div>
      <div class="field">
        <label>私钥 (OpenSSH PEM)</label>
        <textarea class="code-input" style="min-height:92px" readonly>${esc(res.private_key)}</textarea>
      </div>
      <div class="grid-2">
        <div class="field"><label>Host 别名</label><input id="gk-alias" type="text" value="${esc(res.host_alias)}" /></div>
        <div class="field"><label>本地私钥路径</label><input id="gk-idf" type="text" value="~/.ssh/${esc(res.filename)}" /></div>
      </div>
      <div class="field">
        <div class="row-between"><label style="margin:0">~/.ssh/config</label>
          <div class="row">
            <button type="button" class="btn btn-xs" id="gk-copy-cfg">复制</button>
            <button type="button" class="btn btn-xs" id="gk-dl-cfg">下载</button>
          </div>
        </div>
        <div id="gk-cfg" class="code-box"></div>
      </div>
      <div class="field">
        <div class="row-between" style="margin-bottom:6px">
          <label class="inline-check"><input type="checkbox" id="gk-embed" checked /> 一键命令包含私钥写入</label>
        </div>
        <div class="tabs" style="margin-bottom:8px">
          <button type="button" class="tab-btn active" data-gk-os="sh">macOS / Linux</button>
          <button type="button" class="tab-btn" data-gk-os="ps">Windows PowerShell</button>
        </div>
        <div id="gk-setup" class="terminal-box" style="max-height:180px"></div>
        <div class="row-between" style="margin-top:8px">
          <span id="gk-hint" class="muted small"></span>
          <button type="button" class="btn btn-sm btn-primary" id="gk-copy-setup">复制一键命令</button>
        </div>
      </div>
      <div class="row" style="justify-content:flex-end;margin-top:8px">
        <button type="button" class="btn" id="gk-done">完成并关闭</button>
      </div>
    `,
    {
      size: "lg",
      backdropClose: false,
      onMount: (body) => {
        let osTab = "sh";
        let curCfg = res.ssh_config;
        let curCmds = { sh: "", ps: "" };
        const refresh = () => {
          const alias = document.getElementById("gk-alias").value.trim() || res.host_alias;
          const idf = document.getElementById("gk-idf").value.trim() || `~/.ssh/${res.filename}`;
          const embedKey = document.getElementById("gk-embed").checked;
          curCfg = buildSshConfig({ alias, host: state.sshHost, user: username, port: 22, identityFile: idf });
          curCmds = buildSshSetupCommands({
            alias,
            cfg: curCfg,
            identityFile: idf,
            privateKey: res.private_key,
            filename: res.filename,
            embedKey,
          });
          document.getElementById("gk-cfg").textContent = curCfg;
          document.getElementById("gk-setup").textContent = osTab === "sh" ? curCmds.sh : curCmds.ps;
          document.getElementById("gk-hint").textContent = embedKey
            ? "在本地终端粘贴即可完成私钥写入、配置追加并连接"
            : "请先下载私钥文件至 Downloads 目录，再运行此命令";
        };
        document.getElementById("gk-alias").oninput = refresh;
        document.getElementById("gk-idf").oninput = refresh;
        document.getElementById("gk-embed").onchange = refresh;
        body.querySelectorAll("[data-gk-os]").forEach((t) => {
          t.onclick = () => {
            osTab = t.dataset.gkOs;
            body.querySelectorAll("[data-gk-os]").forEach((x) => x.classList.toggle("active", x === t));
            refresh();
          };
        });
        refresh();
        document.getElementById("gk-dl-priv").onclick = () => downloadText(res.filename, res.private_key);
        document.getElementById("gk-copy-priv").onclick = () => copyText(res.private_key);
        document.getElementById("gk-copy-cfg").onclick = () => copyText(curCfg);
        document.getElementById("gk-dl-cfg").onclick = () => downloadText("ssh_config", curCfg);
        document.getElementById("gk-copy-setup").onclick = () => copyText(osTab === "sh" ? curCmds.sh : curCmds.ps);
        document.getElementById("gk-done").onclick = closeModal;
      },
    }
  );
}

/* Theme & Routing */
function stopTelemetryPoller() {
  if (state.telemetryTimer) {
    clearInterval(state.telemetryTimer);
    state.telemetryTimer = null;
  }
}

function disposeTerminalRuntime({ sendDetach = true } = {}) {
  const rt = state.terminalRuntime;
  if (!rt) return;
  rt.disposed = true;
  state.terminalRuntime = null;
  if (rt.pingTimer) clearInterval(rt.pingTimer);
  if (rt.resizeTimer) clearTimeout(rt.resizeTimer);
  if (rt.resizeObs) {
    try { rt.resizeObs.disconnect(); } catch {}
  }
  if (rt.onWindowResize) window.removeEventListener("resize", rt.onWindowResize);
  if (rt.onKeyDown) window.removeEventListener("keydown", rt.onKeyDown);
  if (rt.ws) {
    try {
      if (sendDetach && rt.ws.readyState === WebSocket.OPEN) {
        rt.ws.send(JSON.stringify({ type: "detach" }));
      }
      rt.ws.close();
    } catch {}
  }
  if (rt.term) {
    try { rt.term.dispose(); } catch {}
  }
}

function toggleTheme(evt) {
  const root = document.documentElement;
  const cur = root.getAttribute("data-theme");
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const isDark = cur ? cur === "dark" : prefersDark;
  const next = isDark ? "light" : "dark";
  const apply = () => {
    root.setAttribute("data-theme", next);
    localStorage.setItem("upanel_theme", next);
    window.dispatchEvent(new CustomEvent("upanel-theme-change"));
  };

  if (prefersReducedMotion()) {
    apply();
    return;
  }
  if (!document.startViewTransition) {
    root.classList.add("theme-anim");
    apply();
    setTimeout(() => root.classList.remove("theme-anim"), 420);
    return;
  }
  let x = window.innerWidth / 2;
  let y = 0;
  const btn = evt?.currentTarget;
  if (btn?.getBoundingClientRect) {
    const r = btn.getBoundingClientRect();
    x = r.left + r.width / 2;
    y = r.top + r.height / 2;
  }
  const radius = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
  const transition = document.startViewTransition(apply);
  transition.ready
    .then(() => {
      root.animate(
        { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`] },
        { duration: 560, easing: "cubic-bezier(0.22, 1, 0.36, 1)", pseudoElement: "::view-transition-new(root)" }
      );
    })
    .catch(() => {});
}

/* Motion helpers */
function playViewEnter(el) {
  if (!el || prefersReducedMotion()) return;
  el.classList.remove("view-enter");
  void el.offsetWidth; // restart animations
  el.classList.add("view-enter");
  clearTimeout(el._viewEnterTimer);
  el._viewEnterTimer = setTimeout(() => el.classList.remove("view-enter"), 1400);
}

const routeProgress = {
  timer: null,
  el() {
    return document.getElementById("route-progress");
  },
  start() {
    const el = this.el();
    if (!el) return;
    clearTimeout(this.timer);
    el.classList.remove("done", "active");
    void el.offsetWidth;
    el.classList.add("active");
  },
  done() {
    const el = this.el();
    if (!el) return;
    el.classList.add("done");
    clearTimeout(this.timer);
    this.timer = setTimeout(() => el.classList.remove("active", "done"), 380);
  },
};

function syncNavIndicator({ instant = false } = {}) {
  const nav = document.querySelector("#app-sidebar .sb-nav");
  const ind = nav?.querySelector(".nav-indicator");
  if (!ind) return;
  const active = nav.querySelector(".nav-btn.active");
  if (!active) {
    ind.style.opacity = "0";
    return;
  }
  if (instant) ind.style.transition = "none";
  ind.style.height = `${active.offsetHeight}px`;
  ind.style.transform = `translateY(${active.offsetTop}px)`;
  ind.style.opacity = "1";
  if (instant) {
    void ind.offsetWidth;
    ind.style.transition = "";
  }
}

window.addEventListener("resize", () => {
  clearTimeout(syncNavIndicator._t);
  syncNavIndicator._t = setTimeout(() => syncNavIndicator({ instant: true }), 80);
});

function parseHash() {
  const raw = location.hash.replace(/^#/, "") || "/";
  const [path, query] = raw.split("?");
  const params = new URLSearchParams(query || "");
  return { path, params };
}

function renderLogin() {
  appEl.innerHTML = `
    <div class="auth-wrap">
      <div class="auth-grid" aria-hidden="true"></div>
      <form class="auth-card" id="login-form">
        <div class="brand" style="margin-bottom:22px">
          <span class="brand-mark">U</span>
          <span>Upanel</span>
        </div>
        <h1>登录工作台</h1>
        <p class="sub">管理 SSH 密钥、反向代理、容器与开发工具。</p>
        <div class="field">
          <label for="l-user">用户名</label>
          <input id="l-user" type="text" autocomplete="username" required />
        </div>
        <div class="field">
          <label for="l-pass">密码</label>
          <input id="l-pass" type="password" autocomplete="current-password" required />
        </div>
        <div id="login-err" class="small" style="color:var(--danger);margin-bottom:10px"></div>
        <button class="btn btn-primary" style="width:100%" type="submit">登录</button>
        <div class="auth-foot">安全会话 · 仅限授权用户访问</div>
      </form>
    </div>
  `;
  document.getElementById("login-form").onsubmit = async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-err");
    const submitBtn = e.target.querySelector('button[type="submit"]');
    errEl.textContent = "";
    submitBtn.disabled = true;
    submitBtn.innerHTML = `<span class="spinner" style="width:15px;height:15px;background:conic-gradient(from 0deg,transparent,#fff 300deg,transparent)"></span>正在登录…`;
    try {
      const data = await api("/api/auth/login", {
        method: "POST",
        body: {
          username: document.getElementById("l-user").value.trim(),
          password: document.getElementById("l-pass").value,
        },
      });
      applySession(data);
      location.hash = "/";
      await renderShell();
    } catch (err) {
      errEl.textContent = err.message;
      submitBtn.disabled = false;
      submitBtn.textContent = "登录";
      const card = document.getElementById("login-form");
      card?.animate(
        [{ transform: "translateX(0)" }, { transform: "translateX(-8px)" }, { transform: "translateX(7px)" }, { transform: "translateX(-4px)" }, { transform: "translateX(0)" }],
        { duration: 380, easing: "cubic-bezier(0.36, 0.07, 0.19, 0.97)" }
      );
    }
  };
}

async function renderActivate(token) {
  appEl.innerHTML = `<div class="center-loading"><div class="spinner"></div><span>正在验证链接…</span></div>`;
  let info;
  try {
    info = await api(`/api/auth/activate/${encodeURIComponent(token)}`);
  } catch (err) {
    appEl.innerHTML = `
      <div class="auth-wrap">
        <div class="auth-grid" aria-hidden="true"></div>
        <div class="auth-card">
          <h1>链接无效或已过期</h1>
          <p class="sub">${esc(err.message)}</p>
          <button class="btn btn-primary" id="act-back-login">返回登录</button>
        </div>
      </div>
    `;
    document.getElementById("act-back-login").onclick = () => {
      location.hash = "#/login";
    };
    return;
  }

  const isReset = info.purpose === "reset_password";
  appEl.innerHTML = `
    <div class="auth-wrap">
      <div class="auth-grid" aria-hidden="true"></div>
      <form class="auth-card" id="act-form">
        <div class="brand" style="margin-bottom:18px">
          <span class="brand-mark">U</span>
          <span>Upanel</span>
        </div>
        <h1>${isReset ? "重置密码" : "激活账号"}</h1>
        <p class="sub">账号：<span class="mono">${esc(info.username)}</span></p>
        <div class="field">
          <label for="a-pass">设置登录密码（至少 10 位）</label>
          <input id="a-pass" type="password" minlength="10" required autocomplete="new-password" />
        </div>
        <div class="field">
          <label for="a-pass2">确认密码</label>
          <input id="a-pass2" type="password" minlength="10" required autocomplete="new-password" />
        </div>
        ${
          isReset
            ? ""
            : `
        <div class="field">
          <label for="a-key">SSH 公钥（可选）</label>
          <textarea id="a-key" rows="3" class="mono" placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... user@host"></textarea>
        </div>
        <div class="field">
          <label for="a-title">密钥名称（可选）</label>
          <input id="a-title" type="text" placeholder="MacBook" />
        </div>`
        }
        <div id="act-err" class="small" style="color:var(--danger);margin-bottom:10px"></div>
        <button class="btn btn-primary" style="width:100%" type="submit">
          ${isReset ? "保存并登录" : "完成激活"}
        </button>
      </form>
    </div>
  `;

  document.getElementById("act-form").onsubmit = async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("act-err");
    errEl.textContent = "";
    const p1 = document.getElementById("a-pass").value;
    const p2 = document.getElementById("a-pass2").value;
    if (p1 !== p2) {
      errEl.textContent = "两次输入的密码不一致";
      return;
    }
    try {
      const data = await api("/api/auth/activate", {
        method: "POST",
        body: {
          token,
          password: p1,
          ssh_public_key: document.getElementById("a-key")?.value || null,
          ssh_key_title: document.getElementById("a-title")?.value || null,
        },
      });
      applySession(data);
      toast(isReset ? "密码已更新" : "账号已激活");
      location.hash = "/";
      await renderShell();
    } catch (err) {
      errEl.textContent = err.message;
    }
  };
}

function applySession(data) {
  state.me = data.user;
  state.csrf = data.csrf_token;
  state.portalFqdn = data.portal_fqdn || "";
  state.sshHost = data.ssh_host || "";
  state.baseDomain = data.base_domain || "";
  state.targetProfile = data.user;
}

function syncSidebarActive() {
  document.querySelectorAll("#app-sidebar [data-nav]").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-nav") === state.section);
  });
  syncNavIndicator();
}

async function navigateTo(nextSection) {
  const needsShellRebuild = Boolean(nextSection.startsWith("admin-") && state.impersonate);
  if (nextSection.startsWith("admin-")) {
    state.impersonate = null;
  }
  state.section = nextSection;
  const shell = document.getElementById("bento-shell");
  if (!shell || needsShellRebuild) {
    await renderShell();
    return;
  }
  shell.classList.remove("sb-mobile-open");
  syncSidebarActive();
  await renderSection();
}

async function renderShell() {
  stopTelemetryPoller();
  disposeTerminalRuntime();
  if (!state.me) {
    renderLogin();
    return;
  }
  const userNav = [
    ["overview", "概览"],
    ["telemetry", "机器看板"],
    ["terminal", "远程终端"],
    ["files", "文件管理"],
    ["node", "Node 托管"],
    ["docker", "Docker 容器"],
    ["databases", "数据库"],
    ["systemd", "用户服务"],
    ["routes", "反向代理"],
    ["ssh", "SSH 密钥"],
    ["agy", "Antigravity CLI"],
  ];
  const adminNav = [
    ["admin-users", "用户管理"],
    ["admin-domains", "域名与证书"],
    ["admin-systemd", "系统服务"],
    ["admin-settings", "系统与审计"],
  ];

  const activeUser = state.targetProfile || state.me;
  const portRangeText = activeUser.port_start ? `${activeUser.port_start}–${activeUser.port_end}` : "未分配";
  const pinned = state.sidebarPinned;

  const banner = state.impersonate
    ? `
      <div class="impersonate-banner">
        <span>当前视角：代管用户 <strong class="mono">${esc(state.impersonate)}</strong></span>
        <button class="btn btn-sm" id="exit-impersonate">退出代管</button>
      </div>`
    : "";

  const renderNavBtn = ([id, label]) =>
    `<button class="nav-btn ${state.section === id ? "active" : ""}" data-nav="${id}" title="${esc(label)}">${ICONS[id] || ""}<span class="sb-fade">${label}</span></button>`;

  appEl.innerHTML = `
    <div class="bento-shell ${pinned ? "sb-pinned" : "sb-floating"}" id="bento-shell">
      <div class="route-progress" id="route-progress" aria-hidden="true"></div>
      <div class="sidebar-backdrop" id="sb-backdrop"></div>
      <div class="sidebar-slot" aria-hidden="true"></div>

      <aside class="app-sidebar" id="app-sidebar" aria-label="主导航">
        <div class="sb-header">
          <div class="sb-brand" id="sb-brand" title="Upanel">
            <span class="brand-mark">U</span>
            <div class="sb-fade sb-brand-text">
              <span class="sb-brand-name">Upanel</span>
              <span class="sb-brand-host truncate">${esc(state.portalFqdn || state.sshHost || "工作台")}</span>
            </div>
          </div>
          <button
            class="sb-icon-btn sb-pin-btn sb-fade"
            id="sb-pin-btn"
            title="${pinned ? "取消固定（改为浮动边栏）" : "固定边栏"}"
            aria-label="${pinned ? "取消固定边栏" : "固定边栏"}"
            aria-pressed="${pinned ? "true" : "false"}"
          >
            ${pinned ? ICONS.pinFilled : ICONS.pin}
          </button>
        </div>

        <nav class="sb-nav has-indicator">
          <span class="nav-indicator" aria-hidden="true"></span>
          <div class="nav-group-label"><span class="sb-fade">${state.impersonate ? `代管 · ${esc(state.impersonate)}` : "工作台"}</span></div>
          ${userNav.map(renderNavBtn).join("")}
          ${
            isAdmin()
              ? `<div class="nav-group-label"><span class="sb-fade">管理控制台</span></div>
                 ${adminNav.map(renderNavBtn).join("")}`
              : ""
          }
        </nav>

        <div class="sb-bottom">
          <div class="sb-account">
            <div class="sb-profile">
              <span class="avatar-squircle" title="${esc(activeUser.username)}">${esc((activeUser.username || "u").slice(0, 1))}</span>
              <div class="sb-fade sb-profile-meta">
                <div class="sb-profile-top">
                  <span class="mono sb-profile-name truncate" title="${esc(activeUser.username)}">${esc(activeUser.username)}</span>
                  ${roleBadge(activeUser.role)}
                </div>
                <div class="sb-profile-sub mono tabular truncate">端口 ${esc(portRangeText)}</div>
              </div>
            </div>
            <div class="sb-tools">
              <div class="sb-footer">
                <button class="sb-util-btn" id="sb-refresh" title="刷新当前页面" aria-label="刷新当前页面">${ICONS.refresh}</button>
                <button class="sb-util-btn" id="sb-theme" title="切换明暗主题" aria-label="切换明暗主题">${themeIcon()}</button>
                <button class="sb-util-btn" id="sb-chpw" title="修改密码" aria-label="修改密码">${ICONS.lock}</button>
                <button class="sb-util-btn danger" id="sb-logout" title="退出登录" aria-label="退出登录">${ICONS.logout}</button>
              </div>
            </div>
          </div>
        </div>
      </aside>

      <div class="shell-content">
        <header class="mobile-topbar">
          <div class="row" style="gap:10px">
            <button class="sb-icon-btn" id="m-menu" aria-label="打开导航菜单">${ICONS.menu}</button>
            <div class="brand">
              <span class="brand-mark" style="width:30px;height:30px;border-radius:9px;font-size:13px">U</span>
              <span>Upanel</span>
            </div>
          </div>
          <div class="row" style="gap:4px">
            <button class="sb-icon-btn" id="m-refresh" title="刷新">${ICONS.refresh}</button>
            <button class="sb-icon-btn" id="m-theme" title="切换主题">${themeIcon()}</button>
            <button class="sb-icon-btn" id="m-logout" title="退出登录">${ICONS.logout}</button>
          </div>
        </header>
        ${banner}
        <div class="main-wrap">
          <main class="main-col" id="main-col" aria-busy="true">
            <div class="skeleton-stack" aria-label="加载中">
              <div style="display:flex;flex-direction:column;gap:10px;padding:4px 2px">
                <div class="skeleton skeleton-title"></div>
                <div class="skeleton skeleton-sub"></div>
              </div>
              <div class="skeleton skeleton-card" style="height:210px"></div>
              <div class="grid-2">
                <div class="skeleton skeleton-card"></div>
                <div class="skeleton skeleton-card"></div>
              </div>
            </div>
          </main>
        </div>
      </div>
    </div>
  `;

  const shell = document.getElementById("bento-shell");
  const sidebar = document.getElementById("app-sidebar");
  const pinBtn = document.getElementById("sb-pin-btn");
  let suppressHoverUntil = 0;

  const isMobile = () => window.matchMedia("(max-width: 900px)").matches;

  const syncPinUi = () => {
    const p = state.sidebarPinned;
    shell.classList.toggle("sb-pinned", p);
    shell.classList.toggle("sb-floating", !p);
    pinBtn.innerHTML = p ? ICONS.pinFilled : ICONS.pin;
    pinBtn.title = p ? "取消固定（改为浮动边栏）" : "固定边栏";
    pinBtn.setAttribute("aria-label", p ? "取消固定边栏" : "固定边栏");
    pinBtn.setAttribute("aria-pressed", p ? "true" : "false");
  };

  pinBtn.onclick = () => {
    state.sidebarPinned = !state.sidebarPinned;
    localStorage.setItem("upanel_sidebar_pinned", state.sidebarPinned ? "true" : "false");
    if (!state.sidebarPinned) {
      suppressHoverUntil = Date.now() + 280;
      shell.classList.remove("sb-float-open");
      pinBtn.blur();
    } else {
      shell.classList.remove("sb-float-open");
    }
    syncPinUi();
  };

  sidebar.onmouseenter = () => {
    if (!state.sidebarPinned && !isMobile() && Date.now() >= suppressHoverUntil) {
      shell.classList.add("sb-float-open");
    }
  };
  sidebar.onmouseleave = () => {
    if (!state.sidebarPinned && !isMobile()) {
      shell.classList.remove("sb-float-open");
    }
  };
  sidebar.addEventListener("focusin", () => {
    if (!state.sidebarPinned && !isMobile() && Date.now() >= suppressHoverUntil) {
      shell.classList.add("sb-float-open");
    }
  });
  sidebar.addEventListener("focusout", (e) => {
    if (!state.sidebarPinned && !isMobile() && !sidebar.contains(e.relatedTarget)) {
      shell.classList.remove("sb-float-open");
    }
  });

  document.getElementById("sb-brand").onclick = async () => {
    if (!state.sidebarPinned && !isMobile() && !shell.classList.contains("sb-float-open")) {
      shell.classList.add("sb-float-open");
      return;
    }
    await navigateTo("overview");
  };

  document.getElementById("m-menu").onclick = () => shell.classList.toggle("sb-mobile-open");
  document.getElementById("sb-backdrop").onclick = () => shell.classList.remove("sb-mobile-open");

  const doLogout = async () => {
    stopTelemetryPoller();
    disposeTerminalRuntime();
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch {}
    state.me = null;
    state.csrf = "";
    state.impersonate = null;
    location.hash = "/login";
    renderLogin();
  };

  ["sb-theme", "m-theme"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.onclick = toggleTheme;
  });
  ["sb-refresh", "m-refresh"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.onclick = () => renderSection();
  });
  document.getElementById("sb-chpw").onclick = () => {
    shell.classList.remove("sb-mobile-open");
    openChangePasswordModal();
  };
  ["sb-logout", "m-logout"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.onclick = doLogout;
  });

  const exitBtn = document.getElementById("exit-impersonate");
  if (exitBtn) {
    exitBtn.onclick = async () => {
      state.impersonate = null;
      state.section = "admin-users";
      await renderShell();
    };
  }

  sidebar.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.onclick = async () => {
      await navigateTo(btn.getAttribute("data-nav"));
    };
  });

  requestAnimationFrame(() => syncNavIndicator({ instant: true }));
  await renderSection();
}

function openChangePasswordModal() {
  openModal(
    "修改密码",
    `
      <form id="chpw-form">
        <div class="field"><label>当前密码</label><input type="password" id="cp-old" required /></div>
        <div class="field"><label>新密码（至少 10 位）</label><input type="password" id="cp-new" minlength="10" required /></div>
        <div class="row" style="justify-content:flex-end">
          <button type="button" class="btn" id="cp-cancel">取消</button>
          <button type="submit" class="btn btn-primary">保存</button>
        </div>
      </form>
    `,
    {
      size: "sm",
      onMount: () => {
        document.getElementById("cp-cancel").onclick = closeModal;
        document.getElementById("chpw-form").onsubmit = async (e) => {
          e.preventDefault();
          try {
            await api("/api/auth/change-password", {
              method: "POST",
              body: {
                current_password: document.getElementById("cp-old").value,
                new_password: document.getElementById("cp-new").value,
              },
            });
            toast("密码已更新");
            closeModal();
          } catch (err) {
            toast(err.message, "err");
          }
        };
      },
    }
  );
}

async function renderSection() {
  stopTelemetryPoller();
  disposeTerminalRuntime();
  const main = document.getElementById("main-col");
  if (!main) return;
  const seq = (renderSection._seq = (renderSection._seq || 0) + 1);
  main.classList.add("is-loading");
  main.setAttribute("aria-busy", "true");
  routeProgress.start();
  try {
    if (!state.section.startsWith("admin-") && state.section !== "telemetry") {
      const prof = await api(`/api/users/${targetSlug()}/profile`);
      state.targetProfile = prof.user;
    }
    switch (state.section) {
      case "overview":
        await viewOverview(main);
        break;
      case "telemetry":
        await viewTelemetry(main);
        break;
      case "terminal":
        await viewTerminal(main);
        break;
      case "files":
        await viewFiles(main);
        break;
      case "node":
        await viewNode(main);
        break;
      case "ssh":
        await viewSshKeys(main);
        break;
      case "routes":
        await viewRoutes(main);
        break;
      case "docker":
        await viewDocker(main);
        break;
      case "databases":
        await viewDatabases(main);
        break;
      case "systemd":
        await viewSystemd(main, { scope: "user" });
        break;
      case "agy":
        await viewAgy(main);
        break;
      case "admin-users":
        await viewAdminUsers(main);
        break;
      case "admin-domains":
        await viewAdminDomains(main);
        break;
      case "admin-systemd":
        await viewSystemd(main, { scope: "system" });
        break;
      case "admin-settings":
        await viewAdminSettings(main);
        break;
    }
  } catch (err) {
    main.innerHTML = `<div class="card"><h3 style="color:var(--danger)">加载失败</h3><p class="muted" style="margin:0">${esc(err.message)}</p></div>`;
  } finally {
    if (seq === renderSection._seq) {
      main.classList.remove("is-loading");
      main.removeAttribute("aria-busy");
      routeProgress.done();
      playViewEnter(main);
    }
  }
}

/* 1. Overview (Bento Edition) */
function renderDonutSvg(segments, centerTop, centerSub) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const total = segments.reduce((acc, s) => acc + Math.max(0, s.value), 0) || 1;
  let offset = 0;
  const arcs = segments
    .map((s) => {
      const frac = Math.max(0, s.value) / total;
      const len = frac * c;
      const dash = `${len.toFixed(2)} ${(c - len).toFixed(2)}`;
      const curOff = -offset;
      offset += len;
      if (len < 0.5) return "";
      return `<circle cx="69" cy="69" r="${r}" fill="none" stroke="${s.color}" stroke-width="20" stroke-dasharray="${dash}" stroke-dashoffset="${curOff.toFixed(2)}" transform="rotate(-90 69 69)" />`;
    })
    .join("");

  return `
    <div class="donut-svg-wrap">
      <svg width="138" height="138" viewBox="0 0 138 138" aria-hidden="true">
        <circle cx="69" cy="69" r="${r}" fill="none" stroke="var(--surface-2)" stroke-width="20" />
        ${arcs}
      </svg>
      <div class="donut-center-label">
        <span class="tabular" style="font-weight:750;font-size:16px">${esc(centerTop)}</span>
        <span class="small muted" style="font-size:11px">${esc(centerSub)}</span>
      </div>
    </div>
  `;
}

async function viewOverview(main) {
  const u = state.targetProfile;
  const [tele] = await Promise.all([
    api("/api/telemetry?window=5m&max_points=40").catch(() => null),
  ]);
  const sshCmd = `ssh ${u.username}@${state.sshHost}`;
  const portText = u.port_start ? `${u.port_start} – ${u.port_end}` : "未分配";
  const cur = tele?.current || null;
  const mem = cur?.memory || null;
  const cpu = cur?.cpu || null;
  const net = cur?.network || null;

  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>工作台概览 ${statusBadge(u.status)}</h2>
        <p class="page-sub">家目录 <span class="mono">${esc(u.home_dir)}</span></p>
      </div>
      <div class="row">
        <button class="btn btn-soft btn-sm" data-goto="telemetry">机器数据看板 →</button>
      </div>
    </div>

    ${
      mem && cpu
        ? `
      <div class="card">
        <div class="row-between" style="margin-bottom:14px">
          <div>
            <h3 style="margin:0;font-size:17px">机器实时概况</h3>
            <div class="small muted">${esc(tele.host?.cpu_model || "")} · ${tele.host?.cpu_cores || "-"} 核 · 已运行 ${esc(fmtDuration(cur.uptime_sec))}</div>
          </div>
          <div class="row">
            ${
              tele.more_data_url
                ? `<a class="btn btn-sm" href="${esc(tele.more_data_url)}" target="_blank" rel="noopener noreferrer">更多数据 ↗</a>`
                : ""
            }
            <button class="btn btn-sm btn-primary" data-goto="telemetry">打开数据看板</button>
          </div>
        </div>
        <div class="hero-bento">
          <div class="donut-stage">
            ${renderDonutSvg(
              [
                { value: mem.used, color: "var(--viz-violet)" },
                { value: mem.reclaimable, color: "var(--viz-teal)" },
                { value: mem.unused, color: "var(--viz-mint)" },
              ],
              `${mem.pct.toFixed(1)}%`,
              "内存占用"
            )}
            <div class="donut-hero-meta">
              <div class="donut-hero-num">${esc(fmtBytes(mem.available))}</div>
              <div class="small" style="font-weight:600;color:var(--text-secondary)">当前可用内存</div>
              <div class="small muted">总计 ${esc(fmtBytes(mem.total))} · 活跃占用 ${esc(fmtBytes(mem.used))}</div>
              <div class="legend-list">
                <span class="legend-item"><span class="legend-dot" style="background:var(--viz-violet)"></span>应用占用</span>
                <span class="legend-item"><span class="legend-dot" style="background:var(--viz-teal)"></span>页面缓存</span>
                <span class="legend-item"><span class="legend-dot" style="background:var(--viz-mint)"></span>空闲</span>
              </div>
            </div>
          </div>

          <div class="pill-cards-grid">
            <div class="pill-subcard">
              <div class="pill-subcard-title"><span>CPU 负载</span><span class="mono muted">${cur.load?.load_1 ?? 0}</span></div>
              <div class="pill-subcard-val">${cpu.total.toFixed(1)}% 使用中</div>
              <div class="thick-track"><div class="thick-fill violet" style="width:${Math.max(4, Math.min(100, cpu.total))}%"></div></div>
              <div class="pill-subcard-foot">共 ${tele.host?.cpu_cores || "-"} 核 · 空闲 ${cpu.idle.toFixed(1)}%</div>
            </div>
            <div class="pill-subcard">
              <div class="pill-subcard-title"><span>网络吞吐</span><span class="mono muted">实时</span></div>
              <div class="pill-subcard-val">↓ ${esc(fmtRate(net?.rx_bps || 0))}</div>
              <div class="thick-track"><div class="thick-fill" style="width:${Math.max(6, Math.min(100, ((net?.rx_bps || 0) + (net?.tx_bps || 0)) / (10 * 1024 * 1024) * 100))}%"></div></div>
              <div class="pill-subcard-foot">↑ 发送 ${esc(fmtRate(net?.tx_bps || 0))}</div>
            </div>
          </div>
        </div>
      </div>`
        : ""
    }

    <div class="bento-asym">
      <div class="card card-tight">
        <div class="card-tinted-head">
          <div class="small muted">账号与开发环境</div>
          <div style="font-size:22px;font-weight:750;margin-top:2px" class="mono">${esc(u.username)}@${esc(state.sshHost)}</div>
        </div>
        <div style="padding:16px 20px;display:flex;flex-direction:column;gap:12px">
          <div class="row-between">
            <span class="muted">专属端口范围</span>
            <span class="mono" style="font-weight:700">${esc(portText)}</span>
          </div>
          <div class="row-between">
            <span class="muted">Docker 容器引擎</span>
            <span>${statusBadge(u.docker_status)}</span>
          </div>
          <div class="row-between">
            <span class="muted">Antigravity CLI</span>
            <span>${statusBadge(u.agy_status)}</span>
          </div>
          <div class="row" style="margin-top:4px">
            <div class="code-box" style="flex:1">${esc(sshCmd)}</div>
            <button class="btn" id="copy-ssh">复制命令</button>
            <button class="btn btn-primary" id="ov-ssh-cfg">客户端配置</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="row-between" style="margin-bottom:12px">
          <h3 style="margin:0">快捷模块</h3>
        </div>
        <div class="tile-grid-2">
          <div class="mini-tile clickable" data-goto="terminal">
            <div class="row-between"><span class="tile-icon indigo">T</span><span class="small muted">Screen</span></div>
            <div style="font-weight:700">远程终端</div>
            <div class="small muted">在线 SSH 与持久会话</div>
          </div>
          <div class="mini-tile clickable" data-goto="files">
            <div class="row-between"><span class="tile-icon teal">F</span><span class="small muted">Files</span></div>
            <div style="font-weight:700">文件管理</div>
            <div class="small muted">编辑、上传下载与压缩</div>
          </div>
          <div class="mini-tile clickable" data-goto="node">
            <div class="row-between"><span class="tile-icon mint">N</span><span class="small muted">Node.js</span></div>
            <div style="font-weight:700">Node 托管</div>
            <div class="small muted">多版本管理与应用守护</div>
          </div>
          <div class="mini-tile clickable" data-goto="systemd">
            <div class="row-between"><span class="tile-icon violet">S</span><span class="small muted">Systemd</span></div>
            <div style="font-weight:700">服务管理</div>
            <div class="small muted">systemctl 启停与日志</div>
          </div>
          <div class="mini-tile clickable" data-goto="docker">
            <div class="row-between"><span class="tile-icon indigo">D</span><span class="small muted">Rootless</span></div>
            <div style="font-weight:700">Docker 容器</div>
            <div class="small muted">容器、镜像与虚拟网络</div>
          </div>
          <div class="mini-tile clickable" data-goto="routes">
            <div class="row-between"><span class="tile-icon teal">R</span><span class="small muted">HTTPS</span></div>
            <div style="font-weight:700">反向代理</div>
            <div class="small muted">泛域子域名与独立证书</div>
          </div>
        </div>
      </div>
    </div>
  `;
  document.getElementById("copy-ssh").onclick = () => copyText(sshCmd);
  document.getElementById("ov-ssh-cfg").onclick = () => openSshConfigModal({ username: u.username });
  main.querySelectorAll("[data-goto]").forEach((b) => {
    b.onclick = () => navigateTo(b.dataset.goto);
  });
}

/* 1B. Machine Telemetry Dashboard (Custom SVG Donut + High-DPI Interactive Canvas Charts) */
function niceAxisCeiling(maxVal, kind) {
  if (kind === "pct") {
    const v = Math.max(15, maxVal * 1.22);
    for (const step of [20, 25, 40, 50, 75, 100]) {
      if (v <= step) return step;
    }
    return 100;
  }
  if (maxVal <= 0) return kind === "bytes" ? 1024 * 1024 * 1024 : 1024 * 100;
  const target = maxVal * 1.2;
  const base = kind === "bytes" || kind === "bps" ? 1024 : 10;
  const exp = Math.floor(Math.log(target) / Math.log(base));
  const unit = Math.pow(base, Math.max(0, exp));
  const norm = target / unit;
  for (const m of [1, 1.5, 2, 2.5, 4, 5, 8, 10, 16, 20, 32, 50, 64, 100, 128, 250, 512, 1024]) {
    if (norm <= m) return m * unit;
  }
  return Math.ceil(norm) * unit;
}

function formatAxisTick(val, kind) {
  if (kind === "pct") return `${Math.round(val)}%`;
  if (kind === "bytes") return fmtBytes(val);
  if (kind === "bps") return fmtRate(val);
  return val.toFixed(1);
}

function formatClockTick(tsSec, spanSec) {
  const d = new Date(tsSec * 1000);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  if (spanSec <= 900) return `${hh}:${mm}:${ss}`;
  if (spanSec > 21600) {
    const mo = String(d.getMonth() + 1).padStart(2, "0");
    const da = String(d.getDate()).padStart(2, "0");
    return `${mo}/${da} ${hh}:${mm}`;
  }
  return `${hh}:${mm}`;
}

function createTelemetryChart(canvas, tooltipEl, { kind = "pct", lines = [], fixedMax = null }) {
  let payload = { ts: [], seriesMap: {} };
  let hoverIdx = -1;
  let revealStart = 0;
  let revealRaf = 0;

  const drawSmoothPath = (ctx, pts) => {
    if (pts.length === 0) return;
    ctx.moveTo(pts[0].x, pts[0].y);
    if (pts.length === 1) {
      ctx.lineTo(pts[0].x + 1, pts[0].y);
      return;
    }
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[i];
      const p1 = pts[i + 1];
      const mx = (p0.x + p1.x) / 2;
      ctx.bezierCurveTo(mx, p0.y, mx, p1.y, p1.x, p1.y);
    }
  };

  const render = () => {
    if (!canvas.isConnected) return;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(180, rect.width);
    const h = Math.max(130, rect.height);
    const dpr = window.devicePixelRatio || 1;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const cs = getComputedStyle(document.documentElement);
    const gridColor = cs.getPropertyValue("--viz-grid").trim() || "rgba(15,23,42,0.07)";
    const mutedColor = cs.getPropertyValue("--muted").trim() || "#6b7280";
    const surfaceColor = cs.getPropertyValue("--surface").trim() || "#ffffff";

    const padL = kind === "pct" ? 42 : 66;
    const padR = 12;
    const padT = 12;
    const padB = 24;
    const plotW = Math.max(40, w - padL - padR);
    const plotH = Math.max(40, h - padT - padB);

    const ts = payload.ts || [];
    const n = ts.length;

    let peak = 0;
    for (const ln of lines) {
      const arr = payload.seriesMap[ln.key] || [];
      for (const v of arr) {
        if (typeof v === "number" && v > peak) peak = v;
      }
    }
    const maxY = fixedMax !== null ? fixedMax : niceAxisCeiling(peak, kind);

    // Horizontal grid & Y ticks
    ctx.font = "500 11px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    const steps = 4;
    for (let i = 0; i <= steps; i++) {
      const frac = i / steps;
      const y = padT + plotH - frac * plotH;
      ctx.strokeStyle = gridColor;
      ctx.lineWidth = 1;
      ctx.setLineDash(i === 0 ? [] : [3, 3]);
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + plotW, y);
      ctx.stroke();

      ctx.fillStyle = mutedColor;
      const val = maxY * frac;
      ctx.fillText(i === 0 ? "0" : formatAxisTick(val, kind), padL - 8, y);
    }
    ctx.setLineDash([]);

    if (n === 0) return;

    const tMin = ts[0];
    const tMax = ts[n - 1] > tMin ? ts[n - 1] : tMin + 1;
    const span = tMax - tMin;

    // X time labels
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    const xTicks = Math.min(5, Math.max(2, Math.floor(plotW / 105)));
    for (let i = 0; i < xTicks; i++) {
      const frac = xTicks === 1 ? 0.5 : i / (xTicks - 1);
      const x = padL + frac * plotW;
      const tVal = tMin + frac * span;
      ctx.fillStyle = mutedColor;
      ctx.fillText(formatClockTick(tVal, span), x, padT + plotH + 7);
    }

    const xOf = (idx) => (n === 1 ? padL + plotW / 2 : padL + ((ts[idx] - tMin) / span) * plotW);
    const yOf = (val) => {
      const clamped = Math.max(0, Math.min(maxY, Number(val) || 0));
      return padT + plotH - (clamped / (maxY || 1)) * plotH;
    };

    // First-paint reveal: sweep the series in from the left
    if (!revealStart) revealStart = prefersReducedMotion() ? -1 : performance.now();
    let reveal = 1;
    if (revealStart > 0) {
      const t = Math.min(1, (performance.now() - revealStart) / 900);
      reveal = 1 - Math.pow(1 - t, 3);
      if (t < 1) {
        cancelAnimationFrame(revealRaf);
        revealRaf = requestAnimationFrame(render);
      } else {
        revealStart = -1;
      }
    }
    ctx.save();
    ctx.beginPath();
    ctx.rect(0, 0, padL + plotW * reveal + 2, h);
    ctx.clip();

    const computedPts = {};
    for (const ln of lines) {
      const arr = payload.seriesMap[ln.key] || [];
      const color = ln.color.startsWith("var(")
        ? cs.getPropertyValue(ln.color.slice(4, -1)).trim() || "#635bff"
        : ln.color;
      ln._resolvedColor = color;
      const pts = [];
      for (let i = 0; i < n; i++) {
        pts.push({ x: xOf(i), y: yOf(arr[i] ?? 0), v: arr[i] ?? 0 });
      }
      computedPts[ln.key] = pts;

      if (ln.fill && pts.length > 1) {
        const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
        grad.addColorStop(0, ln.fillTop || "rgba(99, 91, 255, 0.24)");
        grad.addColorStop(1, "rgba(99, 91, 255, 0.0)");
        ctx.save();
        ctx.beginPath();
        drawSmoothPath(ctx, pts);
        ctx.lineTo(pts[pts.length - 1].x, padT + plotH);
        ctx.lineTo(pts[0].x, padT + plotH);
        ctx.closePath();
        ctx.fillStyle = grad;
        ctx.fill();
        ctx.restore();
      }

      ctx.save();
      ctx.beginPath();
      drawSmoothPath(ctx, pts);
      ctx.strokeStyle = color;
      ctx.lineWidth = ln.width || 2.2;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.stroke();
      ctx.restore();
    }
    ctx.restore();

    // Hover crosshair & tooltip
    if (hoverIdx >= 0 && hoverIdx < n) {
      const hx = xOf(hoverIdx);
      ctx.save();
      ctx.strokeStyle = mutedColor;
      ctx.globalAlpha = 0.4;
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      ctx.moveTo(hx, padT);
      ctx.lineTo(hx, padT + plotH);
      ctx.stroke();
      ctx.restore();

      for (const ln of lines) {
        const pt = computedPts[ln.key]?.[hoverIdx];
        if (!pt) continue;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 4.5, 0, Math.PI * 2);
        ctx.fillStyle = surfaceColor;
        ctx.fill();
        ctx.lineWidth = 2.4;
        ctx.strokeStyle = ln._resolvedColor;
        ctx.stroke();
      }

      if (tooltipEl) {
        const timeStr = new Date(ts[hoverIdx] * 1000).toLocaleTimeString("zh-CN", { hour12: false });
        tooltipEl.innerHTML = `
          <div class="mono muted" style="margin-bottom:4px;font-size:11px">${esc(timeStr)}</div>
          ${lines
            .map((ln) => {
              const v = payload.seriesMap[ln.key]?.[hoverIdx] ?? 0;
              return `<div class="row-between" style="gap:12px">
                <span class="legend-item"><span class="legend-dot" style="background:${ln._resolvedColor}"></span>${esc(ln.label)}</span>
                <strong class="mono tabular">${esc(formatAxisTick(v, kind))}</strong>
              </div>`;
            })
            .join("")}
        `;
        tooltipEl.classList.remove("hidden");
        const tw = tooltipEl.offsetWidth || 160;
        const leftPos = Math.max(padL, Math.min(w - tw - 8, hx + 12 > w - tw - 8 ? hx - tw - 12 : hx + 12));
        tooltipEl.style.left = `${leftPos}px`;
      }
    } else if (tooltipEl) {
      tooltipEl.classList.add("hidden");
    }
  };

  canvas.onmousemove = (e) => {
    const ts = payload.ts || [];
    if (!ts.length) return;
    const rect = canvas.getBoundingClientRect();
    const padL = kind === "pct" ? 42 : 66;
    const padR = 12;
    const plotW = Math.max(40, rect.width - padL - padR);
    const mx = e.clientX - rect.left;
    const frac = Math.max(0, Math.min(1, (mx - padL) / plotW));
    const targetT = ts[0] + frac * (ts[ts.length - 1] - ts[0]);
    let best = 0;
    let bestDiff = Infinity;
    for (let i = 0; i < ts.length; i++) {
      const d = Math.abs(ts[i] - targetT);
      if (d < bestDiff) {
        bestDiff = d;
        best = i;
      }
    }
    hoverIdx = best;
    render();
  };

  canvas.onmouseleave = () => {
    hoverIdx = -1;
    render();
  };

  const ro = new ResizeObserver(() => render());
  ro.observe(canvas);
  const onTheme = () => render();
  window.addEventListener("upanel-theme-change", onTheme);

  return {
    update(ts, seriesMap, newFixedMax = fixedMax) {
      payload = { ts, seriesMap };
      fixedMax = newFixedMax;
      if (hoverIdx >= ts.length) hoverIdx = -1;
      render();
    },
    destroy() {
      ro.disconnect();
      cancelAnimationFrame(revealRaf);
      window.removeEventListener("upanel-theme-change", onTheme);
    },
  };
}

async function viewTelemetry(main) {
  const data = await api(`/api/telemetry?window=${encodeURIComponent(state.telemetryWindow)}&max_points=180`);
  const host = data.host || {};
  const moreUrl = data.more_data_url || "/grafana/d/upanel-host/host-telemetry";

  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>机器数据看板</h2>
        <p class="page-sub" id="tm-host-sub"></p>
      </div>
      <div class="row">
        <div class="seg-tabs" id="tm-win-tabs">
          ${["5m", "15m", "1h", "6h", "24h"]
            .map(
              (w) =>
                `<button type="button" class="seg-btn ${state.telemetryWindow === w ? "active" : ""}" data-tm-win="${w}">${w}</button>`
            )
            .join("")}
        </div>
        <button type="button" class="btn btn-sm" id="tm-live-toggle">
          <span class="live-dot ${state.telemetryLive ? "" : "paused"}" id="tm-live-dot"></span>
          <span id="tm-live-txt">${state.telemetryLive ? "实时 3s" : "已暂停"}</span>
        </button>
        <a class="btn btn-sm btn-primary" id="tm-more-link" href="${esc(moreUrl)}" target="_blank" rel="noopener noreferrer">更多数据 ↗</a>
      </div>
    </div>

    <div class="card">
      <div class="row-between" style="margin-bottom:14px">
        <div>
          <h3 style="margin:0;font-size:17.5px">资源分配总览</h3>
          <div class="small muted" id="tm-source-label"></div>
        </div>
        <div class="row" id="tm-top-badges"></div>
      </div>
      <div class="hero-bento">
        <div class="donut-stage" id="tm-donut-box"></div>
        <div class="pill-cards-grid" id="tm-pill-cards"></div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="row-between">
          <div>
            <h3 style="margin:0">CPU 使用率</h3>
            <div class="legend-list" style="margin-top:4px">
              <span class="legend-item"><span class="legend-dot" style="background:var(--viz-violet)"></span>总使用率</span>
              <span class="legend-item"><span class="legend-dot" style="background:var(--viz-teal)"></span>用户态</span>
              <span class="legend-item"><span class="legend-dot" style="background:var(--viz-mint)"></span>内核态</span>
              <span class="legend-item"><span class="legend-dot" style="background:var(--viz-amber)"></span>I/O Wait</span>
            </div>
          </div>
          <div class="mono tabular" style="font-size:22px;font-weight:750" id="tm-cpu-now">-</div>
        </div>
        <div class="chart-stage">
          <canvas class="chart-canvas" id="tm-chart-cpu"></canvas>
          <div class="chart-tooltip hidden" id="tm-tip-cpu"></div>
        </div>
      </div>

      <div class="card">
        <div class="row-between">
          <div>
            <h3 style="margin:0">内存占用趋势</h3>
            <div class="legend-list" style="margin-top:4px">
              <span class="legend-item"><span class="legend-dot" style="background:var(--viz-violet)"></span>活跃应用占用</span>
              <span class="legend-item"><span class="legend-dot" style="background:var(--viz-teal)"></span>可回收页面缓存</span>
            </div>
          </div>
          <div class="mono tabular" style="font-size:22px;font-weight:750" id="tm-mem-now">-</div>
        </div>
        <div class="chart-stage">
          <canvas class="chart-canvas" id="tm-chart-mem"></canvas>
          <div class="chart-tooltip hidden" id="tm-tip-mem"></div>
        </div>
      </div>
    </div>

    <div class="bento-asym">
      <div class="card">
        <div class="row-between">
          <div>
            <h3 style="margin:0">网络实时吞吐</h3>
            <div class="legend-list" style="margin-top:4px">
              <span class="legend-item"><span class="legend-dot" style="background:var(--viz-teal)"></span>接收 Inbound (RX)</span>
              <span class="legend-item"><span class="legend-dot" style="background:var(--viz-violet)"></span>发送 Outbound (TX)</span>
            </div>
          </div>
          <div class="row" style="gap:14px">
            <div style="text-align:right">
              <div class="small muted">↓ 接收</div>
              <div class="mono tabular" style="font-weight:700;color:var(--viz-teal)" id="tm-rx-now">-</div>
            </div>
            <div style="text-align:right">
              <div class="small muted">↑ 发送</div>
              <div class="mono tabular" style="font-weight:700;color:var(--viz-violet)" id="tm-tx-now">-</div>
            </div>
          </div>
        </div>
        <div class="chart-stage tall">
          <canvas class="chart-canvas" id="tm-chart-net"></canvas>
          <div class="chart-tooltip hidden" id="tm-tip-net"></div>
        </div>
      </div>

      <div class="card card-tight">
        <div class="card-tinted-head">
          <div class="small muted">网络接口与系统负载</div>
          <div class="mono tabular" style="font-size:20px;font-weight:750;margin-top:2px" id="tm-net-total">-</div>
          <div class="small muted" id="tm-net-pps">-</div>
        </div>
        <div id="tm-nics-list"></div>
        <div style="padding:14px 18px">
          <div class="tile-grid-2" id="tm-sys-tiles"></div>
          <a class="card-cta-bar" href="${esc(moreUrl)}" target="_blank" rel="noopener noreferrer">
            更多数据（打开本机 Grafana 详细监控） ↗
          </a>
        </div>
      </div>
    </div>
  `;

  const cpuChart = createTelemetryChart(
    document.getElementById("tm-chart-cpu"),
    document.getElementById("tm-tip-cpu"),
    {
      kind: "pct",
      lines: [
        { key: "cpu_total", label: "总计", color: "var(--viz-violet)", fill: true, fillTop: "rgba(99, 91, 255, 0.22)", width: 2.3 },
        { key: "cpu_user", label: "用户态", color: "var(--viz-teal)", width: 1.7 },
        { key: "cpu_system", label: "内核态", color: "var(--viz-mint)", width: 1.7 },
        { key: "cpu_iowait", label: "I/O Wait", color: "var(--viz-amber)", width: 1.5 },
      ],
    }
  );

  const memChart = createTelemetryChart(
    document.getElementById("tm-chart-mem"),
    document.getElementById("tm-tip-mem"),
    {
      kind: "bytes",
      lines: [
        { key: "mem_used", label: "活跃占用", color: "var(--viz-violet)", fill: true, fillTop: "rgba(99, 91, 255, 0.22)", width: 2.3 },
        { key: "mem_cache", label: "页面缓存", color: "var(--viz-teal)", fill: true, fillTop: "rgba(98, 182, 203, 0.16)", width: 1.9 },
      ],
    }
  );

  const netChart = createTelemetryChart(
    document.getElementById("tm-chart-net"),
    document.getElementById("tm-tip-net"),
    {
      kind: "bps",
      lines: [
        { key: "net_rx_bps", label: "接收 RX", color: "var(--viz-teal)", fill: true, fillTop: "rgba(98, 182, 203, 0.24)", width: 2.3 },
        { key: "net_tx_bps", label: "发送 TX", color: "var(--viz-violet)", fill: true, fillTop: "rgba(99, 91, 255, 0.18)", width: 2.1 },
      ],
    }
  );

  const applySnapshot = (snap) => {
    if (!document.getElementById("tm-chart-cpu")) return;
    const h = snap.host || host;
    const cur = snap.current || {};
    const cpu = cur.cpu || { total: 0, user: 0, system: 0, iowait: 0, idle: 100, cores: [] };
    const mem = cur.memory || { total: 1, used: 0, available: 0, reclaimable: 0, unused: 0, pct: 0 };
    const swp = cur.swap || { total: 0, used: 0, pct: 0 };
    const net = cur.network || { rx_bps: 0, tx_bps: 0, rx_pps: 0, tx_pps: 0, rx_total: 0, tx_total: 0 };
    const ld = cur.load || { load_1: 0, load_5: 0, load_15: 0, procs_running: 0, procs_total: 0 };
    const disks = cur.disks || {};
    const primaryDisk = disks.data || disks.root || { path: "/", total: 0, used: 0, free: 0, pct: 0 };
    const rootDisk = disks.root || primaryDisk;

    document.getElementById("tm-host-sub").textContent = `${h.cpu_model || "Linux"} · ${h.cpu_cores || "-"} 核 (${h.arch || "-"}) · 内核 ${h.kernel || "-"} · 已运行 ${fmtDuration(cur.uptime_sec)}`;
    document.getElementById("tm-source-label").textContent =
      snap.source === "grafana_api"
        ? `数据源：本机 Grafana / Prometheus 时序库 · 窗口 ${snap.window}`
        : `数据源：本机实时环形采样缓存 · 窗口 ${snap.window}`;

    document.getElementById("tm-top-badges").innerHTML = `
      <span class="badge mono">Load ${ld.load_1} / ${ld.load_5} / ${ld.load_15}</span>
      <span class="badge badge-success badge-dot">${esc(h.hostname || "host")}</span>
    `;

    document.getElementById("tm-donut-box").innerHTML = `
      ${renderDonutSvg(
        [
          { value: mem.used, color: "var(--viz-violet)" },
          { value: mem.reclaimable, color: "var(--viz-teal)" },
          { value: mem.unused, color: "var(--viz-mint)" },
        ],
        `${mem.pct.toFixed(1)}%`,
        "已用内存"
      )}
      <div class="donut-hero-meta">
        <div class="donut-hero-num">${esc(fmtBytes(mem.available))}</div>
        <div class="small" style="font-weight:600;color:var(--text-secondary)">可用内存 (Available)</div>
        <div class="small muted">总容量 ${esc(fmtBytes(mem.total))}</div>
        <div class="legend-list">
          <span class="legend-item"><span class="legend-dot" style="background:var(--viz-violet)"></span>应用 ${esc(fmtBytes(mem.used))}</span>
          <span class="legend-item"><span class="legend-dot" style="background:var(--viz-teal)"></span>缓存 ${esc(fmtBytes(mem.reclaimable))}</span>
          <span class="legend-item"><span class="legend-dot" style="background:var(--viz-mint)"></span>空闲 ${esc(fmtBytes(mem.unused))}</span>
        </div>
      </div>
    `;

    const coresHtml =
      cpu.cores && cpu.cores.length > 0
        ? `<div class="core-bars" title="各核心实时使用率">
            ${cpu.cores
              .map(
                (c, idx) =>
                  `<div class="core-bar-track" title="CPU ${idx}: ${c.toFixed(1)}%"><div class="core-bar-fill" style="height:${Math.max(8, Math.min(100, c))}%"></div></div>`
              )
              .join("")}
           </div>`
        : "";

    document.getElementById("tm-pill-cards").innerHTML = `
      <div class="pill-subcard">
        <div class="pill-subcard-title"><span>CPU 算力</span><span class="mono muted">${h.cpu_cores || "-"} Cores</span></div>
        <div class="pill-subcard-val">${(100 - cpu.total).toFixed(1)}% 空闲可用</div>
        <div class="thick-track"><div class="thick-fill violet" style="width:${Math.max(3, Math.min(100, cpu.total))}%"></div></div>
        ${coresHtml}
        <div class="pill-subcard-foot">当前占用 ${cpu.total.toFixed(1)}% · User ${cpu.user.toFixed(1)}%</div>
      </div>
      <div class="pill-subcard">
        <div class="pill-subcard-title"><span>${disks.data ? "数据盘容量" : "系统盘容量"}</span><span class="mono muted">${esc(primaryDisk.path)}</span></div>
        <div class="pill-subcard-val">${esc(fmtBytes(primaryDisk.free))} 剩余</div>
        <div class="thick-track"><div class="thick-fill" style="width:${Math.max(3, Math.min(100, primaryDisk.pct || 0))}%"></div></div>
        <div class="pill-subcard-foot">已用 ${esc(fmtBytes(primaryDisk.used))} / ${esc(fmtBytes(primaryDisk.total))} (${primaryDisk.pct || 0}%)</div>
      </div>
    `;

    document.getElementById("tm-cpu-now").textContent = `${cpu.total.toFixed(1)}%`;
    document.getElementById("tm-mem-now").textContent = `${fmtBytes(mem.used)} (${mem.pct.toFixed(1)}%)`;
    document.getElementById("tm-rx-now").textContent = fmtRate(net.rx_bps);
    document.getElementById("tm-tx-now").textContent = fmtRate(net.tx_bps);
    document.getElementById("tm-net-total").textContent = `↓ ${fmtBytes(net.rx_total)} · ↑ ${fmtBytes(net.tx_total)}`;
    document.getElementById("tm-net-pps").textContent = `包速率：↓ ${Math.round(net.rx_pps)} pkt/s · ↑ ${Math.round(net.tx_pps)} pkt/s`;

    const physNics = (cur.interfaces || []).filter((x) => !x.virtual).slice(0, 4);
    const nicsToShow = physNics.length > 0 ? physNics : (cur.interfaces || []).slice(0, 3);
    document.getElementById("tm-nics-list").innerHTML = nicsToShow
      .map(
        (nic) => `
        <div class="nic-row">
          <div>
            <div class="row" style="gap:6px">
              <span class="mono" style="font-weight:700">${esc(nic.name)}</span>
              <span class="badge ${nic.virtual ? "" : "badge-info"}">${nic.virtual ? "虚拟" : "物理网卡"}</span>
            </div>
            <div class="small muted">累计 ↓ ${esc(fmtBytes(nic.rx_bytes))} / ↑ ${esc(fmtBytes(nic.tx_bytes))}</div>
          </div>
          <div style="text-align:right" class="mono small tabular">
            <div style="color:var(--viz-teal);font-weight:600">↓ ${esc(fmtRate(nic.rx_bps))}</div>
            <div style="color:var(--viz-violet)">↑ ${esc(fmtRate(nic.tx_bps))}</div>
          </div>
        </div>`
      )
      .join("");

    document.getElementById("tm-sys-tiles").innerHTML = `
      <div class="mini-tile">
        <div class="row-between"><span class="tile-icon indigo">L</span><span class="small muted">1m / 5m / 15m</span></div>
        <div class="mono tabular" style="font-weight:700">${ld.load_1} · ${ld.load_5} · ${ld.load_15}</div>
      </div>
      <div class="mini-tile">
        <div class="row-between"><span class="tile-icon mint">P</span><span class="small muted">运行 / 总进程</span></div>
        <div class="mono tabular" style="font-weight:700">${ld.procs_running} / ${ld.procs_total}</div>
      </div>
      <div class="mini-tile">
        <div class="row-between"><span class="tile-icon teal">R</span><span class="small muted">根分区 /</span></div>
        <div class="mono tabular" style="font-weight:700">${esc(fmtBytes(rootDisk.free))} 可用</div>
      </div>
      <div class="mini-tile">
        <div class="row-between"><span class="tile-icon violet">S</span><span class="small muted">Swap 交换区</span></div>
        <div class="mono tabular" style="font-weight:700">${swp.total > 0 ? `${swp.pct.toFixed(0)}% 已用` : "未启用"}</div>
      </div>
    `;

    const ser = snap.series || {};
    cpuChart.update(ser.ts || [], ser);
    memChart.update(ser.ts || [], ser, mem.total > 0 ? mem.total : null);
    netChart.update(ser.ts || [], ser);
  };

  applySnapshot(data);

  const refreshLive = async () => {
    if (document.hidden || state.section !== "telemetry") return;
    try {
      const next = await api(`/api/telemetry?window=${encodeURIComponent(state.telemetryWindow)}&max_points=180`);
      applySnapshot(next);
    } catch {}
  };

  const syncPoller = () => {
    stopTelemetryPoller();
    if (state.telemetryLive) {
      state.telemetryTimer = setInterval(refreshLive, 3000);
    }
  };
  syncPoller();

  main.querySelectorAll("[data-tm-win]").forEach((btn) => {
    btn.onclick = async () => {
      state.telemetryWindow = btn.dataset.tmWin;
      main.querySelectorAll("[data-tm-win]").forEach((x) => x.classList.toggle("active", x === btn));
      await refreshLive();
    };
  });

  document.getElementById("tm-live-toggle").onclick = () => {
    state.telemetryLive = !state.telemetryLive;
    document.getElementById("tm-live-dot").classList.toggle("paused", !state.telemetryLive);
    document.getElementById("tm-live-txt").textContent = state.telemetryLive ? "实时 3s" : "已暂停";
    syncPoller();
  };
}

/* 2. SSH Keys */
async function viewSshKeys(main) {
  const { keys } = await api(`/api/users/${targetSlug()}/ssh-keys`);
  const admin = isAdmin();
  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>SSH 密钥</h2>
        <p class="page-sub">管理用于登录 <span class="mono">${esc(state.targetProfile.username)}@${esc(state.sshHost)}</span> 的公钥</p>
      </div>
      <div class="row">
        <button class="btn" id="btn-ssh-cfg">客户端配置</button>
        <button class="btn" id="btn-gen-key">+ 生成密钥对</button>
        <button class="btn btn-primary" id="btn-add-key">+ 添加公钥</button>
      </div>
    </div>
    <div class="card card-tight">
      ${
        keys.length === 0
          ? `<div class="empty-state">
               <div class="empty-state-title">暂未添加 SSH 公钥</div>
               <div class="small">添加现有公钥，或直接生成新密钥对与本地连接配置。</div>
             </div>`
          : `<div class="table-wrap">
               <table>
                 <thead><tr><th>名称</th><th>类型</th><th>指纹</th><th>添加时间</th><th>操作</th></tr></thead>
                 <tbody>
                   ${keys
                     .map(
                       (k) => `
                     <tr>
                       <td>
                         <div class="row" style="gap:6px">
                           <span style="font-weight:600">${esc(k.title)}</span>
                           ${k.locked_by_admin ? `<span class="badge badge-warning">锁定</span>` : ""}
                         </div>
                       </td>
                       <td class="mono small">${esc(k.key_type)}</td>
                       <td class="mono small muted">${esc(k.fingerprint)}</td>
                       <td class="small muted">${esc(fmtTime(k.created_at))}</td>
                       <td>
                         <div class="row">
                           ${
                             admin
                               ? `<button class="btn btn-sm" data-lock-key="${k.id}" data-locked="${k.locked_by_admin ? 1 : 0}">${k.locked_by_admin ? "解锁" : "锁定"}</button>`
                               : ""
                           }
                           <button class="btn btn-sm btn-danger-outline" data-del-key="${k.id}" data-key-title="${esc(k.title)}" ${k.locked_by_admin && !admin ? "disabled" : ""}>删除</button>
                         </div>
                       </td>
                     </tr>`
                     )
                     .join("")}
                 </tbody>
               </table>
             </div>`
      }
    </div>
  `;

  document.getElementById("btn-ssh-cfg").onclick = () =>
    openSshConfigModal({ username: state.targetProfile.username });

  document.getElementById("btn-gen-key").onclick = () => {
    const uname = state.targetProfile.username;
    openModal(
      "生成 SSH 密钥对",
      `
        <form id="gen-key-form">
          <p class="small muted" style="margin-top:0">生成后公钥立即同步生效，下一步可下载私钥或复制一键配置命令。</p>
          <div class="grid-2">
            <div class="field"><label>名称（可选）</label><input id="gkf-title" type="text" placeholder="MacBook" /></div>
            <div class="field">
              <label>算法</label>
              <select id="gkf-type">
                <option value="ed25519" selected>Ed25519（推荐）</option>
                <option value="rsa">RSA 4096</option>
                <option value="ecdsa">ECDSA (P-256)</option>
              </select>
            </div>
          </div>
          <div class="grid-2">
            <div class="field"><label>Host 别名</label><input id="gkf-alias" type="text" value="upanel-${esc(uname)}" pattern="[A-Za-z0-9._-]{1,64}" required /></div>
            <div class="field"><label>私钥口令（可选）</label><input id="gkf-pass" type="password" autocomplete="new-password" placeholder="留空为无口令" /></div>
          </div>
          ${
            admin
              ? `<div class="field"><label class="inline-check"><input type="checkbox" id="gkf-lock" /> 锁定密钥（禁止用户自行删除）</label></div>`
              : ""
          }
          <div class="row" style="justify-content:flex-end">
            <button type="button" class="btn" id="gkf-cancel">取消</button>
            <button type="submit" class="btn btn-primary" id="gkf-submit">生成密钥对</button>
          </div>
        </form>
      `,
      {
        onMount: () => {
          document.getElementById("gkf-cancel").onclick = closeModal;
          document.getElementById("gen-key-form").onsubmit = async (e) => {
            e.preventDefault();
            const btn = document.getElementById("gkf-submit");
            btn.disabled = true;
            btn.textContent = "生成中…";
            try {
              const res = await api(`/api/users/${targetSlug()}/ssh-keys/generate`, {
                method: "POST",
                body: {
                  title: document.getElementById("gkf-title").value.trim(),
                  key_type: document.getElementById("gkf-type").value,
                  host_alias: document.getElementById("gkf-alias").value.trim(),
                  passphrase: document.getElementById("gkf-pass").value,
                  locked_by_admin: Boolean(document.getElementById("gkf-lock")?.checked),
                },
              });
              toast("密钥对已生成");
              await viewSshKeys(main);
              openGeneratedKeyResultModal(res, uname);
            } catch (err) {
              btn.disabled = false;
              btn.textContent = "生成密钥对";
              toast(err.message, "err");
            }
          };
        },
      }
    );
  };

  document.getElementById("btn-add-key").onclick = () => {
    openModal(
      "添加 SSH 公钥",
      `
        <form id="add-key-form">
          <div class="field"><label>名称</label><input id="ak-title" type="text" placeholder="My Laptop" /></div>
          <div class="field">
            <label>公钥内容</label>
            <textarea id="ak-pub" rows="4" class="mono" required placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA..."></textarea>
          </div>
          ${
            admin
              ? `<div class="field"><label class="inline-check"><input type="checkbox" id="ak-lock" /> 锁定密钥（禁止用户自行删除）</label></div>`
              : ""
          }
          <div class="row" style="justify-content:flex-end">
            <button type="button" class="btn" id="ak-cancel">取消</button>
            <button type="submit" class="btn btn-primary">保存</button>
          </div>
        </form>
      `,
      {
        onMount: () => {
          document.getElementById("ak-cancel").onclick = closeModal;
          document.getElementById("add-key-form").onsubmit = async (e) => {
            e.preventDefault();
            try {
              await api(`/api/users/${targetSlug()}/ssh-keys`, {
                method: "POST",
                body: {
                  title: document.getElementById("ak-title").value,
                  public_key: document.getElementById("ak-pub").value.trim(),
                  locked_by_admin: Boolean(document.getElementById("ak-lock")?.checked),
                },
              });
              toast("公钥已添加");
              closeModal();
              await viewSshKeys(main);
            } catch (err) {
              toast(err.message, "err");
            }
          };
        },
      }
    );
  };

  main.querySelectorAll("[data-del-key]").forEach((btn) => {
    btn.onclick = async () => {
      const { confirmed } = await confirmModal({
        title: "删除 SSH 公钥",
        message: `确认移除密钥「${btn.dataset.keyTitle}」？`,
        confirmText: "删除",
        danger: true,
      });
      if (!confirmed) return;
      try {
        await api(`/api/users/${targetSlug()}/ssh-keys/${btn.dataset.delKey}`, { method: "DELETE" });
        toast("已删除公钥");
        await viewSshKeys(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  main.querySelectorAll("[data-lock-key]").forEach((btn) => {
    btn.onclick = async () => {
      const next = btn.dataset.locked !== "1";
      try {
        await api(`/api/users/${targetSlug()}/ssh-keys/${btn.dataset.lockKey}`, {
          method: "PATCH",
          body: { locked_by_admin: next },
        });
        toast(next ? "已锁定密钥" : "已解锁密钥");
        await viewSshKeys(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });
}

/* 3. Reverse Proxy Routes */
const SSO_MODE_LABELS = {
  owner_or_admin: "仅所有者与管理员",
  all_users: "所有活跃用户",
  admin_only: "仅管理员",
  allowlist: "白名单成员",
};

function renderRouteSsoCell(r) {
  if (!r.sso_enabled) {
    return `<span class="small muted">未开启</span>`;
  }
  const modeLabel = SSO_MODE_LABELS[r.sso_mode] || SSO_MODE_LABELS.owner_or_admin;
  const extra =
    r.sso_mode === "allowlist" && Array.isArray(r.sso_allowed_users) && r.sso_allowed_users.length
      ? ` (${r.sso_allowed_users.length})`
      : "";
  const sessNote =
    r.sso_active_sessions > 0
      ? `<span class="small muted"> · ${esc(r.sso_active_sessions)} 会话</span>`
      : "";
  return `
    <div class="sso-cell">
      <span class="badge badge-info sso-badge-on">SSO 已开启</span>
      <div class="small muted" style="margin-top:3px">${esc(modeLabel + extra)}${sessNote}</div>
    </div>
  `;
}

function openRouteSsoModal(route, onSaved) {
  const proto = route.cert_status === "inherited" || route.cert_status === "issued" ? "https" : "http";
  const logoutUrl = `${proto}://${route.fqdn}/_upanel_sso/logout`;
  const meUrl = `${proto}://${route.fqdn}/_upanel_sso/me`;
  const allowedText = (route.sso_allowed_users || []).join(", ");
  const bypassText = (route.sso_bypass_paths || []).join("\n");

  openModal(
    `SSO 认证配置 — ${route.fqdn}`,
    `
      <form id="sso-route-form">
        <div class="sso-toggle-card">
          <label class="inline-check sso-toggle-label">
            <input type="checkbox" id="sso-m-enabled" ${route.sso_enabled ? "checked" : ""} />
            <div>
              <div style="font-weight:600">启用 SSO 统一认证模块（自动注入登录界面）</div>
              <div class="small muted" style="margin-top:2px">开启后访问该域名将自动校验 Upanel SSO 身份；未登录时自动注入登录界面，已登录用户跨域名免密直通。</div>
            </div>
          </label>
        </div>

        <div id="sso-m-fields" class="${route.sso_enabled ? "" : "sso-fields-disabled"}">
          <div class="field">
            <label for="sso-m-mode">访问控制策略</label>
            <select id="sso-m-mode">
              <option value="owner_or_admin" ${route.sso_mode === "owner_or_admin" ? "selected" : ""}>仅路由所有者与管理员（推荐）</option>
              <option value="all_users" ${route.sso_mode === "all_users" ? "selected" : ""}>所有 Upanel 活跃用户</option>
              <option value="admin_only" ${route.sso_mode === "admin_only" ? "selected" : ""}>仅管理员</option>
              <option value="allowlist" ${route.sso_mode === "allowlist" ? "selected" : ""}>指定白名单用户（含所有者与管理员）</option>
            </select>
          </div>

          <div class="field ${route.sso_mode === "allowlist" ? "" : "hidden"}" id="sso-m-users-wrap">
            <label for="sso-m-users">白名单用户名（逗号或空格分隔）</label>
            <input id="sso-m-users" type="text" value="${esc(allowedText)}" placeholder="alice, bob" />
          </div>

          <div class="field">
            <label for="sso-m-bypass">免认证放行路径前缀（可选，每行一条或逗号分隔）</label>
            <textarea id="sso-m-bypass" rows="2" placeholder="/health&#10;/api/webhook">${esc(bypassText)}</textarea>
            <div class="small muted" style="margin-top:4px">匹配的请求将跳过登录验证且自动剥离身份请求头，适用于健康检查与 Webhook 回调。</div>
          </div>
        </div>

        <div class="sso-info-card">
          <div class="sso-info-head">
            <span>注入端点与上游透传请求头</span>
            <span class="small muted">当前活跃会话：<strong id="sso-m-sess-cnt">${esc(route.sso_active_sessions || 0)}</strong></span>
          </div>
          <div class="sso-info-row">
            <span class="small muted">站点登出</span>
            <code class="sso-info-code">${esc(logoutUrl)}</code>
            <button type="button" class="btn btn-sm" data-copy-sso="${esc(logoutUrl)}">复制</button>
          </div>
          <div class="sso-info-row">
            <span class="small muted">身份接口</span>
            <code class="sso-info-code">${esc(meUrl)}</code>
            <button type="button" class="btn btn-sm" data-copy-sso="${esc(meUrl)}">复制</button>
          </div>
          <div class="small muted" style="margin-top:8px">
            透传请求头：<span class="mono">X-Upanel-User</span> · <span class="mono">X-Upanel-Role</span> · <span class="mono">X-Upanel-Email</span> · <span class="mono">X-Forwarded-User</span> · <span class="mono">Remote-User</span>
          </div>
        </div>

        <div class="row" style="justify-content:space-between;margin-top:16px">
          <button type="button" class="btn btn-sm btn-danger-outline" id="sso-m-revoke" ${route.sso_enabled ? "" : "disabled"}>注销该路由全部会话</button>
          <div class="row">
            <button type="button" class="btn" id="sso-m-cancel">取消</button>
            <button type="submit" class="btn btn-primary" id="sso-m-save">保存并生效</button>
          </div>
        </div>
      </form>
    `,
    {
      onMount: (body) => {
        const enabledEl = document.getElementById("sso-m-enabled");
        const fieldsEl = document.getElementById("sso-m-fields");
        const modeEl = document.getElementById("sso-m-mode");
        const usersWrap = document.getElementById("sso-m-users-wrap");
        const revokeBtn = document.getElementById("sso-m-revoke");

        const syncState = () => {
          const on = enabledEl.checked;
          fieldsEl.classList.toggle("sso-fields-disabled", !on);
          usersWrap.classList.toggle("hidden", modeEl.value !== "allowlist");
          revokeBtn.disabled = !on;
        };
        enabledEl.onchange = syncState;
        modeEl.onchange = syncState;

        body.querySelectorAll("[data-copy-sso]").forEach((btn) => {
          btn.onclick = () => copyText(btn.dataset.copySso);
        });

        revokeBtn.onclick = async () => {
          revokeBtn.disabled = true;
          try {
            const res = await api(`/api/users/${targetSlug()}/routes/${route.id}/sso/revoke`, {
              method: "POST",
            });
            document.getElementById("sso-m-sess-cnt").textContent = "0";
            toast(`已注销 ${res.revoked} 个站点 SSO 会话`);
            if (onSaved) await onSaved();
          } catch (err) {
            toast(err.message, "err");
          } finally {
            revokeBtn.disabled = !enabledEl.checked;
          }
        };

        document.getElementById("sso-m-cancel").onclick = closeModal;
        document.getElementById("sso-route-form").onsubmit = async (e) => {
          e.preventDefault();
          const saveBtn = document.getElementById("sso-m-save");
          saveBtn.disabled = true;
          saveBtn.textContent = "应用中…";
          try {
            const bodyPayload = {
              sso_enabled: enabledEl.checked,
              sso_mode: modeEl.value,
              sso_allowed_users: document.getElementById("sso-m-users").value.trim(),
              sso_bypass_paths: document.getElementById("sso-m-bypass").value.trim(),
            };
            const res = await api(`/api/users/${targetSlug()}/routes/${route.id}`, {
              method: "PATCH",
              body: bodyPayload,
            });
            toast(
              res.route.sso_enabled
                ? `已为 ${res.route.fqdn} 开启 SSO 认证并注入登录门禁`
                : `已关闭 ${res.route.fqdn} 的 SSO 认证`
            );
            closeModal();
            if (onSaved) await onSaved(res.route);
          } catch (err) {
            toast(err.message, "err");
            saveBtn.disabled = false;
            saveBtn.textContent = "保存并生效";
          }
        };
      },
    }
  );
}

async function openCreateRouteModal({ prefillPort = null, onCreated } = {}) {
  const u = state.targetProfile;
  const { domains } = await api("/api/domains");
  let kind = domains.length > 0 ? "subdomain" : "custom";
  const defaultPort = prefillPort || u.port_start || 20000;

  openModal(
    "新建反向代理路由",
    `
      <div class="tabs">
        <button type="button" class="tab-btn ${kind === "subdomain" ? "active" : ""}" data-rk="subdomain">平台子域名</button>
        <button type="button" class="tab-btn ${kind === "custom" ? "active" : ""}" data-rk="custom">自定义域名</button>
      </div>
      <form id="route-form">
        <div id="rk-sub-fields" class="${kind === "subdomain" ? "" : "hidden"}">
          <div class="grid-2">
            <div class="field"><label>子域名前缀</label><input id="rf-label" type="text" placeholder="app" /></div>
            <div class="field">
              <label>基础域名</label>
              <select id="rf-bd">
                ${domains.map((d) => `<option value="${d.id}">.${esc(d.domain)}</option>`).join("")}
              </select>
            </div>
          </div>
        </div>
        <div id="rk-custom-fields" class="${kind === "custom" ? "" : "hidden"}">
          <div class="field">
            <label>完整域名（请先将 DNS A 记录指向本机）</label>
            <input id="rf-custom" type="text" placeholder="app.yourdomain.com" />
          </div>
        </div>
        <div class="grid-2">
          <div class="field">
            <label>本地上游端口 (${esc(u.port_start)}–${esc(u.port_end)})</label>
            <input id="rf-port" type="number" min="${esc(u.port_start)}" max="${esc(u.port_end)}" value="${esc(defaultPort)}" required />
          </div>
          <div class="field">
            <label>请求体上限</label>
            <input id="rf-body" type="text" value="100m" required />
          </div>
        </div>
        <div class="field"><label class="inline-check"><input type="checkbox" id="rf-ws" checked /> 支持 WebSocket</label></div>
        <div class="sso-toggle-card" style="margin-bottom:14px">
          <label class="inline-check sso-toggle-label">
            <input type="checkbox" id="rf-sso" />
            <div>
              <div style="font-weight:600">启用 SSO 统一认证（自动注入登录界面）</div>
              <div class="small muted" style="margin-top:2px">保护无内置登录的 Web 服务，未登录访客自动进入 Upanel SSO 登录页。</div>
            </div>
          </label>
          <div id="rf-sso-fields" class="hidden" style="margin-top:12px">
            <div class="field">
              <label for="rf-sso-mode">SSO 访问策略</label>
              <select id="rf-sso-mode">
                <option value="owner_or_admin" selected>仅路由所有者与管理员（推荐）</option>
                <option value="all_users">所有 Upanel 活跃用户</option>
                <option value="admin_only">仅管理员</option>
                <option value="allowlist">指定白名单用户（含所有者与管理员）</option>
              </select>
            </div>
            <div class="field hidden" id="rf-sso-users-wrap">
              <label for="rf-sso-users">白名单用户名（逗号分隔）</label>
              <input id="rf-sso-users" type="text" placeholder="alice, bob" />
            </div>
            <div class="field" style="margin-bottom:0">
              <label for="rf-sso-bypass">免认证放行路径（可选，逗号分隔）</label>
              <input id="rf-sso-bypass" type="text" placeholder="/health, /api/webhook" />
            </div>
          </div>
        </div>
        <div class="row" style="justify-content:flex-end">
          <button type="button" class="btn" id="rf-cancel">取消</button>
          <button type="submit" class="btn btn-primary">创建路由</button>
        </div>
      </form>
    `,
    {
      onMount: (body) => {
        body.querySelectorAll("[data-rk]").forEach((t) => {
          t.onclick = () => {
            kind = t.dataset.rk;
            body.querySelectorAll("[data-rk]").forEach((x) => x.classList.toggle("active", x === t));
            document.getElementById("rk-sub-fields").classList.toggle("hidden", kind !== "subdomain");
            document.getElementById("rk-custom-fields").classList.toggle("hidden", kind !== "custom");
          };
        });
        const ssoChk = document.getElementById("rf-sso");
        const ssoFields = document.getElementById("rf-sso-fields");
        const ssoMode = document.getElementById("rf-sso-mode");
        const ssoUsersWrap = document.getElementById("rf-sso-users-wrap");
        const syncSsoCreate = () => {
          ssoFields.classList.toggle("hidden", !ssoChk.checked);
          ssoUsersWrap.classList.toggle("hidden", ssoMode.value !== "allowlist");
        };
        ssoChk.onchange = syncSsoCreate;
        ssoMode.onchange = syncSsoCreate;

        document.getElementById("rf-cancel").onclick = closeModal;
        document.getElementById("route-form").onsubmit = async (e) => {
          e.preventDefault();
          try {
            const payload = {
              kind,
              target_port: Number(document.getElementById("rf-port").value),
              client_max_body: document.getElementById("rf-body").value.trim(),
              websocket: document.getElementById("rf-ws").checked,
              sso_enabled: ssoChk.checked,
              sso_mode: ssoMode.value,
              sso_allowed_users: document.getElementById("rf-sso-users").value.trim(),
              sso_bypass_paths: document.getElementById("rf-sso-bypass").value.trim(),
            };
            if (kind === "subdomain") {
              payload.base_domain_id = Number(document.getElementById("rf-bd").value);
              payload.subdomain_label = document.getElementById("rf-label").value.trim();
            } else {
              payload.custom_domain = document.getElementById("rf-custom").value.trim();
            }
            const res = await api(`/api/users/${targetSlug()}/routes`, { method: "POST", body: payload });
            toast(
              res.route.sso_enabled
                ? `路由 ${res.route.fqdn} 已生效（已启用 SSO 门禁）`
                : `路由 ${res.route.fqdn} 已生效`
            );
            closeModal();
            if (onCreated) await onCreated(res.route);
          } catch (err) {
            toast(err.message, "err");
          }
        };
      },
    }
  );
}

async function viewRoutes(main) {
  const u = state.targetProfile;
  const { routes } = await api(`/api/users/${targetSlug()}/routes`);
  const routeById = new Map(routes.map((r) => [String(r.id), r]));
  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>反向代理</h2>
        <p class="page-sub">可用本地端口 <span class="mono">${esc(u.port_start)} – ${esc(u.port_end)}</span> · 支持单路由 SSO 认证与自动登录页注入</p>
      </div>
      <button class="btn btn-primary" id="btn-add-route">+ 新建路由</button>
    </div>
    <div class="card card-tight">
      ${
        routes.length === 0
          ? `<div class="empty-state">
               <div class="empty-state-title">暂无反向代理路由</div>
               <div class="small">将运行在本地端口上的 Web 服务或容器绑定到 HTTPS 域名，并可一键开启 Upanel SSO 认证门禁。</div>
             </div>`
          : `<div class="table-wrap">
               <table>
                 <thead><tr><th>域名</th><th>类型</th><th>上游地址</th><th>证书</th><th>SSO 认证</th><th>状态</th><th>操作</th></tr></thead>
                 <tbody>
                   ${routes
                     .map(
                       (r) => `
                     <tr>
                       <td class="mono" style="font-weight:600">
                         <a href="${r.cert_status === "inherited" || r.cert_status === "issued" ? "https" : "http"}://${esc(r.fqdn)}" target="_blank" rel="noopener">${esc(r.fqdn)} ↗</a>
                       </td>
                       <td class="small muted">${r.kind === "subdomain" ? "平台子域" : "自定义域"}</td>
                       <td class="mono small">127.0.0.1:${esc(r.target_port)} ${r.websocket ? '<span class="badge">WS</span>' : ""}</td>
                       <td>${statusBadge(r.cert_status)}</td>
                       <td>${renderRouteSsoCell(r)}</td>
                       <td>${r.enabled ? statusBadge("active") : statusBadge("stopped")}</td>
                       <td>
                         <div class="row">
                           <button class="btn btn-sm ${r.sso_enabled ? "btn-sso-on" : ""}" data-sso-route="${r.id}">${r.sso_enabled ? "SSO 配置" : "开启 SSO"}</button>
                           ${
                             r.kind === "custom"
                               ? `<button class="btn btn-sm" data-cert-route="${r.id}">${r.cert_status === "issued" ? "续签证书" : "申请证书"}</button>`
                               : ""
                           }
                           <button class="btn btn-sm" data-toggle-route="${r.id}" data-en="${r.enabled ? 1 : 0}">${r.enabled ? "停用" : "启用"}</button>
                           <button class="btn btn-sm btn-danger-outline" data-del-route="${r.id}" data-fqdn="${esc(r.fqdn)}">删除</button>
                         </div>
                       </td>
                     </tr>`
                     )
                     .join("")}
                 </tbody>
               </table>
             </div>`
      }
    </div>
  `;

  document.getElementById("btn-add-route").onclick = () =>
    openCreateRouteModal({ onCreated: () => viewRoutes(main) });

  main.querySelectorAll("[data-sso-route]").forEach((btn) => {
    btn.onclick = () => {
      const route = routeById.get(String(btn.dataset.ssoRoute));
      if (!route) return;
      openRouteSsoModal(route, () => viewRoutes(main));
    };
  });

  main.querySelectorAll("[data-toggle-route]").forEach((btn) => {
    btn.onclick = async () => {
      const next = btn.dataset.en !== "1";
      try {
        await api(`/api/users/${targetSlug()}/routes/${btn.dataset.toggleRoute}`, {
          method: "PATCH",
          body: { enabled: next },
        });
        toast(next ? "路由已启用" : "路由已停用");
        await viewRoutes(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  main.querySelectorAll("[data-del-route]").forEach((btn) => {
    btn.onclick = async () => {
      const { confirmed } = await confirmModal({
        title: "删除反向代理路由",
        message: `确认删除域名路由 ${btn.dataset.fqdn}？`,
        confirmText: "删除",
        danger: true,
      });
      if (!confirmed) return;
      try {
        await api(`/api/users/${targetSlug()}/routes/${btn.dataset.delRoute}`, { method: "DELETE" });
        toast("路由已删除");
        await viewRoutes(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  main.querySelectorAll("[data-cert-route]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const res = await api(`/api/users/${targetSlug()}/routes/${btn.dataset.certRoute}/issue-cert`, {
          method: "POST",
        });
        openJobModal(res.job_id, "申请 HTTPS 证书", () => viewRoutes(main));
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });
}

/* 4. Docker Management (Service + Containers + Images + Networks) */
async function viewDocker(main) {
  const u = state.targetProfile;
  const info = await api(`/api/users/${targetSlug()}/docker`);
  const isReady = info.status === "ready";

  let containers = [];
  let images = [];
  let networks = [];
  let loadError = "";

  if (isReady) {
    try {
      const [cRes, iRes, nRes] = await Promise.all([
        api(`/api/users/${targetSlug()}/docker/containers`),
        api(`/api/users/${targetSlug()}/docker/images`),
        api(`/api/users/${targetSlug()}/docker/networks`),
      ]);
      containers = cRes.containers || [];
      images = iRes.images || [];
      networks = nRes.networks || [];
    } catch (err) {
      loadError = err.message;
    }
  }

  const runningCount = containers.filter((c) => c.state === "running").length;
  const q = state.dockerQuery.trim().toLowerCase();

  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>Docker 容器 ${statusBadge(info.status)}</h2>
        <p class="page-sub">
          ${info.socket_path ? `<span class="mono">${esc(info.socket_path)}</span>` : "独立用户态容器引擎"}
          ${u.port_start ? ` · 可映射端口 <span class="mono">${esc(u.port_start)}–${esc(u.port_end)}</span>` : ""}
        </p>
      </div>
      <div class="row">
        <button class="btn btn-sm" id="dk-cli-btn">CLI 环境</button>
        ${
          !info.installed
            ? `<button class="btn btn-sm btn-primary" id="dk-init">初始化 Docker</button>`
            : `
              ${!isReady ? `<button class="btn btn-sm btn-primary" id="dk-start">启动服务</button>` : `<button class="btn btn-sm" id="dk-restart">重启服务</button><button class="btn btn-sm" id="dk-stop">停止服务</button>`}
              <button class="btn btn-sm btn-ghost" id="dk-init">重装配置</button>
            `
        }
      </div>
    </div>

    ${
      !isReady
        ? `<div class="card">
             <div class="empty-state">
               <div class="empty-state-title">${info.installed ? "Docker 服务当前未运行" : "尚未初始化 Docker 服务"}</div>
               <div class="small">${info.installed ? "启动服务后即可在线管理容器、镜像与虚拟网络。" : "一键配置独立的用户态 Docker 守护进程与开机驻留。"}</div>
               <div style="margin-top:8px">
                 <button class="btn btn-primary" id="dk-cta-main">${info.installed ? "启动 Docker 服务" : "一键初始化 Docker"}</button>
               </div>
               ${info.error ? `<div class="small" style="color:var(--danger);margin-top:6px">${esc(info.error)}</div>` : ""}
             </div>
           </div>`
        : loadError
          ? `<div class="card"><h3 style="color:var(--danger)">读取 Docker 资源失败</h3><p class="muted small" style="margin:0">${esc(loadError)}</p></div>`
          : `
            <div class="grid-4">
              <div class="stat-card"><div class="stat-label">运行中 / 总容器</div><div class="stat-value">${runningCount} <span class="muted" style="font-weight:500">/ ${containers.length}</span></div></div>
              <div class="stat-card"><div class="stat-label">本地镜像</div><div class="stat-value">${images.length}</div></div>
              <div class="stat-card"><div class="stat-label">虚拟网络</div><div class="stat-value">${networks.length}</div></div>
              <div class="stat-card"><div class="stat-label">后台驻留 (Linger)</div><div class="stat-value">${info.linger ? '<span class="badge badge-success">已开启</span>' : '<span class="badge">未开启</span>'}</div></div>
            </div>

            <div class="toolbar">
              <div class="seg-tabs">
                <button class="seg-btn ${state.dockerTab === "containers" ? "active" : ""}" data-dtab="containers">
                  容器 <span class="seg-count">${containers.length}</span>
                </button>
                <button class="seg-btn ${state.dockerTab === "images" ? "active" : ""}" data-dtab="images">
                  镜像 <span class="seg-count">${images.length}</span>
                </button>
                <button class="seg-btn ${state.dockerTab === "networks" ? "active" : ""}" data-dtab="networks">
                  网络 <span class="seg-count">${networks.length}</span>
                </button>
              </div>
              <div class="row">
                <input id="dk-search" class="search-input" type="text" placeholder="搜索名称 / 镜像 / 端口…" value="${esc(state.dockerQuery)}" />
                <button class="btn btn-sm" id="dk-refresh">刷新</button>
                ${
                  state.dockerTab === "containers"
                    ? `<button class="btn btn-sm btn-primary" id="dk-new-container">+ 创建容器</button>`
                    : state.dockerTab === "images"
                      ? `<button class="btn btn-sm" id="dk-prune-img">清理悬空</button>
                         <button class="btn btn-sm btn-primary" id="dk-pull-img">+ 拉取镜像</button>`
                      : `<button class="btn btn-sm" id="dk-prune-net">清理闲置</button>
                         <button class="btn btn-sm btn-primary" id="dk-new-net">+ 创建网络</button>`
                }
              </div>
            </div>

            <div class="card card-tight" id="dk-tab-panel"></div>
          `
    }
  `;

  // Daemon controls
  const triggerInit = async () => {
    try {
      const res = await api(`/api/users/${targetSlug()}/docker/init`, { method: "POST" });
      openJobModal(res.job_id, "初始化 Docker", () => viewDocker(main));
    } catch (err) {
      toast(err.message, "err");
    }
  };
  const initBtn = document.getElementById("dk-init");
  if (initBtn) initBtn.onclick = triggerInit;

  const ctaBtn = document.getElementById("dk-cta-main");
  if (ctaBtn) {
    ctaBtn.onclick = info.installed
      ? async () => {
          ctaBtn.disabled = true;
          try {
            await api(`/api/users/${targetSlug()}/docker/start`, { method: "POST" });
            toast("Docker 服务已启动");
            await viewDocker(main);
          } catch (err) {
            toast(err.message, "err");
            ctaBtn.disabled = false;
          }
        }
      : triggerInit;
  }

  for (const op of ["start", "stop", "restart"]) {
    const el = document.getElementById(`dk-${op}`);
    if (!el) continue;
    el.onclick = async () => {
      el.disabled = true;
      try {
        await api(`/api/users/${targetSlug()}/docker/${op}`, { method: "POST" });
        toast("服务状态已更新");
        await viewDocker(main);
      } catch (err) {
        toast(err.message, "err");
        el.disabled = false;
      }
    };
  }

  document.getElementById("dk-cli-btn").onclick = () => {
    const samplePort = u.port_start || 20000;
    const snippet = `export DOCKER_HOST=unix:///run/user/$(id -u)/docker.sock\ndocker run -d --name web -p 127.0.0.1:${samplePort}:80 nginx:1.27-alpine`;
    openModal(
      "终端 CLI 连接示例",
      `
        <p class="small muted" style="margin-top:0">SSH 登录后环境变量已自动写入 <span class="mono">~/.bashrc</span>，也可手动执行：</p>
        <div class="terminal-box">${esc(snippet)}</div>
        <div class="row" style="justify-content:flex-end;margin-top:12px">
          <button class="btn btn-primary" id="dk-cli-copy">复制命令</button>
        </div>
      `,
      {
        onMount: () => {
          document.getElementById("dk-cli-copy").onclick = () => copyText(snippet);
        },
      }
    );
  };

  if (!isReady || loadError) return;

  main.querySelectorAll("[data-dtab]").forEach((btn) => {
    btn.onclick = () => {
      state.dockerTab = btn.dataset.dtab;
      viewDocker(main);
    };
  });

  document.getElementById("dk-refresh").onclick = () => viewDocker(main);

  const searchEl = document.getElementById("dk-search");
  searchEl.oninput = () => {
    state.dockerQuery = searchEl.value;
    renderDockerTabPanel(main, { u, containers, images, networks });
  };

  const newCBtn = document.getElementById("dk-new-container");
  if (newCBtn) {
    newCBtn.onclick = () => openCreateContainerModal({ u, containers, images, networks, onDone: () => viewDocker(main) });
  }

  const pullBtn = document.getElementById("dk-pull-img");
  if (pullBtn) {
    pullBtn.onclick = () => openPullImageModal({ onDone: () => viewDocker(main) });
  }

  const pruneImgBtn = document.getElementById("dk-prune-img");
  if (pruneImgBtn) {
    pruneImgBtn.onclick = async () => {
      const { confirmed } = await confirmModal({
        title: "清理悬空镜像",
        message: "确认清理所有未被标记或未使用的悬空镜像层？",
        confirmText: "立即清理",
      });
      if (!confirmed) return;
      try {
        await api(`/api/users/${targetSlug()}/docker/images/prune`, { method: "POST" });
        toast("已清理悬空镜像");
        await viewDocker(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  }

  const newNetBtn = document.getElementById("dk-new-net");
  if (newNetBtn) {
    newNetBtn.onclick = () => openCreateNetworkModal({ onDone: () => viewDocker(main) });
  }

  const pruneNetBtn = document.getElementById("dk-prune-net");
  if (pruneNetBtn) {
    pruneNetBtn.onclick = async () => {
      const { confirmed } = await confirmModal({
        title: "清理闲置网络",
        message: "确认移除所有未接入任何容器的自定义网络？",
        confirmText: "立即清理",
      });
      if (!confirmed) return;
      try {
        await api(`/api/users/${targetSlug()}/docker/networks/prune`, { method: "POST" });
        toast("已清理闲置网络");
        await viewDocker(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  }

  renderDockerTabPanel(main, { u, containers, images, networks, q });
}

function renderDockerTabPanel(main, { u, containers, images, networks }) {
  const panel = document.getElementById("dk-tab-panel");
  if (!panel) return;
  const q = state.dockerQuery.trim().toLowerCase();

  if (state.dockerTab === "containers") {
    const filtered = q
      ? containers.filter(
          (c) =>
            c.name.toLowerCase().includes(q) ||
            c.image.toLowerCase().includes(q) ||
            c.short_id.toLowerCase().includes(q) ||
            c.ports.toLowerCase().includes(q)
        )
      : containers;

    if (filtered.length === 0) {
      panel.innerHTML = `
        <div class="empty-state">
          <div class="empty-state-title">${q ? "没有匹配的容器" : "暂无容器"}</div>
          <div class="small">${q ? "请尝试其他关键词。" : "点击右上角「+ 创建容器」从镜像启动服务。"}</div>
        </div>
      `;
      return;
    }

    panel.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead><tr><th>容器</th><th>镜像</th><th>状态</th><th>端口映射</th><th>网络</th><th>操作</th></tr></thead>
          <tbody>
            ${filtered
              .map((c) => {
                const isRunning = c.state === "running";
                const portsHtml =
                  c.port_bindings && c.port_bindings.length > 0
                    ? c.port_bindings
                        .map((b) => {
                          const canProxy =
                            b.protocol === "tcp" &&
                            u.port_start &&
                            b.host_port >= u.port_start &&
                            b.host_port <= u.port_end;
                          return `<span class="port-pill">${b.host_port}→${b.container_port}/${esc(b.protocol)}${
                            canProxy ? `<button type="button" data-proxy-port="${b.host_port}" title="为此端口创建反向代理">反代</button>` : ""
                          }</span>`;
                        })
                        .join("")
                    : `<span class="muted small">${esc(c.ports || "-")}</span>`;

                const netsHtml =
                  c.networks && c.networks.length > 0
                    ? c.networks.map((n) => `<span class="badge">${esc(n)}</span>`).join(" ")
                    : `<span class="muted small">-</span>`;

                return `
                  <tr>
                    <td>
                      <div class="mono" style="font-weight:600">${esc(c.name)}</div>
                      <div class="mono small muted">${esc(c.short_id)}</div>
                    </td>
                    <td><span class="chip">${esc(c.image)}</span></td>
                    <td>
                      <div>${statusBadge(c.state)}</div>
                      <div class="small muted" style="margin-top:2px">${esc(c.status)}</div>
                    </td>
                    <td>${portsHtml}</td>
                    <td>${netsHtml}</td>
                    <td>
                      <div class="row">
                        ${
                          isRunning
                            ? `<button class="btn btn-sm" data-c-op="restart" data-cid="${esc(c.id)}">重启</button>
                               <button class="btn btn-sm" data-c-op="stop" data-cid="${esc(c.id)}">停止</button>`
                            : `<button class="btn btn-sm btn-primary" data-c-op="start" data-cid="${esc(c.id)}">启动</button>`
                        }
                        <button class="btn btn-sm" data-c-recreate="${esc(c.id)}" data-cname="${esc(c.name)}">重建</button>
                        <button class="btn btn-sm" data-c-logs="${esc(c.id)}" data-cname="${esc(c.name)}">日志</button>
                        <button class="btn btn-sm" data-c-insp="${esc(c.id)}" data-cname="${esc(c.name)}">详情</button>
                        <button class="btn btn-sm btn-danger-outline" data-c-del="${esc(c.id)}" data-cname="${esc(c.name)}" data-crun="${isRunning ? 1 : 0}">删除</button>
                      </div>
                    </td>
                  </tr>`;
              })
              .join("")}
          </tbody>
        </table>
      </div>
    `;

    panel.querySelectorAll("[data-proxy-port]").forEach((btn) => {
      btn.onclick = () =>
        openCreateRouteModal({
          prefillPort: Number(btn.dataset.proxyPort),
        });
    });

    panel.querySelectorAll("[data-c-op]").forEach((btn) => {
      btn.onclick = async () => {
        btn.disabled = true;
        try {
          await api(`/api/users/${targetSlug()}/docker/containers/${encodeURIComponent(btn.dataset.cid)}/${btn.dataset.cOp}`, {
            method: "POST",
          });
          toast("容器状态已更新");
          await viewDocker(main);
        } catch (err) {
          toast(err.message, "err");
          btn.disabled = false;
        }
      };
    });

    panel.querySelectorAll("[data-c-recreate]").forEach((btn) => {
      btn.onclick = async () => {
        btn.disabled = true;
        try {
          const d = await api(
            `/api/users/${targetSlug()}/docker/containers/${encodeURIComponent(btn.dataset.cRecreate)}/inspect`
          );
          if (d.is_db_managed) {
            toast("该容器由「数据库」模块托管，请在左侧数据库面板中管理", "err");
            btn.disabled = false;
            return;
          }
          openCreateContainerModal({
            u,
            containers,
            images,
            networks,
            recreateFrom: d,
            onDone: () => viewDocker(main),
          });
        } catch (err) {
          toast(err.message, "err");
        } finally {
          btn.disabled = false;
        }
      };
    });

    panel.querySelectorAll("[data-c-logs]").forEach((btn) => {
      btn.onclick = () => openContainerLogsModal(btn.dataset.cLogs, btn.dataset.cname);
    });

    panel.querySelectorAll("[data-c-insp]").forEach((btn) => {
      btn.onclick = () =>
        openContainerInspectModal(btn.dataset.cInsp, btn.dataset.cname, {
          onRecreate: (d) =>
            openCreateContainerModal({
              u,
              containers,
              images,
              networks,
              recreateFrom: d,
              onDone: () => viewDocker(main),
            }),
        });
    });

    panel.querySelectorAll("[data-c-del]").forEach((btn) => {
      btn.onclick = async () => {
        const running = btn.dataset.crun === "1";
        const { confirmed } = await confirmModal({
          title: "删除容器",
          message: running
            ? `容器「${btn.dataset.cname}」正在运行，确认强制停止并删除？`
            : `确认删除容器「${btn.dataset.cname}」？`,
          confirmText: running ? "强制删除" : "删除",
          danger: true,
        });
        if (!confirmed) return;
        try {
          await api(
            `/api/users/${targetSlug()}/docker/containers/${encodeURIComponent(btn.dataset.cDel)}?force=${running}`,
            { method: "DELETE" }
          );
          toast("容器已删除");
          await viewDocker(main);
        } catch (err) {
          toast(err.message, "err");
        }
      };
    });
    return;
  }

  if (state.dockerTab === "images") {
    const filtered = q
      ? images.filter(
          (img) =>
            img.repository.toLowerCase().includes(q) ||
            img.tag.toLowerCase().includes(q) ||
            img.short_id.toLowerCase().includes(q)
        )
      : images;

    if (filtered.length === 0) {
      panel.innerHTML = `
        <div class="empty-state">
          <div class="empty-state-title">${q ? "没有匹配的镜像" : "暂无本地镜像"}</div>
          <div class="small">${q ? "请尝试其他关键词。" : "点击右上角「+ 拉取镜像」下载所需镜像。"}</div>
        </div>
      `;
      return;
    }

    panel.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead><tr><th>仓库</th><th>标签</th><th>镜像 ID</th><th>大小</th><th>创建时间</th><th>操作</th></tr></thead>
          <tbody>
            ${filtered
              .map(
                (img) => `
              <tr>
                <td class="mono" style="font-weight:600">${esc(img.repository)}</td>
                <td><span class="badge">${esc(img.tag)}</span></td>
                <td class="mono small muted">${esc(img.short_id)}</td>
                <td class="small tabular">${esc(img.size)}</td>
                <td class="small muted">${esc(img.created_since || img.created_at)}</td>
                <td>
                  <div class="row">
                    ${
                      !img.dangling
                        ? `<button class="btn btn-sm btn-primary" data-img-run="${esc(img.ref)}">运行</button>`
                        : ""
                    }
                    <button class="btn btn-sm btn-danger-outline" data-img-del="${esc(img.dangling ? img.short_id : img.ref)}" data-img-label="${esc(img.ref)}">删除</button>
                  </div>
                </td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>
    `;

    panel.querySelectorAll("[data-img-run]").forEach((btn) => {
      btn.onclick = () =>
        openCreateContainerModal({
          u,
          containers,
          images,
          networks,
          prefillImage: btn.dataset.imgRun,
          onDone: () => {
            state.dockerTab = "containers";
            viewDocker(main);
          },
        });
    });

    panel.querySelectorAll("[data-img-del]").forEach((btn) => {
      btn.onclick = async () => {
        const { confirmed, extra } = await confirmModal({
          title: "删除镜像",
          message: `确认删除镜像 ${btn.dataset.imgLabel}？`,
          confirmText: "删除",
          danger: true,
          extraCheckLabel: "强制删除 (-f)",
        });
        if (!confirmed) return;
        try {
          await api(
            `/api/users/${targetSlug()}/docker/images?ref=${encodeURIComponent(btn.dataset.imgDel)}&force=${extra}`,
            { method: "DELETE" }
          );
          toast("镜像已删除");
          await viewDocker(main);
        } catch (err) {
          toast(err.message, "err");
        }
      };
    });
    return;
  }

  // Networks tab
  const filteredNets = q
    ? networks.filter(
        (n) =>
          n.name.toLowerCase().includes(q) ||
          n.driver.toLowerCase().includes(q) ||
          n.subnet.toLowerCase().includes(q)
      )
    : networks;

  panel.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead><tr><th>网络名称</th><th>驱动</th><th>子网 / 网关</th><th>已接入容器</th><th>操作</th></tr></thead>
        <tbody>
          ${filteredNets
            .map((n) => {
              const attachedHtml =
                n.containers && n.containers.length > 0
                  ? n.containers
                      .map((c) => `<span class="chip" title="${esc(c.ipv4)}">${esc(c.name || c.short_id)}</span>`)
                      .join(" ")
                  : `<span class="muted small">0 个容器</span>`;
              return `
                <tr>
                  <td>
                    <div class="row" style="gap:6px">
                      <span class="mono" style="font-weight:600">${esc(n.name)}</span>
                      ${n.builtin ? '<span class="badge">默认</span>' : ""}
                      ${n.internal ? '<span class="badge badge-warning">内网隔离</span>' : ""}
                    </div>
                    <div class="mono small muted">${esc(n.short_id)}</div>
                  </td>
                  <td class="mono small">${esc(n.driver)}</td>
                  <td class="mono small">${n.subnet ? `${esc(n.subnet)}${n.gateway ? ` · GW ${esc(n.gateway)}` : ""}` : '<span class="muted">-</span>'}</td>
                  <td>${attachedHtml}</td>
                  <td>
                    <div class="row">
                      ${
                        n.driver === "bridge"
                          ? `<button class="btn btn-sm" data-net-mgr="${esc(n.id)}">管理容器</button>`
                          : ""
                      }
                      ${
                        !n.builtin
                          ? `<button class="btn btn-sm btn-danger-outline" data-net-del="${esc(n.id)}" data-net-name="${esc(n.name)}">删除</button>`
                          : ""
                      }
                    </div>
                  </td>
                </tr>`;
            })
            .join("")}
        </tbody>
      </table>
    </div>
  `;

  panel.querySelectorAll("[data-net-mgr]").forEach((btn) => {
    const net = networks.find((x) => x.id === btn.dataset.netMgr);
    if (net) {
      btn.onclick = () => openNetworkManageModal({ net, containers, onDone: () => viewDocker(main) });
    }
  });

  panel.querySelectorAll("[data-net-del]").forEach((btn) => {
    btn.onclick = async () => {
      const { confirmed } = await confirmModal({
        title: "删除网络",
        message: `确认删除网络「${btn.dataset.netName}」？`,
        confirmText: "删除",
        danger: true,
      });
      if (!confirmed) return;
      try {
        await api(`/api/users/${targetSlug()}/docker/networks/${encodeURIComponent(btn.dataset.netDel)}`, {
          method: "DELETE",
        });
        toast("网络已删除");
        await viewDocker(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });
}

function nextSuggestedUserPort(u, containers) {
  if (!u.port_start || !u.port_end) return 20000;
  const used = new Set();
  for (const c of containers || []) {
    for (const hp of c.host_ports || []) used.add(hp);
  }
  for (let p = u.port_start; p <= u.port_end; p += 1) {
    if (!used.has(p)) return p;
  }
  return u.port_start;
}

function _shellQuoteCmd(tokens) {
  return (tokens || [])
    .map((t) => {
      const s = String(t);
      return /[\s"'\\$`]/.test(s) ? `'${s.replaceAll("'", "'\\''")}'` : s;
    })
    .join(" ");
}

function openCreateContainerModal({
  u,
  containers,
  images,
  networks,
  prefillImage = "",
  recreateFrom = null,
  onDone,
}) {
  const isRecreate = Boolean(recreateFrom);
  const suggestedPort = nextSuggestedUserPort(u, containers);
  const netOptions = networks.filter((n) => n.driver !== "null" || n.name === "none");
  const initImage = isRecreate ? recreateFrom.image || "" : prefillImage;
  const initName = isRecreate ? recreateFrom.name || "" : "";
  const shortId = isRecreate ? String(recreateFrom.id || "").slice(0, 12) : "";
  const initHostname =
    isRecreate && recreateFrom.hostname && recreateFrom.hostname !== shortId
      ? recreateFrom.hostname
      : "";
  const initNet =
    isRecreate && recreateFrom.networks?.length
      ? recreateFrom.networks[0].name
      : "bridge";
  const initRestart = isRecreate ? recreateFrom.restart_policy || "unless-stopped" : "unless-stopped";
  const initEnvText = isRecreate ? (recreateFrom.env || []).join("\n") : "";
  const initCmdText = isRecreate ? _shellQuoteCmd(recreateFrom.cmd || []) : "";

  openModal(
    isRecreate ? `重新创建容器 · ${recreateFrom.name}` : "创建并启动容器",
    `
      <form id="dc-create-form">
        ${
          isRecreate
            ? `<div class="small muted" style="margin-bottom:12px;padding:9px 12px;border-radius:10px;background:var(--surface-2);border:1px solid var(--border)">
                 将保留原容器的挂载目录与数据卷；可修改 <strong>Hostname</strong>、镜像、端口、网络或环境变量后一键重建。若新容器启动失败将自动回滚恢复原容器。
               </div>`
            : ""
        }
        <div class="grid-2">
          <div class="field">
            <label>镜像 *</label>
            <input id="dcc-image" list="dcc-img-list" type="text" required placeholder="nginx:1.27-alpine" value="${esc(initImage)}" />
            <datalist id="dcc-img-list">
              ${images
                .filter((i) => !i.dangling)
                .map((i) => `<option value="${esc(i.ref)}"></option>`)
                .join("")}
            </datalist>
          </div>
          <div class="field">
            <label>容器名称（可选）</label>
            <input id="dcc-name" type="text" pattern="[A-Za-z0-9][A-Za-z0-9_.-]{0,62}" placeholder="my-service" value="${esc(initName)}" />
          </div>
        </div>

        <div class="grid-3">
          <div class="field">
            <label>Hostname（可选，自定义网络内兼作 DNS 别名）</label>
            <input id="dcc-hostname" class="mono" type="text" pattern="[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?" placeholder="例如 web-01 或 api-host" value="${esc(initHostname)}" />
          </div>
          <div class="field">
            <label>网络</label>
            <select id="dcc-net">
              ${netOptions
                .map((n) => `<option value="${esc(n.name)}" ${n.name === initNet ? "selected" : ""}>${esc(n.name)} (${esc(n.driver)})</option>`)
                .join("")}
            </select>
          </div>
          <div class="field">
            <label>重启策略</label>
            <select id="dcc-restart">
              ${[
                ["unless-stopped", "unless-stopped（推荐）"],
                ["always", "always"],
                ["on-failure", "on-failure"],
                ["no", "no"],
              ]
                .map(
                  ([val, lbl]) =>
                    `<option value="${val}" ${val === initRestart ? "selected" : ""}>${lbl}</option>`
                )
                .join("")}
            </select>
          </div>
        </div>

        <div class="field">
          <div class="row-between">
            <label style="margin:0">端口映射（可用主机端口 ${esc(u.port_start)}–${esc(u.port_end)}）</label>
            <button type="button" class="btn btn-xs" id="dcc-add-port">+ 添加端口</button>
          </div>
          <div id="dcc-ports"></div>
        </div>

        <div class="field">
          <div class="row-between">
            <label style="margin:0">数据卷 / 目录挂载（填卷名或 <span class="mono">~/子目录</span>）</label>
            <button type="button" class="btn btn-xs" id="dcc-add-vol">+ 添加挂载</button>
          </div>
          <div id="dcc-vols"></div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label>环境变量（每行一个 KEY=VALUE）</label>
            <textarea id="dcc-env" class="code-input" style="min-height:84px" placeholder="TZ=Asia/Shanghai&#10;NODE_ENV=production">${esc(initEnvText)}</textarea>
          </div>
          <div class="field">
            <label>启动命令覆盖（可选）</label>
            <textarea id="dcc-cmd" class="code-input" style="min-height:84px" placeholder="留空使用镜像默认 ENTRYPOINT / CMD">${esc(initCmdText)}</textarea>
          </div>
        </div>

        ${
          isRecreate
            ? `<div class="field" style="margin-bottom:10px">
                 <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer">
                   <input type="checkbox" id="dcc-pull" style="width:auto" />
                   重建前拉取最新镜像 (<span class="mono">docker pull</span>)
                 </label>
               </div>`
            : ""
        }

        <div class="row" style="justify-content:flex-end">
          <button type="button" class="btn" id="dcc-cancel">取消</button>
          <button type="submit" class="btn btn-primary" id="dcc-submit">${isRecreate ? "确认重建" : "创建并启动"}</button>
        </div>
      </form>
    `,
    {
      size: "lg",
      onMount: () => {
        const portsBox = document.getElementById("dcc-ports");
        const volsBox = document.getElementById("dcc-vols");
        let portSeed = suggestedPort;

        const addPortRow = (hp = portSeed++, cp = 80, bindIp = "127.0.0.1", proto = "tcp") => {
          const row = document.createElement("div");
          row.className = "dynamic-row";
          row.style.gridTemplateColumns = "115px 1fr 1fr 84px 32px";
          row.innerHTML = `
            <select class="p-bind">
              <option value="127.0.0.1" ${bindIp === "127.0.0.1" ? "selected" : ""}>127.0.0.1</option>
              <option value="0.0.0.0" ${bindIp === "0.0.0.0" ? "selected" : ""}>0.0.0.0</option>
            </select>
            <input class="p-host" type="number" min="${esc(u.port_start)}" max="${esc(u.port_end)}" value="${esc(hp)}" placeholder="主机端口" required />
            <input class="p-cont" type="number" min="1" max="65535" value="${esc(cp)}" placeholder="容器端口" required />
            <select class="p-proto">
              <option value="tcp" ${proto === "tcp" ? "selected" : ""}>tcp</option>
              <option value="udp" ${proto === "udp" ? "selected" : ""}>udp</option>
            </select>
            <button type="button" class="btn btn-sm btn-ghost p-rm" aria-label="移除">✕</button>
          `;
          row.querySelector(".p-rm").onclick = () => row.remove();
          portsBox.appendChild(row);
        };

        const addVolRow = (src = "", dst = "", ro = false) => {
          const row = document.createElement("div");
          row.className = "dynamic-row";
          row.style.gridTemplateColumns = "1fr 1fr 72px 32px";
          row.innerHTML = `
            <input class="v-src" type="text" placeholder="~/app-data 或 volume_name" value="${esc(src)}" required />
            <input class="v-dst" type="text" placeholder="/data" value="${esc(dst)}" required />
            <label class="inline-check small"><input type="checkbox" class="v-ro" ${ro ? "checked" : ""} /> 只读</label>
            <button type="button" class="btn btn-sm btn-ghost v-rm" aria-label="移除">✕</button>
          `;
          row.querySelector(".v-rm").onclick = () => row.remove();
          volsBox.appendChild(row);
        };

        if (isRecreate) {
          for (const pb of recreateFrom.port_bindings || []) {
            addPortRow(pb.host_port, pb.container_port, pb.bind_ip || "127.0.0.1", pb.protocol || "tcp");
          }
          const homePrefix = (u.home_dir || "").replace(/\/$/, "");
          for (const m of recreateFrom.mounts || []) {
            let src = m.type === "volume" ? m.volume_name || m.source : m.source;
            if (m.type === "bind" && homePrefix && src.startsWith(homePrefix + "/")) {
              src = "~/" + src.slice(homePrefix.length + 1);
            } else if (m.type === "bind" && homePrefix && src === homePrefix) {
              src = "~";
            }
            if (src && m.destination) {
              addVolRow(src, m.destination, !m.rw);
            }
          }
        }

        document.getElementById("dcc-add-port").onclick = () => addPortRow();
        document.getElementById("dcc-add-vol").onclick = () => addVolRow();
        document.getElementById("dcc-cancel").onclick = closeModal;

        document.getElementById("dc-create-form").onsubmit = async (e) => {
          e.preventDefault();
          const ports = [...portsBox.querySelectorAll(".dynamic-row")].map((r) => ({
            bind_ip: r.querySelector(".p-bind").value,
            host_port: Number(r.querySelector(".p-host").value),
            container_port: Number(r.querySelector(".p-cont").value),
            protocol: r.querySelector(".p-proto").value,
          }));
          const volumes = [...volsBox.querySelectorAll(".dynamic-row")].map((r) => ({
            source: r.querySelector(".v-src").value.trim(),
            target: r.querySelector(".v-dst").value.trim(),
            readonly: r.querySelector(".v-ro").checked,
          }));
          const env = [];
          for (const rawLine of document.getElementById("dcc-env").value.split("\n")) {
            const ln = rawLine.trim();
            if (!ln || ln.startsWith("#")) continue;
            const eq = ln.indexOf("=");
            if (eq <= 0) {
              toast(`环境变量格式有误（需为 KEY=VALUE）：${ln}`, "err");
              return;
            }
            env.push({ key: ln.slice(0, eq).trim(), value: ln.slice(eq + 1) });
          }

          const btn = document.getElementById("dcc-submit");
          btn.disabled = true;
          try {
            const payload = {
              image: document.getElementById("dcc-image").value.trim(),
              name: document.getElementById("dcc-name").value.trim(),
              hostname: document.getElementById("dcc-hostname").value.trim(),
              network: document.getElementById("dcc-net").value,
              restart_policy: document.getElementById("dcc-restart").value,
              ports,
              volumes,
              env,
              command: document.getElementById("dcc-cmd").value.trim(),
            };
            let res;
            if (isRecreate) {
              payload.pull_image = Boolean(document.getElementById("dcc-pull")?.checked);
              res = await api(
                `/api/users/${targetSlug()}/docker/containers/${encodeURIComponent(recreateFrom.id)}/recreate`,
                { method: "POST", body: payload }
              );
            } else {
              res = await api(`/api/users/${targetSlug()}/docker/containers`, {
                method: "POST",
                body: payload,
              });
            }
            closeModal();
            openJobModal(
              res.job_id,
              isRecreate ? `重新创建容器 · ${recreateFrom.name}` : "创建并启动容器",
              onDone
            );
          } catch (err) {
            btn.disabled = false;
            toast(err.message, "err");
          }
        };
      },
    }
  );
}

function openContainerLogsModal(containerId, containerName) {
  openModal(
    `容器日志 · ${containerName}`,
    `
      <div class="row-between" style="margin-bottom:10px">
        <div class="row">
          <label class="small muted">行数</label>
          <select id="cl-tail" style="width:96px;padding:4px 8px">
            <option value="100">100</option>
            <option value="200" selected>200</option>
            <option value="500">500</option>
            <option value="1000">1000</option>
          </select>
        </div>
        <div class="row">
          <button class="btn btn-sm" id="cl-refresh">刷新</button>
          <button class="btn btn-sm" id="cl-copy">复制日志</button>
        </div>
      </div>
      <div id="cl-box" class="terminal-box" style="min-height:260px;max-height:520px">加载中…</div>
    `,
    {
      size: "lg",
      onMount: () => {
        let latest = "";
        const load = async () => {
          const tail = document.getElementById("cl-tail").value;
          const box = document.getElementById("cl-box");
          try {
            const res = await api(
              `/api/users/${targetSlug()}/docker/containers/${encodeURIComponent(containerId)}/logs?tail=${tail}`
            );
            latest = res.logs || "";
            box.textContent = latest || "（暂无日志输出）";
            box.scrollTop = box.scrollHeight;
          } catch (err) {
            box.textContent = `加载失败：${err.message}`;
          }
        };
        document.getElementById("cl-tail").onchange = load;
        document.getElementById("cl-refresh").onclick = load;
        document.getElementById("cl-copy").onclick = () => copyText(latest);
        load();
      },
    }
  );
}

async function openContainerInspectModal(containerId, containerName, { onRecreate } = {}) {
  openModal(`容器详情 · ${containerName}`, `<div class="muted">加载中…</div>`, {
    size: "lg",
    onMount: async (body) => {
      try {
        const d = await api(
          `/api/users/${targetSlug()}/docker/containers/${encodeURIComponent(containerId)}/inspect`
        );
        const cmdStr = [...(d.entrypoint || []), ...(d.cmd || [])].join(" ") || "-";
        body.innerHTML = `
          <div class="grid-3" style="margin-bottom:14px">
            <div class="stat-card"><div class="stat-label">状态 / PID</div><div class="stat-value">${statusBadge(d.state?.status)} <span class="mono small muted">PID ${esc(d.state?.pid ?? "-")}</span></div></div>
            <div class="stat-card"><div class="stat-label">Hostname</div><div class="stat-value mono">${esc(d.hostname || "-")}</div></div>
            <div class="stat-card"><div class="stat-label">重启策略 / 退出码</div><div class="stat-value mono">${esc(d.restart_policy)} · ${esc(d.state?.exit_code ?? 0)}</div></div>
          </div>
          <div class="field">
            <label>镜像与容器 ID</label>
            <div class="code-box">${esc(d.image)}\nID: ${esc(d.id)}</div>
          </div>
          <div class="field">
            <label>启动命令${d.workdir ? `（工作目录 ${esc(d.workdir)}）` : ""}</label>
            <div class="code-box">${esc(cmdStr)}</div>
          </div>
          <div class="field">
            <label>网络接口</label>
            ${
              d.networks.length === 0
                ? `<div class="muted small">无网络接口</div>`
                : `<div class="table-wrap"><table><thead><tr><th>网络</th><th>IPv4</th><th>DNS 别名</th><th>网关</th></tr></thead><tbody>
                    ${d.networks
                      .map(
                        (n) =>
                          `<tr><td class="mono">${esc(n.name)}</td><td class="mono">${esc(n.ipv4 || "-")}</td><td class="mono small">${(n.aliases || []).length ? esc(n.aliases.join(", ")) : "-"}</td><td class="mono muted">${esc(n.gateway || "-")}</td></tr>`
                      )
                      .join("")}
                   </tbody></table></div>`
            }
          </div>
          ${
            d.mounts.length > 0
              ? `<div class="field">
                   <label>挂载卷</label>
                   <div class="table-wrap"><table><thead><tr><th>类型</th><th>源</th><th>容器路径</th><th>权限</th></tr></thead><tbody>
                     ${d.mounts
                       .map(
                         (m) =>
                           `<tr><td>${esc(m.type)}</td><td class="mono small">${esc(m.type === "volume" ? m.volume_name || m.source : m.source)}</td><td class="mono small">${esc(m.destination)}</td><td>${m.rw ? "读写" : "只读"}</td></tr>`
                       )
                       .join("")}
                   </tbody></table></div>
                 </div>`
              : ""
          }
          ${
            d.env.length > 0
              ? `<div class="field"><label>环境变量</label><div class="terminal-box" style="max-height:160px">${esc(d.env.join("\n"))}</div></div>`
              : ""
          }
          ${
            onRecreate && !d.is_db_managed
              ? `<div class="row-end" style="margin-top:12px">
                   <button class="btn btn-primary" id="insp-recreate-btn">重新创建容器（可修改 Hostname / 配置）</button>
                 </div>`
              : ""
          }
        `;
        const recBtn = document.getElementById("insp-recreate-btn");
        if (recBtn && onRecreate) {
          recBtn.onclick = () => {
            closeModal();
            onRecreate(d);
          };
        }
      } catch (err) {
        body.innerHTML = `<p style="color:var(--danger)">${esc(err.message)}</p>`;
      }
    },
  });
}

function openPullImageModal({ onDone }) {
  const presets = [
    "nginx:1.27-alpine",
    "redis:7-alpine",
    "postgres:17-alpine",
    "python:3.13-slim",
    "node:22-alpine",
    "caddy:2-alpine",
  ];
  openModal(
    "拉取镜像",
    `
      <form id="pull-img-form">
        <div class="field">
          <label>镜像地址</label>
          <input id="pi-ref" type="text" required placeholder="nginx:1.27-alpine 或 ghcr.io/org/app:latest" />
        </div>
        <div class="field">
          <label>常用镜像快捷填入</label>
          <div class="chip-list">
            ${presets.map((p) => `<span class="chip chip-action" data-preset="${esc(p)}">${esc(p)}</span>`).join("")}
          </div>
        </div>
        <div class="row" style="justify-content:flex-end">
          <button type="button" class="btn" id="pi-cancel">取消</button>
          <button type="submit" class="btn btn-primary" id="pi-submit">开始拉取</button>
        </div>
      </form>
    `,
    {
      onMount: (body) => {
        const input = document.getElementById("pi-ref");
        body.querySelectorAll("[data-preset]").forEach((c) => {
          c.onclick = () => {
            input.value = c.dataset.preset;
            input.focus();
          };
        });
        document.getElementById("pi-cancel").onclick = closeModal;
        document.getElementById("pull-img-form").onsubmit = async (e) => {
          e.preventDefault();
          const btn = document.getElementById("pi-submit");
          btn.disabled = true;
          try {
            const res = await api(`/api/users/${targetSlug()}/docker/images/pull`, {
              method: "POST",
              body: { image: input.value.trim() },
            });
            closeModal();
            openJobModal(res.job_id, "拉取镜像", onDone);
          } catch (err) {
            btn.disabled = false;
            toast(err.message, "err");
          }
        };
      },
    }
  );
}

function openCreateNetworkModal({ onDone }) {
  openModal(
    "创建虚拟网络",
    `
      <form id="net-create-form">
        <div class="field">
          <label>网络名称 *</label>
          <input id="nc-name" type="text" required pattern="[A-Za-z0-9][A-Za-z0-9_.-]{0,62}" placeholder="app-net" />
        </div>
        <div class="grid-2">
          <div class="field">
            <label>子网 CIDR（可选）</label>
            <input id="nc-subnet" type="text" placeholder="172.28.0.0/16" />
          </div>
          <div class="field">
            <label>网关 IP（可选）</label>
            <input id="nc-gw" type="text" placeholder="172.28.0.1" />
          </div>
        </div>
        <div class="field">
          <label class="inline-check"><input type="checkbox" id="nc-internal" /> 内部隔离网络（禁止连接外网）</label>
        </div>
        <div class="row" style="justify-content:flex-end">
          <button type="button" class="btn" id="nc-cancel">取消</button>
          <button type="submit" class="btn btn-primary" id="nc-submit">创建网络</button>
        </div>
      </form>
    `,
    {
      onMount: () => {
        document.getElementById("nc-cancel").onclick = closeModal;
        document.getElementById("net-create-form").onsubmit = async (e) => {
          e.preventDefault();
          const btn = document.getElementById("nc-submit");
          btn.disabled = true;
          try {
            await api(`/api/users/${targetSlug()}/docker/networks`, {
              method: "POST",
              body: {
                name: document.getElementById("nc-name").value.trim(),
                driver: "bridge",
                subnet: document.getElementById("nc-subnet").value.trim(),
                gateway: document.getElementById("nc-gw").value.trim(),
                internal: document.getElementById("nc-internal").checked,
              },
            });
            toast("网络已创建");
            closeModal();
            if (onDone) await onDone();
          } catch (err) {
            btn.disabled = false;
            toast(err.message, "err");
          }
        };
      },
    }
  );
}

function openNetworkManageModal({ net, containers, onDone }) {
  const attachedIds = new Set((net.containers || []).map((c) => c.id));
  const candidates = containers.filter((c) => !attachedIds.has(c.id));

  openModal(
    `网络容器管理 · ${net.name}`,
    `
      <div class="row" style="margin-bottom:14px">
        <span class="badge">驱动 ${esc(net.driver)}</span>
        ${net.subnet ? `<span class="badge mono">${esc(net.subnet)}</span>` : ""}
        ${net.gateway ? `<span class="badge mono">GW ${esc(net.gateway)}</span>` : ""}
      </div>
      <div class="field">
        <label>接入现有容器</label>
        ${
          candidates.length === 0
            ? `<div class="muted small">暂无可接入的其他容器</div>`
            : `<div class="row">
                 <select id="nm-select" style="flex:1">
                   ${candidates.map((c) => `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.image)})</option>`).join("")}
                 </select>
                 <button type="button" class="btn btn-primary" id="nm-connect">接入网络</button>
               </div>`
        }
      </div>
      <div class="field">
        <label>已接入容器 (${net.containers.length})</label>
        ${
          net.containers.length === 0
            ? `<div class="muted small">当前无容器接入此网络</div>`
            : `<div class="table-wrap"><table><thead><tr><th>容器</th><th>IPv4 地址</th><th>操作</th></tr></thead><tbody>
                 ${net.containers
                   .map(
                     (c) => `
                   <tr>
                     <td class="mono" style="font-weight:600">${esc(c.name || c.short_id)}</td>
                     <td class="mono small">${esc(c.ipv4 || "-")}</td>
                     <td><button type="button" class="btn btn-xs btn-danger-outline" data-nm-disc="${esc(c.id)}">断开</button></td>
                   </tr>`
                   )
                   .join("")}
               </tbody></table></div>`
        }
      </div>
    `,
    {
      onMount: (body) => {
        const connBtn = document.getElementById("nm-connect");
        if (connBtn) {
          connBtn.onclick = async () => {
            connBtn.disabled = true;
            try {
              await api(`/api/users/${targetSlug()}/docker/networks/${encodeURIComponent(net.id)}/attachments`, {
                method: "POST",
                body: { container: document.getElementById("nm-select").value, op: "connect" },
              });
              toast("容器已接入网络");
              closeModal();
              if (onDone) await onDone();
            } catch (err) {
              connBtn.disabled = false;
              toast(err.message, "err");
            }
          };
        }
        body.querySelectorAll("[data-nm-disc]").forEach((btn) => {
          btn.onclick = async () => {
            btn.disabled = true;
            try {
              await api(`/api/users/${targetSlug()}/docker/networks/${encodeURIComponent(net.id)}/attachments`, {
                method: "POST",
                body: { container: btn.dataset.nmDisc, op: "disconnect" },
              });
              toast("已断开容器网络连接");
              closeModal();
              if (onDone) await onDone();
            } catch (err) {
              btn.disabled = false;
              toast(err.message, "err");
            }
          };
        });
      },
    }
  );
}

/* 4B. Native Databases (MySQL / MongoDB / PostgreSQL over User Rootless Docker Networks) */
const DB_ENGINE_META = {
  mysql: {
    label: "MySQL",
    defaultPort: 3306,
    defaultTag: "8.4",
    adminUser: "root",
    presets: ["8.4", "8.0", "9"],
    customPrivileges: [
      "SELECT",
      "INSERT",
      "UPDATE",
      "DELETE",
      "CREATE",
      "DROP",
      "ALTER",
      "INDEX",
      "REFERENCES",
      "CREATE TEMPORARY TABLES",
      "LOCK TABLES",
      "EXECUTE",
      "CREATE VIEW",
      "SHOW VIEW",
      "CREATE ROUTINE",
      "ALTER ROUTINE",
      "TRIGGER",
      "ALL PRIVILEGES",
    ],
  },
  mongo: {
    label: "MongoDB",
    defaultPort: 27017,
    defaultTag: "8.0",
    adminUser: "root",
    presets: ["8.0", "7.0", "6.0"],
    customPrivileges: [
      "read",
      "readWrite",
      "dbAdmin",
      "userAdmin",
      "dbOwner",
      "readAnyDatabase",
      "readWriteAnyDatabase",
      "userAdminAnyDatabase",
      "dbAdminAnyDatabase",
      "root",
    ],
  },
  postgres: {
    label: "PostgreSQL",
    defaultPort: 5432,
    defaultTag: "17-alpine",
    adminUser: "postgres",
    presets: ["17-alpine", "18-alpine", "16-alpine", "15-alpine", "17", "18"],
    customPrivileges: ["CONNECT", "CREATE", "TEMPORARY", "SELECT", "INSERT", "UPDATE", "DELETE", "ALL"],
  },
};

function dbEngineLabel(engine) {
  return DB_ENGINE_META[engine]?.label || String(engine || "-");
}

function dbEngineBadge(engine) {
  return `<span class="db-engine-badge ${esc(engine)}">${esc(dbEngineLabel(engine))}</span>`;
}

function dbCatalogPresets(catalog, engine) {
  const fromCatalog =
    catalog?.[engine]?.presets || catalog?.presets?.[engine] || catalog?.engines?.[engine]?.presets;
  if (Array.isArray(fromCatalog) && fromCatalog.length > 0) return fromCatalog;
  return DB_ENGINE_META[engine]?.presets || [];
}

function dbCatalogDefaultTag(catalog, engine) {
  const fromCatalog =
    catalog?.[engine]?.default_tag || catalog?.default_tags?.[engine] || catalog?.engines?.[engine]?.default_tag;
  if (fromCatalog) return String(fromCatalog);
  return DB_ENGINE_META[engine]?.defaultTag || "";
}

function dbCustomNetworks(networks) {
  const reserved = new Set(["bridge", "host", "none"]);
  return (networks || []).filter((n) => {
    const name = String(n.name || "").trim().toLowerCase();
    if (!name || reserved.has(name) || n.builtin) return false;
    if (n.driver && n.driver !== "bridge") return false;
    return true;
  });
}

function openDbCreateProgressModal({ jobId, instance, onDone }) {
  const title = `创建数据库主机 · ${instance?.name || instance?.hostname || ""}`;
  openModal(
    title,
    `
      <div class="row-between" style="margin-bottom:8px">
        <div class="row" style="gap:8px">
          ${dbEngineBadge(instance?.engine || "")}
          <span class="mono small muted">#${esc(jobId.slice(0, 10))}</span>
        </div>
        <span id="dbp-status">${statusBadge("queued")}</span>
      </div>
      <div id="dbp-log" class="terminal-box" style="min-height:150px;max-height:280px">等待后台任务启动…</div>
      <div id="dbp-conn-quick" class="hidden" style="margin-top:14px"></div>
      <div class="row-between" style="margin-top:14px">
        <span id="dbp-hint" class="small muted">容器创建、拉取镜像与健康探针可能需要 10–90 秒…</span>
        <div class="row">
          <button type="button" class="btn hidden" id="dbp-open-conn">完整连接信息</button>
          <button type="button" class="btn btn-primary" id="dbp-ok" disabled>完成</button>
        </div>
      </div>
    `,
    {
      size: "lg",
      backdropClose: false,
      onMount: () => {
        const okBtn = document.getElementById("dbp-ok");
        const connBtn = document.getElementById("dbp-open-conn");
        const quickEl = document.getElementById("dbp-conn-quick");
        const hintEl = document.getElementById("dbp-hint");

        okBtn.onclick = () => {
          closeModal();
          if (onDone) onDone();
        };

        const renderQuickConnection = async () => {
          if (!instance?.id) return;
          try {
            const conn = await api(`/api/users/${targetSlug()}/databases/${instance.id}/connection`);
            let revealed = false;
            quickEl.classList.remove("hidden");
            quickEl.innerHTML = `
              <div class="db-cred-section" style="margin-bottom:0">
                <div class="db-cred-section-head">
                  <strong style="font-size:13.5px">初始连接凭据已就绪</strong>
                  <span class="badge badge-info mono">${esc(conn.internal?.network || "")} · ${esc(conn.internal?.host || "")}</span>
                </div>
                <div class="db-cred-row">
                  <span class="db-cred-label">管理员账号</span>
                  <div class="db-cred-val">${esc(conn.admin_user)}</div>
                  <div class="db-cred-actions"><button type="button" class="btn btn-xs" id="dbp-copy-user">复制</button></div>
                </div>
                <div class="db-cred-row">
                  <span class="db-cred-label">初始管理员密码</span>
                  <div class="db-cred-val" id="dbp-pw-val">••••••••••••</div>
                  <div class="db-cred-actions">
                    <button type="button" class="btn btn-xs" id="dbp-toggle-pw">显示</button>
                    <button type="button" class="btn btn-xs" id="dbp-copy-pw">复制</button>
                  </div>
                </div>
                <div class="db-cred-row">
                  <span class="db-cred-label">内网连接 URI</span>
                  <div class="db-cred-val">${esc(conn.internal?.uri || "")}</div>
                  <div class="db-cred-actions"><button type="button" class="btn btn-xs" id="dbp-copy-uri">复制</button></div>
                </div>
                ${
                  conn.external
                    ? `<div class="db-cred-row">
                         <span class="db-cred-label">宿主机 URI</span>
                         <div class="db-cred-val">${esc(conn.external.uri || "")}</div>
                         <div class="db-cred-actions"><button type="button" class="btn btn-xs" id="dbp-copy-ext">复制</button></div>
                       </div>`
                    : ""
                }
              </div>
            `;
            document.getElementById("dbp-copy-user").onclick = () => copyText(conn.admin_user || "");
            document.getElementById("dbp-copy-pw").onclick = () => copyText(conn.admin_password || "");
            document.getElementById("dbp-copy-uri").onclick = () => copyText(conn.internal?.uri || "");
            const extCopy = document.getElementById("dbp-copy-ext");
            if (extCopy) extCopy.onclick = () => copyText(conn.external?.uri || "");
            document.getElementById("dbp-toggle-pw").onclick = (ev) => {
              revealed = !revealed;
              document.getElementById("dbp-pw-val").textContent = revealed
                ? conn.admin_password || ""
                : "••••••••••••";
              ev.currentTarget.textContent = revealed ? "隐藏" : "显示";
            };
            connBtn.classList.remove("hidden");
            connBtn.onclick = () => {
              closeModal();
              if (onDone) onDone();
              openDbConnectionModal(instance);
            };
          } catch {}
        };

        const poll = async () => {
          try {
            const { job } = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
            const stEl = document.getElementById("dbp-status");
            const logEl = document.getElementById("dbp-log");
            if (!stEl || !logEl) return;
            stEl.innerHTML = statusBadge(job.status);
            const combined = [job.output_log, job.error_message ? `ERROR: ${job.error_message}` : ""]
              .filter(Boolean)
              .join("\n\n");
            logEl.textContent = combined || "正在拉取镜像并启动数据库实例，请稍候…";
            logEl.scrollTop = logEl.scrollHeight;
            if (job.status === "succeeded" || job.status === "failed") {
              clearInterval(state.activeJobPoller);
              state.activeJobPoller = null;
              okBtn.disabled = false;
              state.modalBackdropClose = true;
              if (job.status === "succeeded") {
                hintEl.textContent = "数据库主机已就绪，请妥善保存连接信息。";
                toast("数据库主机创建成功");
                await renderQuickConnection();
              } else {
                hintEl.textContent = "创建失败，未保留异常实例记录。";
                toast(`创建失败：${job.error_message || "未知错误"}`, "err");
              }
              if (onDone) onDone();
            }
          } catch (err) {
            clearInterval(state.activeJobPoller);
            state.activeJobPoller = null;
            okBtn.disabled = false;
            state.modalBackdropClose = true;
            toast(err.message, "err");
          }
        };
        poll();
        state.activeJobPoller = setInterval(poll, 1200);
      },
    }
  );
}

function openDbCreateModal({ networks, catalog, portStart, portEnd, suggestedPort, onDone }) {
  let selectedEngine = "mysql";
  let customNets = dbCustomNetworks(networks);
  const hasPortPool = Boolean(portStart && portEnd);

  openModal(
    "创建原生数据库主机",
    `
      <form id="db-create-form">
        <div class="field">
          <label>数据库引擎 *</label>
          <div class="db-engine-grid" id="dbc-engines">
            ${["mysql", "mongo", "postgres"]
              .map((eng) => {
                const meta = DB_ENGINE_META[eng];
                return `
                  <button type="button" class="db-engine-option ${eng === selectedEngine ? "active" : ""}" data-dbc-eng="${eng}">
                    <div class="row-between">
                      <strong>${esc(meta.label)}</strong>
                      <span class="mono small muted">:${meta.defaultPort}</span>
                    </div>
                    <span class="small muted">默认管理员 ${esc(meta.adminUser)}</span>
                  </button>
                `;
              })
              .join("")}
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label>版本标签 (ARM64 / aarch64) *</label>
            <input id="dbc-tag" type="text" class="mono" required value="${esc(dbCatalogDefaultTag(catalog, selectedEngine))}" placeholder="例如 8.4 / 17-alpine" />
            <div class="chip-list" id="dbc-tag-chips" style="margin-top:6px"></div>
          </div>
          <div class="field">
            <label>重启策略</label>
            <select id="dbc-restart">
              <option value="unless-stopped" selected>unless-stopped（推荐）</option>
              <option value="always">always</option>
              <option value="on-failure">on-failure</option>
              <option value="no">no</option>
            </select>
          </div>
        </div>

        <div class="field">
          <div class="row-between" style="margin-bottom:4px">
            <label style="margin:0">绑定 Docker 网络 * <span class="muted small">（仅支持用户自定义 bridge 网络）</span></label>
            <button type="button" class="btn btn-xs" id="dbc-toggle-net">+ 新建网络</button>
          </div>
          <select id="dbc-net" required></select>
          <div id="dbc-net-hint" class="small muted" style="margin-top:4px"></div>
          <div id="dbc-inline-net" class="db-inline-box hidden">
            <div class="small" style="font-weight:600;margin-bottom:6px">快速创建自定义 Docker Bridge 网络</div>
            <div class="row" style="gap:8px;flex-wrap:nowrap">
              <input id="dbc-new-net-name" type="text" class="mono" placeholder="例如 app-net 或 backend-net" style="flex:1" />
              <button type="button" class="btn btn-sm btn-primary" id="dbc-new-net-btn">创建并选中</button>
              <button type="button" class="btn btn-sm" id="dbc-new-net-cancel">取消</button>
            </div>
            <div id="dbc-new-net-err" class="small" style="color:var(--danger);margin-top:4px"></div>
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label>网络内 Hostname * <span class="muted small">（同网络唯一）</span></label>
            <input id="dbc-hostname" type="text" class="mono" required pattern="[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?" placeholder="例如 mysql-main / pg-core" />
            <div class="small muted">小写字母、数字或连字符，同一网络内容器可直接通过该主机名解析连接</div>
          </div>
          <div class="field">
            <label>实例显示名称（可选）</label>
            <input id="dbc-name" type="text" placeholder="留空默认使用 Hostname" />
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label>初始数据库名称（可选）</label>
            <input id="dbc-init-db" type="text" class="mono" placeholder="例如 app_db" />
          </div>
          <div class="field">
            <label>管理员密码（可选）</label>
            <input id="dbc-pass" type="password" minlength="8" maxlength="128" autocomplete="new-password" placeholder="留空则自动生成强随机密码" />
          </div>
        </div>

        <div class="db-inline-box" style="margin-top:0;margin-bottom:14px">
          <div class="row-between">
            <label class="inline-check" style="font-weight:600">
              <input type="checkbox" id="dbc-expose" ${hasPortPool ? "" : "disabled"} />
              映射到宿主机 <span class="mono">127.0.0.1</span> 端口（可选）
            </label>
            <span class="small muted mono">${hasPortPool ? `端口池 ${portStart}–${portEnd}` : "未分配用户端口池"}</span>
          </div>
          <div id="dbc-port-wrap" class="hidden" style="margin-top:10px">
            <div class="grid-2" style="align-items:center">
              <div class="field" style="margin-bottom:0">
                <label>宿主机端口 (${esc(portStart || "")}–${esc(portEnd || "")})</label>
                <input id="dbc-port" type="number" class="mono" min="${esc(portStart || 1024)}" max="${esc(portEnd || 65535)}" value="${esc(suggestedPort || portStart || "")}" />
              </div>
              <div class="small muted" style="padding-top:16px">
                绑定 <span class="mono">127.0.0.1:&lt;port&gt;</span>，便于本地工具通过 SSH 隧道连接，不暴露公网。
              </div>
            </div>
          </div>
        </div>

        <div id="dbc-err" class="small" style="color:var(--danger);min-height:18px;margin-bottom:8px"></div>
        <div class="row-end">
          <button type="button" class="btn" id="dbc-cancel">取消</button>
          <button type="submit" class="btn btn-primary" id="dbc-submit">创建数据库主机</button>
        </div>
      </form>
    `,
    {
      size: "lg",
      onMount: (body) => {
        const tagInput = document.getElementById("dbc-tag");
        const chipsBox = document.getElementById("dbc-tag-chips");
        const netSelect = document.getElementById("dbc-net");
        const netHint = document.getElementById("dbc-net-hint");
        const inlineNetBox = document.getElementById("dbc-inline-net");
        const exposeChk = document.getElementById("dbc-expose");
        const portWrap = document.getElementById("dbc-port-wrap");
        const portInput = document.getElementById("dbc-port");
        const hostnameInput = document.getElementById("dbc-hostname");
        const errEl = document.getElementById("dbc-err");

        const renderTagChips = () => {
          const presets = dbCatalogPresets(catalog, selectedEngine);
          const cur = tagInput.value.trim();
          chipsBox.innerHTML = presets
            .map(
              (t) =>
                `<span class="chip chip-action ${cur === t ? "active" : ""}" data-dbc-tag="${esc(t)}">${esc(t)}</span>`
            )
            .join("");
          chipsBox.querySelectorAll("[data-dbc-tag]").forEach((chip) => {
            chip.onclick = () => {
              tagInput.value = chip.dataset.dbcTag;
              renderTagChips();
            };
          });
        };

        const renderNetworkSelect = (preferName = "") => {
          const prev = preferName || netSelect.value;
          if (customNets.length === 0) {
            netSelect.innerHTML = `<option value="">暂无自定义网络，请先新建网络</option>`;
            netHint.innerHTML = `<span style="color:var(--warning)">默认 bridge / host / none 网络不支持 Docker 内置 DNS 主机名解析，请先点击右上角「+ 新建网络」。</span>`;
            inlineNetBox.classList.remove("hidden");
          } else {
            netSelect.innerHTML = customNets
              .map(
                (n) =>
                  `<option value="${esc(n.name)}" ${n.name === prev ? "selected" : ""}>${esc(n.name)}${n.subnet ? ` (${esc(n.subnet)})` : ""}</option>`
              )
              .join("");
            if (!netSelect.value && customNets[0]) netSelect.value = customNets[0].name;
            netHint.textContent = "同一 Docker 网络内的容器可通过所填 Hostname 直接连接此数据库。";
          }
        };

        body.querySelectorAll("[data-dbc-eng]").forEach((btn) => {
          btn.onclick = () => {
            const prevDefault = dbCatalogDefaultTag(catalog, selectedEngine);
            selectedEngine = btn.dataset.dbcEng;
            body.querySelectorAll("[data-dbc-eng]").forEach((b) =>
              b.classList.toggle("active", b.dataset.dbcEng === selectedEngine)
            );
            const curVal = tagInput.value.trim();
            if (!curVal || curVal === prevDefault || dbCatalogPresets(catalog, "mysql").includes(curVal) || dbCatalogPresets(catalog, "mongo").includes(curVal) || dbCatalogPresets(catalog, "postgres").includes(curVal)) {
              tagInput.value = dbCatalogDefaultTag(catalog, selectedEngine);
            }
            renderTagChips();
          };
        });

        tagInput.oninput = renderTagChips;
        hostnameInput.oninput = () => {
          const lower = hostnameInput.value.toLowerCase();
          if (hostnameInput.value !== lower) hostnameInput.value = lower;
        };

        exposeChk.onchange = () => {
          portWrap.classList.toggle("hidden", !exposeChk.checked);
        };

        document.getElementById("dbc-toggle-net").onclick = () => {
          inlineNetBox.classList.toggle("hidden");
          if (!inlineNetBox.classList.contains("hidden")) {
            document.getElementById("dbc-new-net-name").focus();
          }
        };
        document.getElementById("dbc-new-net-cancel").onclick = () => {
          inlineNetBox.classList.add("hidden");
          document.getElementById("dbc-new-net-err").textContent = "";
        };

        document.getElementById("dbc-new-net-btn").onclick = async () => {
          const nameEl = document.getElementById("dbc-new-net-name");
          const netErr = document.getElementById("dbc-new-net-err");
          const createNetBtn = document.getElementById("dbc-new-net-btn");
          const netName = nameEl.value.trim();
          netErr.textContent = "";
          if (!netName) {
            netErr.textContent = "请输入网络名称";
            return;
          }
          createNetBtn.disabled = true;
          createNetBtn.textContent = "创建中…";
          try {
            const res = await api(`/api/users/${targetSlug()}/docker/networks`, {
              method: "POST",
              body: { name: netName, driver: "bridge", subnet: "", gateway: "", internal: false },
            });
            const created = res?.network || {
              id: res?.id || "",
              short_id: res?.short_id || "",
              name: res?.name || netName,
              driver: res?.driver || "bridge",
              subnet: res?.subnet || "",
            };
            customNets = [created, ...customNets.filter((n) => n.name !== created.name)];
            renderNetworkSelect(created.name);
            nameEl.value = "";
            inlineNetBox.classList.add("hidden");
            toast(`已创建 Docker 网络 ${created.name}`);
          } catch (err) {
            netErr.textContent = err.message;
          } finally {
            createNetBtn.disabled = false;
            createNetBtn.textContent = "创建并选中";
          }
        };

        renderTagChips();
        renderNetworkSelect();
        document.getElementById("dbc-cancel").onclick = closeModal;

        document.getElementById("db-create-form").onsubmit = async (e) => {
          e.preventDefault();
          errEl.textContent = "";
          const dockerNetwork = netSelect.value.trim();
          const hostname = hostnameInput.value.trim().toLowerCase();
          if (!dockerNetwork) {
            errEl.textContent = "请先创建并选择一个自定义 Docker 网络";
            return;
          }
          if (!hostname || hostname === "localhost") {
            errEl.textContent = "请输入有效的 Hostname（不能为 localhost）";
            return;
          }
          const exposeHostPort = exposeChk.checked;
          const hostPort = exposeHostPort && portInput.value ? Number(portInput.value) : null;
          const adminPassword = document.getElementById("dbc-pass").value;
          if (adminPassword && adminPassword.length < 8) {
            errEl.textContent = "管理员密码至少需要 8 位字符";
            return;
          }

          const submitBtn = document.getElementById("dbc-submit");
          submitBtn.disabled = true;
          submitBtn.textContent = "提交中…";
          try {
            const res = await api(`/api/users/${targetSlug()}/databases`, {
              method: "POST",
              body: {
                engine: selectedEngine,
                tag: tagInput.value.trim(),
                docker_network: dockerNetwork,
                hostname,
                name: document.getElementById("dbc-name").value.trim(),
                initial_db: document.getElementById("dbc-init-db").value.trim(),
                admin_password: adminPassword,
                expose_host_port: exposeHostPort,
                host_port: hostPort,
                restart_policy: document.getElementById("dbc-restart").value,
              },
            });
            closeModal();
            openDbCreateProgressModal({
              jobId: res.job_id,
              instance: res.instance,
              onDone,
            });
          } catch (err) {
            errEl.textContent = err.message;
            submitBtn.disabled = false;
            submitBtn.textContent = "创建数据库主机";
          }
        };
      },
    }
  );
}

function openDbConnectionModal(inst) {
  openModal(`连接信息 · ${inst.name || inst.hostname}`, `<div class="muted">正在加载连接凭据…</div>`, {
    size: "lg",
    onMount: async (body) => {
      try {
        const res = await api(`/api/users/${targetSlug()}/databases/${inst.id}/connection`);
        const copyValues = [];
        const addCopyRow = (label, value, { isSecret = false } = {}) => {
          const idx = copyValues.length;
          copyValues.push(String(value ?? ""));
          return `
            <div class="db-cred-row">
              <span class="db-cred-label">${esc(label)}</span>
              <div class="db-cred-val" id="dbc-val-${idx}">${isSecret ? "••••••••••••" : esc(value || "-")}</div>
              <div class="db-cred-actions">
                ${isSecret ? `<button type="button" class="btn btn-xs" data-db-reveal="${idx}">显示</button>` : ""}
                <button type="button" class="btn btn-xs" data-db-copy="${idx}">复制</button>
              </div>
            </div>
          `;
        };

        const internal = res.internal || {};
        const external = res.external || null;

        body.innerHTML = `
          <div class="row" style="gap:8px;margin-bottom:12px">
            ${dbEngineBadge(res.engine)}
            <span class="chip">${esc(res.image)}</span>
            <span class="badge badge-info mono">网络 ${esc(internal.network || inst.docker_network)}</span>
          </div>

          <div class="db-cred-section">
            <div class="db-cred-section-head">
              <strong style="font-size:13.5px">管理员凭据</strong>
              <span class="small muted">密码仅存储在面板数据库，未输出至进程命令行</span>
            </div>
            ${addCopyRow("管理员账号", res.admin_user)}
            ${addCopyRow("管理员密码", res.admin_password, { isSecret: true })}
          </div>

          <div class="db-cred-section">
            <div class="db-cred-section-head">
              <strong style="font-size:13.5px">Docker 内网连接（同网络容器间推荐）</strong>
              <span class="badge mono">${esc(internal.network || "-")}</span>
            </div>
            ${addCopyRow("主机名 (Host)", internal.host)}
            ${addCopyRow("容器 IP / 端口", `${internal.container_ip || "-"}:${internal.port}`)}
            ${addCopyRow("内网连接 URI", internal.uri)}
            ${addCopyRow("Docker CLI", internal.cli)}
          </div>

          <div class="db-cred-section" style="margin-bottom:0">
            <div class="db-cred-section-head">
              <strong style="font-size:13.5px">宿主机端口 / SSH 隧道连接</strong>
              ${external ? `<span class="badge badge-success mono">${esc(external.host)}:${esc(external.port)}</span>` : `<span class="badge">未映射宿主机端口</span>`}
            </div>
            ${
              external
                ? `
                  ${addCopyRow("监听地址", `${external.host}:${external.port}`)}
                  ${addCopyRow("本地连接 URI", external.uri)}
                  ${addCopyRow("本地 CLI", external.cli)}
                  ${addCopyRow("SSH 隧道命令", external.ssh_tunnel)}
                `
                : `<div class="small muted">该实例仅绑定在 Docker 网络 <span class="mono">${esc(internal.network || inst.docker_network)}</span> 内部通信，未向宿主机 127.0.0.1 映射端口。</div>`
            }
          </div>

          <div class="row-end" style="margin-top:14px">
            <button type="button" class="btn btn-primary" id="db-conn-close">关闭</button>
          </div>
        `;

        body.querySelectorAll("[data-db-copy]").forEach((btn) => {
          btn.onclick = () => copyText(copyValues[Number(btn.dataset.dbCopy)] || "");
        });
        body.querySelectorAll("[data-db-reveal]").forEach((btn) => {
          let shown = false;
          btn.onclick = () => {
            shown = !shown;
            const idx = Number(btn.dataset.dbReveal);
            const valEl = document.getElementById(`dbc-val-${idx}`);
            if (valEl) valEl.textContent = shown ? copyValues[idx] || "" : "••••••••••••";
            btn.textContent = shown ? "隐藏" : "显示";
          };
        });
        document.getElementById("db-conn-close").onclick = closeModal;
      } catch (err) {
        body.innerHTML = `<p style="color:var(--danger);margin:0">${esc(err.message)}</p>`;
      }
    },
  });
}

function openDbLogsModal(inst) {
  openModal(
    `数据库日志 · ${inst.name || inst.hostname}`,
    `
      <div class="row-between" style="margin-bottom:10px">
        <div class="row">
          ${dbEngineBadge(inst.engine)}
          <span class="mono small muted">${esc(inst.container_name)}</span>
          <select id="dbl-tail" style="width:96px;padding:4px 8px">
            <option value="100">100 行</option>
            <option value="200" selected>200 行</option>
            <option value="500">500 行</option>
            <option value="1000">1000 行</option>
          </select>
        </div>
        <div class="row">
          <button class="btn btn-sm" id="dbl-refresh">刷新</button>
          <button class="btn btn-sm" id="dbl-copy">复制日志</button>
        </div>
      </div>
      <div id="dbl-box" class="terminal-box" style="min-height:260px;max-height:520px">加载中…</div>
    `,
    {
      size: "lg",
      onMount: () => {
        let latest = "";
        const load = async () => {
          const tail = document.getElementById("dbl-tail").value;
          const box = document.getElementById("dbl-box");
          try {
            const res = await api(
              `/api/users/${targetSlug()}/databases/${inst.id}/logs?tail=${encodeURIComponent(tail)}`
            );
            latest = res.logs || "";
            box.textContent = latest || "（暂无日志输出）";
            box.scrollTop = box.scrollHeight;
          } catch (err) {
            box.textContent = `加载失败：${err.message}`;
          }
        };
        document.getElementById("dbl-tail").onchange = load;
        document.getElementById("dbl-refresh").onclick = load;
        document.getElementById("dbl-copy").onclick = () => copyText(latest);
        load();
      },
    }
  );
}

function openDbDeleteModal(inst, onDone) {
  openModal(
    `删除数据库主机 · ${inst.name || inst.hostname}`,
    `
      <p style="margin:0 0 12px;color:var(--text-secondary)">
        确认移除数据库实例 <strong class="mono">${esc(inst.name || inst.hostname)}</strong>（网络 <span class="mono">${esc(inst.docker_network)}</span>，主机名 <span class="mono">${esc(inst.hostname)}</span>）？容器将被强制停止并删除。
      </p>
      <div class="db-subcard">
        <div class="small muted">宿主机持久化数据目录</div>
        <div class="mono small" style="margin-top:3px;word-break:break-all">${esc(inst.data_path || inst.data_subdir)}</div>
      </div>
      <div class="field">
        <label class="inline-check">
          <input type="checkbox" id="dbd-del-data" />
          同时永久删除宿主机持久化数据目录（默认保留以便后续恢复）
        </label>
      </div>
      <div id="dbd-warn" class="db-warn-box hidden">
        <strong>高危操作警告：</strong>勾选后将不可逆地清空 <span class="mono">${esc(inst.data_path || inst.data_subdir)}</span> 下的所有表数据与日志！
      </div>
      <div id="dbd-err" class="small" style="color:var(--danger);min-height:18px;margin-bottom:8px"></div>
      <div class="row-end">
        <button type="button" class="btn" id="dbd-cancel">取消</button>
        <button type="button" class="btn btn-danger" id="dbd-confirm">确认删除</button>
      </div>
    `,
    {
      size: "sm",
      onMount: () => {
        const chk = document.getElementById("dbd-del-data");
        const warn = document.getElementById("dbd-warn");
        const errEl = document.getElementById("dbd-err");
        chk.onchange = () => warn.classList.toggle("hidden", !chk.checked);
        document.getElementById("dbd-cancel").onclick = closeModal;
        document.getElementById("dbd-confirm").onclick = async () => {
          const btn = document.getElementById("dbd-confirm");
          errEl.textContent = "";
          btn.disabled = true;
          btn.textContent = "删除中…";
          try {
            const delData = chk.checked;
            await api(
              `/api/users/${targetSlug()}/databases/${inst.id}?delete_data=${delData ? "true" : "false"}`,
              { method: "DELETE" }
            );
            closeModal();
            toast(delData ? "数据库主机及数据目录已删除" : "数据库主机已删除（持久化数据目录已保留）");
            if (onDone) await onDone();
          } catch (err) {
            errEl.textContent = err.message;
            btn.disabled = false;
            btn.textContent = "确认删除";
          }
        };
      },
    }
  );
}

function openDbManageModal(inst, onDone) {
  let activeTab = "dbs"; // dbs | users
  let dbsList = [];
  let usersList = [];
  let showCreateUser = false;
  let grantTarget = null; // { user, host, auth_db }
  let resetTarget = null; // { user, host, auth_db }
  let pendingConfirm = null; // { message, onConfirm }
  const engine = inst.engine;
  const meta = DB_ENGINE_META[engine] || DB_ENGINE_META.mysql;

  openModal(
    `库内管理 · ${inst.name || inst.hostname}`,
    `
      <div class="row-between" style="margin-bottom:10px">
        <div class="row" style="gap:8px">
          ${dbEngineBadge(engine)}
          <span class="chip">${esc(inst.tag)}</span>
          <span class="badge badge-info mono">${esc(inst.docker_network)} / ${esc(inst.hostname)}</span>
        </div>
        <button type="button" class="btn btn-sm" id="dbm-refresh">刷新</button>
      </div>
      <div class="tabs">
        <button type="button" class="tab-btn active" data-dbm-tab="dbs">数据库 / Schema</button>
        <button type="button" class="tab-btn" data-dbm-tab="users">用户与权限</button>
      </div>
      <div id="dbm-confirm-slot"></div>
      <div id="dbm-pane">加载中…</div>
    `,
    {
      size: "lg",
      onMount: (body) => {
        const paneEl = document.getElementById("dbm-pane");
        const confirmSlot = document.getElementById("dbm-confirm-slot");

        const renderInlineConfirm = () => {
          if (!pendingConfirm) {
            confirmSlot.innerHTML = "";
            return;
          }
          confirmSlot.innerHTML = `
            <div class="db-warn-box row-between">
              <span>${esc(pendingConfirm.message)}</span>
              <div class="row" style="gap:6px">
                <button type="button" class="btn btn-xs" id="dbm-cfm-no">取消</button>
                <button type="button" class="btn btn-xs btn-danger" id="dbm-cfm-yes">确认执行</button>
              </div>
            </div>
          `;
          document.getElementById("dbm-cfm-no").onclick = () => {
            pendingConfirm = null;
            renderInlineConfirm();
          };
          document.getElementById("dbm-cfm-yes").onclick = async () => {
            const fn = pendingConfirm.onConfirm;
            const yesBtn = document.getElementById("dbm-cfm-yes");
            yesBtn.disabled = true;
            try {
              await fn();
              pendingConfirm = null;
              renderInlineConfirm();
            } catch (err) {
              toast(err.message, "err");
              yesBtn.disabled = false;
            }
          };
        };

        const syncTabButtons = () => {
          body.querySelectorAll("[data-dbm-tab]").forEach((t) => {
            t.classList.toggle("active", t.dataset.dbmTab === activeTab);
          });
        };

        const buildPrivilegesControl = (prefix) => {
          const customTokens = meta.customPrivileges || [];
          return `
            <div class="field">
              <div class="row-between" style="margin-bottom:4px">
                <label style="margin:0">权限配置</label>
                <select id="${prefix}-pmode" style="width:auto;padding:4px 8px">
                  <option value="profile" selected>快捷权限组 (推荐)</option>
                  <option value="custom">自定义细粒度权限</option>
                </select>
              </div>
              <div id="${prefix}-prof-wrap">
                <select id="${prefix}-prof">
                  <option value="read">只读 (read)</option>
                  <option value="read_write" selected>读写 (read_write)</option>
                  <option value="admin">库管理员 (admin)</option>
                </select>
              </div>
              <div id="${prefix}-cust-wrap" class="db-inline-box hidden">
                <div class="db-priv-grid">
                  ${customTokens
                    .map(
                      (tok) =>
                        `<label class="inline-check small" style="background:var(--surface);border:1px solid var(--border);padding:3px 8px;border-radius:7px">
                           <input type="checkbox" class="${prefix}-tok" value="${esc(tok)}" />
                           <span class="mono">${esc(tok)}</span>
                         </label>`
                    )
                    .join("")}
                </div>
              </div>
            </div>
          `;
        };

        const bindPrivilegesControl = (prefix) => {
          const modeSel = document.getElementById(`${prefix}-pmode`);
          const profWrap = document.getElementById(`${prefix}-prof-wrap`);
          const custWrap = document.getElementById(`${prefix}-cust-wrap`);
          if (modeSel) {
            modeSel.onchange = () => {
              const isCust = modeSel.value === "custom";
              profWrap.classList.toggle("hidden", isCust);
              custWrap.classList.toggle("hidden", !isCust);
            };
          }
          return () => {
            if (modeSel && modeSel.value === "custom") {
              return Array.from(paneEl.querySelectorAll(`.${prefix}-tok:checked`)).map((el) => el.value);
            }
            return document.getElementById(`${prefix}-prof`)?.value || "read_write";
          };
        };

        const loadAndRenderDbs = async () => {
          paneEl.innerHTML = `<div class="muted small">正在读取数据库列表…</div>`;
          try {
            const res = await api(`/api/users/${targetSlug()}/databases/${inst.id}/dbs`);
            dbsList = res.databases || [];
            renderDbsPane();
          } catch (err) {
            paneEl.innerHTML = `<div style="color:var(--danger)">${esc(err.message)}</div>`;
          }
        };

        const renderDbsPane = () => {
          paneEl.innerHTML = `
            <form id="dbm-create-db-form" class="db-subcard">
              <div class="small" style="font-weight:700;margin-bottom:8px">新建数据库 / Schema</div>
              <div class="row" style="align-items:flex-end">
                <div class="field" style="flex:1;min-width:170px;margin-bottom:0">
                  <label>数据库名称 *</label>
                  <input id="dbm-db-name" type="text" class="mono" required placeholder="例如 app_prod" />
                </div>
                ${
                  engine === "mysql"
                    ? `
                      <div class="field" style="width:140px;margin-bottom:0">
                        <label>字符集</label>
                        <input id="dbm-db-charset" type="text" class="mono" value="utf8mb4" />
                      </div>
                      <div class="field" style="width:185px;margin-bottom:0">
                        <label>排序规则</label>
                        <input id="dbm-db-collation" type="text" class="mono" value="utf8mb4_unicode_ci" />
                      </div>
                    `
                    : ""
                }
                <button type="submit" class="btn btn-primary" id="dbm-db-create-btn">创建数据库</button>
              </div>
              <div id="dbm-db-err" class="small" style="color:var(--danger);margin-top:6px"></div>
            </form>

            ${
              dbsList.length === 0
                ? `<div class="empty-state"><div class="small">暂无数据库</div></div>`
                : `<div class="table-wrap">
                     <table>
                       <thead>
                         <tr>
                           <th>数据库名</th>
                           <th>${engine === "mysql" ? "字符集 / 排序规则" : engine === "postgres" ? "所有者 / 编码" : "大小"}</th>
                           ${engine === "postgres" ? "<th>体积</th>" : ""}
                           <th>类型</th>
                           <th style="text-align:right">操作</th>
                         </tr>
                       </thead>
                       <tbody>
                         ${dbsList
                           .map((d, idx) => {
                             const col2 =
                               engine === "mysql"
                                 ? `${esc(d.charset || "-")} / ${esc(d.collation || "-")}`
                                 : engine === "postgres"
                                   ? `${esc(d.owner || "-")} (${esc(d.charset || "UTF8")})`
                                   : d.size_bytes != null
                                     ? esc(fmtBytes(d.size_bytes))
                                     : "-";
                             return `
                               <tr>
                                 <td class="mono" style="font-weight:700">${esc(d.name)}</td>
                                 <td class="mono small muted">${col2}</td>
                                 ${engine === "postgres" ? `<td class="mono small tabular">${d.size_bytes != null ? esc(fmtBytes(d.size_bytes)) : "-"}</td>` : ""}
                                 <td>${d.system ? `<span class="badge badge-warning">系统内置</span>` : `<span class="badge badge-success">用户库</span>`}</td>
                                 <td style="text-align:right">
                                   <button type="button" class="btn btn-xs btn-danger-outline" data-db-drop="${idx}" ${d.system ? 'disabled title="系统内置库受保护，不可删除"' : ""}>删除</button>
                                 </td>
                               </tr>
                             `;
                           })
                           .join("")}
                       </tbody>
                     </table>
                   </div>`
            }
          `;

          document.getElementById("dbm-create-db-form").onsubmit = async (e) => {
            e.preventDefault();
            const errEl = document.getElementById("dbm-db-err");
            const btn = document.getElementById("dbm-db-create-btn");
            errEl.textContent = "";
            btn.disabled = true;
            try {
              await api(`/api/users/${targetSlug()}/databases/${inst.id}/dbs`, {
                method: "POST",
                body: {
                  database: document.getElementById("dbm-db-name").value.trim(),
                  charset: document.getElementById("dbm-db-charset")?.value.trim() || "utf8mb4",
                  collation: document.getElementById("dbm-db-collation")?.value.trim() || "utf8mb4_unicode_ci",
                },
              });
              toast("数据库已创建");
              await loadAndRenderDbs();
            } catch (err) {
              errEl.textContent = err.message;
              btn.disabled = false;
            }
          };

          paneEl.querySelectorAll("[data-db-drop]").forEach((btn) => {
            btn.onclick = () => {
              const d = dbsList[Number(btn.dataset.dbDrop)];
              if (!d || d.system) return;
              pendingConfirm = {
                message: `确认永久删除数据库 "${d.name}"？该库内所有集合/表数据将被清空。`,
                onConfirm: async () => {
                  await api(
                    `/api/users/${targetSlug()}/databases/${inst.id}/dbs/${encodeURIComponent(d.name)}`,
                    { method: "DELETE" }
                  );
                  toast(`已删除数据库 ${d.name}`);
                  await loadAndRenderDbs();
                },
              };
              renderInlineConfirm();
            };
          });
        };

        const loadAndRenderUsers = async () => {
          paneEl.innerHTML = `<div class="muted small">正在读取用户与权限列表…</div>`;
          try {
            const [uRes, dRes] = await Promise.all([
              api(`/api/users/${targetSlug()}/databases/${inst.id}/users`),
              dbsList.length > 0
                ? Promise.resolve({ databases: dbsList })
                : api(`/api/users/${targetSlug()}/databases/${inst.id}/dbs`).catch(() => ({ databases: [] })),
            ]);
            usersList = uRes.users || [];
            if (dRes.databases) dbsList = dRes.databases;
            renderUsersPane();
          } catch (err) {
            paneEl.innerHTML = `<div style="color:var(--danger)">${esc(err.message)}</div>`;
          }
        };

        const formatUserGrants = (u) => {
          if (engine === "mongo") {
            const roles = u.roles || [];
            if (roles.length === 0) return `<span class="small muted">无显式角色</span>`;
            return `<div class="db-grant-list">${roles
              .map((r) => {
                const text = typeof r === "string" ? r : `${r.db ? `${r.db}: ` : ""}${r.role || ""}`;
                return `<span class="db-grant-pill">${esc(text)}</span>`;
              })
              .join("")}</div>`;
          }
          const grants = u.grants || [];
          const flags = [];
          if (engine === "postgres") {
            if (u.superuser) flags.push(`<span class="badge badge-info">SUPERUSER</span>`);
            if (u.createdb) flags.push(`<span class="badge">CREATEDB</span>`);
            if (u.createrole) flags.push(`<span class="badge">CREATEROLE</span>`);
          }
          const grantHtml = grants.length
            ? grants
                .map((g) => {
                  const privText = Array.isArray(g.privileges) ? g.privileges.join(", ") : String(g.privileges || "");
                  return `<span class="db-grant-pill">${esc(g.database)}: ${esc(privText)}</span>`;
                })
                .join("")
            : `<span class="small muted">无库级授权</span>`;
          return `<div class="db-grant-list">${flags.join("")}${grantHtml}</div>`;
        };

        const renderUsersPane = () => {
          const dbSuggestions = dbsList.filter((d) => !d.system).map((d) => d.name);
          const dbHint = engine === "postgres" ? "留空仅创建角色，填写库名则授权（Postgres 不支持 * 通配符）" : "留空仅建用户；支持具体库名或 * 全局";

          paneEl.innerHTML = `
            <div class="row-between" style="margin-bottom:12px">
              <div class="small muted">管理库内普通用户、数据库权限及管理员密码同步</div>
              <div class="row" style="gap:6px">
                <button type="button" class="btn btn-sm" id="dbm-reset-admin-btn">重置管理员密码 (${esc(inst.admin_user)})</button>
                <button type="button" class="btn btn-sm btn-primary" id="dbm-toggle-create-user">${showCreateUser ? "收起建用户表单" : "+ 新建用户"}</button>
              </div>
            </div>

            ${
              showCreateUser
                ? `
                  <form id="dbm-cu-form" class="db-subcard">
                    <div class="small" style="font-weight:700;margin-bottom:8px">新建数据库用户</div>
                    <div class="grid-2">
                      <div class="field">
                        <label>用户名 *</label>
                        <input id="dbm-cu-user" type="text" class="mono" required placeholder="例如 app_user" />
                      </div>
                      <div class="field">
                        <label>密码 * <span class="muted small">(至少 8 位)</span></label>
                        <input id="dbm-cu-pass" type="password" minlength="8" maxlength="128" required autocomplete="new-password" />
                      </div>
                    </div>
                    <div class="grid-2">
                      ${
                        engine === "mysql"
                          ? `<div class="field"><label>允许来源主机 (Host)</label><input id="dbm-cu-host" type="text" class="mono" value="%" placeholder="%" /></div>`
                          : engine === "mongo"
                            ? `<div class="field"><label>认证数据库 (auth_db)</label><input id="dbm-cu-authdb" type="text" class="mono" value="admin" placeholder="admin 或业务库名" /></div>`
                            : `<div class="field"><label>登录权限</label><div class="small muted" style="padding-top:8px">自动授予 LOGIN 角色属性</div></div>`
                      }
                      <div class="field">
                        <label>初始授权数据库（可选）</label>
                        <input id="dbm-cu-db" type="text" class="mono" list="dbm-db-suggestions" placeholder="${engine === "postgres" ? "例如 app_db" : "例如 app_db 或 *"}" />
                        <datalist id="dbm-db-suggestions">
                          ${dbSuggestions.map((n) => `<option value="${esc(n)}"></option>`).join("")}
                          ${engine !== "postgres" ? `<option value="*"></option>` : ""}
                        </datalist>
                        <div class="small muted">${esc(dbHint)}</div>
                      </div>
                    </div>
                    ${buildPrivilegesControl("dbm-cu")}
                    <div id="dbm-cu-err" class="small" style="color:var(--danger);margin-bottom:6px"></div>
                    <div class="row-end">
                      <button type="button" class="btn btn-sm" id="dbm-cu-cancel">取消</button>
                      <button type="submit" class="btn btn-sm btn-primary" id="dbm-cu-submit">创建用户</button>
                    </div>
                  </form>
                `
                : ""
            }

            ${
              grantTarget
                ? `
                  <form id="dbm-gr-form" class="db-subcard">
                    <div class="row-between" style="margin-bottom:8px">
                      <strong class="small">权限变更 · <span class="mono">${esc(grantTarget.user)}${engine === "mysql" ? `@${esc(grantTarget.host || "%")}` : engine === "mongo" ? ` (${esc(grantTarget.auth_db || "admin")})` : ""}</span></strong>
                      <button type="button" class="btn btn-xs" id="dbm-gr-close">关闭</button>
                    </div>
                    <div class="grid-2">
                      <div class="field">
                        <label>操作类型</label>
                        <select id="dbm-gr-op">
                          <option value="grant" selected>授予权限 (Grant)</option>
                          <option value="revoke">回收权限 (Revoke)</option>
                        </select>
                      </div>
                      <div class="field">
                        <label>目标数据库 *</label>
                        <input id="dbm-gr-db" type="text" class="mono" list="dbm-db-suggestions" required placeholder="${engine === "postgres" ? "例如 app_db" : "例如 app_db 或 *"}" />
                      </div>
                    </div>
                    ${buildPrivilegesControl("dbm-gr")}
                    <div id="dbm-gr-err" class="small" style="color:var(--danger);margin-bottom:6px"></div>
                    <div class="row-end">
                      <button type="submit" class="btn btn-sm btn-primary" id="dbm-gr-submit">应用权限</button>
                    </div>
                  </form>
                `
                : ""
            }

            ${
              resetTarget
                ? `
                  <form id="dbm-rp-form" class="db-subcard">
                    <div class="row-between" style="margin-bottom:8px">
                      <strong class="small">重置密码 · <span class="mono">${esc(resetTarget.user)}${engine === "mysql" ? `@${esc(resetTarget.host || "%")}` : engine === "mongo" ? ` (${esc(resetTarget.auth_db || "admin")})` : ""}</span></strong>
                      <button type="button" class="btn btn-xs" id="dbm-rp-close">关闭</button>
                    </div>
                    <div class="row" style="align-items:flex-end">
                      <div class="field" style="flex:1;margin-bottom:0">
                        <label>新密码 * <span class="muted small">(至少 8 位)</span></label>
                        <input id="dbm-rp-pass" type="password" minlength="8" maxlength="128" required autocomplete="new-password" />
                      </div>
                      <button type="submit" class="btn btn-sm btn-primary" id="dbm-rp-submit">确认重置</button>
                    </div>
                    <div class="small muted" style="margin-top:6px">若重置主管理员账号密码，面板保存的连接凭据将自动同步更新。</div>
                    <div id="dbm-rp-err" class="small" style="color:var(--danger);margin-top:4px"></div>
                  </form>
                `
                : ""
            }

            ${
              usersList.length === 0
                ? `<div class="empty-state"><div class="small">暂无数据库用户</div></div>`
                : `<div class="table-wrap">
                     <table>
                       <thead>
                         <tr>
                           <th>用户${engine === "mysql" ? " / Host" : engine === "mongo" ? " / Auth DB" : ""}</th>
                           <th>权限 / 角色</th>
                           <th>类型</th>
                           <th style="text-align:right">操作</th>
                         </tr>
                       </thead>
                       <tbody>
                         ${usersList
                           .map(
                             (u, idx) => `
                             <tr>
                               <td>
                                 <div class="mono" style="font-weight:700">${esc(u.user)}</div>
                                 ${
                                   engine === "mysql"
                                     ? `<div class="mono small muted">@${esc(u.host || "%")}</div>`
                                     : engine === "mongo"
                                       ? `<div class="mono small muted">auth_db: ${esc(u.auth_db || "admin")}</div>`
                                       : ""
                                 }
                               </td>
                               <td>${formatUserGrants(u)}</td>
                               <td>${u.system ? `<span class="badge badge-warning">系统</span>` : `<span class="badge badge-info">用户</span>`}</td>
                               <td style="text-align:right;white-space:nowrap">
                                 <div class="row-end" style="gap:5px">
                                   ${!u.system ? `<button type="button" class="btn btn-xs" data-u-grant="${idx}">授权/回收</button>` : ""}
                                   <button type="button" class="btn btn-xs" data-u-reset="${idx}">改密</button>
                                   <button type="button" class="btn btn-xs btn-danger-outline" data-u-del="${idx}" ${u.system ? 'disabled title="系统内置用户受保护"' : ""}>删除</button>
                                 </div>
                               </td>
                             </tr>`
                           )
                           .join("")}
                       </tbody>
                     </table>
                   </div>`
            }
          `;

          document.getElementById("dbm-toggle-create-user").onclick = () => {
            showCreateUser = !showCreateUser;
            renderUsersPane();
          };

          document.getElementById("dbm-reset-admin-btn").onclick = () => {
            resetTarget = {
              user: inst.admin_user,
              host: "%",
              auth_db: "admin",
            };
            renderUsersPane();
          };

          if (showCreateUser) {
            const getCuPrivs = bindPrivilegesControl("dbm-cu");
            document.getElementById("dbm-cu-cancel").onclick = () => {
              showCreateUser = false;
              renderUsersPane();
            };
            document.getElementById("dbm-cu-form").onsubmit = async (e) => {
              e.preventDefault();
              const errEl = document.getElementById("dbm-cu-err");
              const btn = document.getElementById("dbm-cu-submit");
              const privs = getCuPrivs();
              if (Array.isArray(privs) && privs.length === 0) {
                errEl.textContent = "请至少选择一项自定义权限";
                return;
              }
              errEl.textContent = "";
              btn.disabled = true;
              try {
                await api(`/api/users/${targetSlug()}/databases/${inst.id}/users`, {
                  method: "POST",
                  body: {
                    db_user: document.getElementById("dbm-cu-user").value.trim(),
                    db_password: document.getElementById("dbm-cu-pass").value,
                    host: document.getElementById("dbm-cu-host")?.value.trim() || "%",
                    auth_db: document.getElementById("dbm-cu-authdb")?.value.trim() || "admin",
                    database: document.getElementById("dbm-cu-db").value.trim(),
                    privileges: privs,
                  },
                });
                toast("数据库用户已创建");
                showCreateUser = false;
                await loadAndRenderUsers();
              } catch (err) {
                errEl.textContent = err.message;
                btn.disabled = false;
              }
            };
          }

          if (grantTarget) {
            const getGrPrivs = bindPrivilegesControl("dbm-gr");
            document.getElementById("dbm-gr-close").onclick = () => {
              grantTarget = null;
              renderUsersPane();
            };
            document.getElementById("dbm-gr-form").onsubmit = async (e) => {
              e.preventDefault();
              const errEl = document.getElementById("dbm-gr-err");
              const btn = document.getElementById("dbm-gr-submit");
              const privs = getGrPrivs();
              if (Array.isArray(privs) && privs.length === 0) {
                errEl.textContent = "请至少选择一项自定义权限";
                return;
              }
              errEl.textContent = "";
              btn.disabled = true;
              try {
                await api(`/api/users/${targetSlug()}/databases/${inst.id}/users/grants`, {
                  method: "POST",
                  body: {
                    db_user: grantTarget.user,
                    host: grantTarget.host || "%",
                    auth_db: grantTarget.auth_db || "admin",
                    database: document.getElementById("dbm-gr-db").value.trim(),
                    privileges: privs,
                    op: document.getElementById("dbm-gr-op").value,
                  },
                });
                toast("权限已更新");
                grantTarget = null;
                await loadAndRenderUsers();
              } catch (err) {
                errEl.textContent = err.message;
                btn.disabled = false;
              }
            };
          }

          if (resetTarget) {
            document.getElementById("dbm-rp-close").onclick = () => {
              resetTarget = null;
              renderUsersPane();
            };
            document.getElementById("dbm-rp-form").onsubmit = async (e) => {
              e.preventDefault();
              const errEl = document.getElementById("dbm-rp-err");
              const btn = document.getElementById("dbm-rp-submit");
              errEl.textContent = "";
              btn.disabled = true;
              try {
                const res = await api(`/api/users/${targetSlug()}/databases/${inst.id}/users/reset-password`, {
                  method: "POST",
                  body: {
                    db_user: resetTarget.user,
                    host: resetTarget.host || "%",
                    auth_db: resetTarget.auth_db || "admin",
                    new_password: document.getElementById("dbm-rp-pass").value,
                  },
                });
                toast(res.synced_admin ? "管理员密码已重置并同步至面板连接信息" : "用户密码已重置");
                resetTarget = null;
                await loadAndRenderUsers();
              } catch (err) {
                errEl.textContent = err.message;
                btn.disabled = false;
              }
            };
          }

          paneEl.querySelectorAll("[data-u-grant]").forEach((btn) => {
            btn.onclick = () => {
              const u = usersList[Number(btn.dataset.uGrant)];
              if (!u) return;
              grantTarget = { user: u.user, host: u.host || "%", auth_db: u.auth_db || "admin" };
              resetTarget = null;
              renderUsersPane();
            };
          });

          paneEl.querySelectorAll("[data-u-reset]").forEach((btn) => {
            btn.onclick = () => {
              const u = usersList[Number(btn.dataset.uReset)];
              if (!u) return;
              resetTarget = { user: u.user, host: u.host || "%", auth_db: u.auth_db || "admin" };
              grantTarget = null;
              renderUsersPane();
            };
          });

          paneEl.querySelectorAll("[data-u-del]").forEach((btn) => {
            btn.onclick = () => {
              const u = usersList[Number(btn.dataset.uDel)];
              if (!u || u.system) return;
              pendingConfirm = {
                message: `确认删除数据库用户 "${u.user}"？删除后使用该账号的应用将无法认证。`,
                onConfirm: async () => {
                  const qs = new URLSearchParams({
                    host: u.host || "%",
                    auth_db: u.auth_db || "admin",
                  });
                  await api(
                    `/api/users/${targetSlug()}/databases/${inst.id}/users/${encodeURIComponent(u.user)}?${qs.toString()}`,
                    { method: "DELETE" }
                  );
                  toast(`已删除用户 ${u.user}`);
                  await loadAndRenderUsers();
                },
              };
              renderInlineConfirm();
            };
          });
        };

        const loadCurrentTab = () => {
          pendingConfirm = null;
          renderInlineConfirm();
          syncTabButtons();
          if (activeTab === "dbs") loadAndRenderDbs();
          else loadAndRenderUsers();
        };

        body.querySelectorAll("[data-dbm-tab]").forEach((tab) => {
          tab.onclick = () => {
            activeTab = tab.dataset.dbmTab;
            loadCurrentTab();
          };
        });
        document.getElementById("dbm-refresh").onclick = loadCurrentTab;
        loadCurrentTab();
      },
      onClose: () => {
        if (onDone) onDone();
      },
    }
  );
}

async function viewDatabases(main) {
  const u = state.targetProfile;
  const data = await api(`/api/users/${targetSlug()}/databases`);
  const dockerStatus = data.docker_status || {};
  const isDockerReady = dockerStatus.status === "ready";
  const networks = data.networks || [];
  const customNets = dbCustomNetworks(networks);
  const catalog = data.catalog || {};
  const portStart = data.port_start;
  const portEnd = data.port_end;
  const suggestedPort = data.suggested_port;
  const instances = data.instances || [];
  const isSuspended = u?.status === "suspended";

  const totalCount = instances.length;
  const runningCount = instances.filter((x) => x.status === "running").length;
  const mysqlCount = instances.filter((x) => x.engine === "mysql").length;
  const mongoCount = instances.filter((x) => x.engine === "mongo").length;
  const pgCount = instances.filter((x) => x.engine === "postgres").length;
  const exposedCount = instances.filter((x) => x.host_port != null).length;

  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>原生数据库 ${statusBadge(dockerStatus.status || "not_initialized")}</h2>
        <p class="page-sub">
          基于每用户 Rootless Docker 网络部署 MySQL / MongoDB / PostgreSQL · 同网络内 hostname 唯一 · 持久化数据托管
        </p>
      </div>
      <div class="row">
        <button class="btn btn-sm" id="db-refresh">刷新</button>
        <button class="btn btn-sm" id="db-goto-docker">Docker 网络</button>
        <button class="btn btn-sm btn-primary" id="db-create-btn" ${!isDockerReady || isSuspended ? "disabled" : ""}>+ 创建数据库主机</button>
      </div>
    </div>

    ${
      !isDockerReady
        ? `<div class="card">
             <div class="empty-state" style="padding:26px 18px">
               <div class="empty-state-title">${dockerStatus.installed ? "Rootless Docker 服务当前未运行" : "尚未初始化 Rootless Docker 服务"}</div>
               <div class="small">${dockerStatus.installed ? "启动用户态 Docker 服务后即可创建、启停并管理原生数据库主机。" : "一键初始化独立的用户态 Docker 引擎与网络环境后，即可创建 MySQL / MongoDB / PostgreSQL 主机。"}</div>
               <div class="row" style="margin-top:10px">
                 <button class="btn btn-primary" id="db-docker-cta" ${isSuspended ? "disabled" : ""}>${dockerStatus.installed ? "立即启动 Docker 服务" : "一键初始化 Docker"}</button>
                 <button class="btn" id="db-docker-goto">前往 Docker 管理</button>
               </div>
               ${dockerStatus.error ? `<div class="small" style="color:var(--danger);margin-top:6px">${esc(dockerStatus.error)}</div>` : ""}
             </div>
           </div>`
        : ""
    }

    <div class="grid-4">
      <div class="stat-card">
        <div class="stat-label">实例总数</div>
        <div class="stat-value tabular">${totalCount}</div>
        <div class="stat-sub">MySQL ${mysqlCount} · Mongo ${mongoCount} · PG ${pgCount}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">运行中实例</div>
        <div class="stat-value tabular" style="color:${runningCount > 0 ? "var(--success)" : "var(--text)"}">${runningCount} <span class="muted" style="font-weight:500">/ ${totalCount}</span></div>
        <div class="stat-sub">${isDockerReady ? "Docker 引擎就绪" : "等待 Docker 就绪"}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">自定义 Docker 网络</div>
        <div class="stat-value tabular">${customNets.length}</div>
        <div class="stat-sub">支持同网络内 hostname 服务发现</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">已映射宿主机端口</div>
        <div class="stat-value tabular">${exposedCount}</div>
        <div class="stat-sub mono">${portStart && portEnd ? `端口池 ${portStart}–${portEnd}` : "仅 Docker 内网通信"}</div>
      </div>
    </div>

    <div class="toolbar">
      <div class="seg-tabs">
        ${[
          ["all", "全部", totalCount],
          ["mysql", "MySQL", mysqlCount],
          ["mongo", "MongoDB", mongoCount],
          ["postgres", "PostgreSQL", pgCount],
        ]
          .map(
            ([k, lbl, cnt]) =>
              `<button class="seg-btn ${state.databaseEngineFilter === k ? "active" : ""}" data-db-eng="${k}">
                 ${lbl} <span class="seg-count">${cnt}</span>
               </button>`
          )
          .join("")}
      </div>
      <div class="row">
        <input id="db-search" class="search-input" type="text" placeholder="搜索名称 / hostname / 网络…" value="${esc(state.databaseQuery)}" />
      </div>
    </div>

    <div class="card card-tight" id="db-table-wrap"></div>
  `;

  const tableWrap = document.getElementById("db-table-wrap");

  const renderInstancesTable = () => {
    const q = (state.databaseQuery || "").trim().toLowerCase();
    const engFilter = state.databaseEngineFilter || "all";
    const filtered = instances.filter((inst) => {
      if (engFilter !== "all" && inst.engine !== engFilter) return false;
      if (q) {
        const hay = `${inst.name} ${inst.hostname} ${inst.docker_network} ${inst.image} ${inst.container_name} ${inst.host_port || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      tableWrap.innerHTML = `
        <div class="empty-state">
          <div class="empty-state-title">${q || engFilter !== "all" ? "没有匹配的数据库实例" : "暂无数据库主机"}</div>
          <div class="small">${
            q || engFilter !== "all"
              ? "请尝试切换引擎筛选或清空搜索关键词。"
              : isDockerReady
                ? "点击右上角「+ 创建数据库主机」，在指定 Docker 网络中快速部署 MySQL、MongoDB 或 PostgreSQL。"
                : "请先启动或初始化 Rootless Docker 服务。"
          }</div>
          ${
            !q && engFilter === "all" && isDockerReady && !isSuspended
              ? `<button class="btn btn-primary btn-sm" id="db-empty-create" style="margin-top:6px">+ 创建第一个数据库主机</button>`
              : ""
          }
        </div>
      `;
      const emptyBtn = document.getElementById("db-empty-create");
      if (emptyBtn) {
        emptyBtn.onclick = () =>
          openDbCreateModal({
            networks,
            catalog,
            portStart,
            portEnd,
            suggestedPort,
            onDone: () => viewDatabases(main),
          });
      }
      return;
    }

    tableWrap.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>实例 / Hostname</th>
              <th>引擎与镜像标签</th>
              <th>Docker 网络</th>
              <th>状态</th>
              <th>端口与持久化数据目录</th>
              <th style="text-align:right">操作</th>
            </tr>
          </thead>
          <tbody>
            ${filtered
              .map((inst) => {
                const isRunning = inst.status === "running";
                const isCreating = inst.status === "creating";
                const portHtml =
                  inst.host_port != null
                    ? `<span class="port-pill">${esc(inst.bind_ip || "127.0.0.1")}:${esc(inst.host_port)} → ${esc(inst.container_port)}</span>`
                    : `<span class="badge">仅内网 :${esc(inst.container_port)}</span>`;
                return `
                  <tr>
                    <td>
                      <div class="row" style="gap:6px">
                        <strong class="mono">${esc(inst.name || inst.hostname)}</strong>
                        <span class="chip" title="Docker 网络内 DNS 主机名">host: ${esc(inst.hostname)}</span>
                      </div>
                      <div class="mono small muted">${esc(inst.container_name)}</div>
                    </td>
                    <td>
                      <div class="row" style="gap:6px">
                        ${dbEngineBadge(inst.engine)}
                        <span class="chip">${esc(inst.tag)}</span>
                      </div>
                    </td>
                    <td>
                      <div><span class="badge badge-info mono">${esc(inst.docker_network)}</span></div>
                      ${inst.network_ip ? `<div class="mono small muted" style="margin-top:3px">${esc(inst.network_ip)}</div>` : ""}
                    </td>
                    <td>${statusBadge(inst.status)}</td>
                    <td>
                      <div>${portHtml}</div>
                      <span class="mono small muted db-data-path" title="${esc(inst.data_path)}">${esc(inst.data_path || inst.data_subdir)}</span>
                    </td>
                    <td style="text-align:right;white-space:nowrap">
                      <div class="row-end" style="gap:5px">
                        <button class="btn btn-sm btn-primary" data-db-manage="${inst.id}" ${!isRunning || isSuspended ? 'disabled title="实例需处于运行中状态"' : ""}>库内管理</button>
                        <button class="btn btn-sm" data-db-conn="${inst.id}">连接信息</button>
                        ${
                          isRunning
                            ? `<button class="btn btn-sm" data-db-op="restart" data-id="${inst.id}" ${isSuspended ? "disabled" : ""}>重启</button>
                               <button class="btn btn-sm" data-db-op="stop" data-id="${inst.id}" ${isSuspended ? "disabled" : ""}>停止</button>`
                            : `<button class="btn btn-sm" data-db-op="start" data-id="${inst.id}" ${isCreating || isSuspended ? "disabled" : ""}>启动</button>`
                        }
                        <button class="btn btn-sm" data-db-logs="${inst.id}">日志</button>
                        <button class="btn btn-sm btn-danger-outline" data-db-del="${inst.id}" ${isCreating ? 'disabled title="正在创建中，请稍候"' : ""}>删除</button>
                      </div>
                    </td>
                  </tr>
                `;
              })
              .join("")}
          </tbody>
        </table>
      </div>
    `;

    tableWrap.querySelectorAll("[data-db-manage]").forEach((btn) => {
      btn.onclick = () => {
        const inst = instances.find((x) => x.id === Number(btn.dataset.dbManage));
        if (inst) openDbManageModal(inst, () => viewDatabases(main));
      };
    });

    tableWrap.querySelectorAll("[data-db-conn]").forEach((btn) => {
      btn.onclick = () => {
        const inst = instances.find((x) => x.id === Number(btn.dataset.dbConn));
        if (inst) openDbConnectionModal(inst);
      };
    });

    tableWrap.querySelectorAll("[data-db-op]").forEach((btn) => {
      btn.onclick = async () => {
        const id = Number(btn.dataset.id);
        const op = btn.dataset.dbOp;
        btn.disabled = true;
        try {
          await api(`/api/users/${targetSlug()}/databases/${id}/action`, {
            method: "POST",
            body: { op },
          });
          toast("数据库实例状态已更新");
          await viewDatabases(main);
        } catch (err) {
          toast(err.message, "err");
          btn.disabled = false;
        }
      };
    });

    tableWrap.querySelectorAll("[data-db-logs]").forEach((btn) => {
      btn.onclick = () => {
        const inst = instances.find((x) => x.id === Number(btn.dataset.dbLogs));
        if (inst) openDbLogsModal(inst);
      };
    });

    tableWrap.querySelectorAll("[data-db-del]").forEach((btn) => {
      btn.onclick = () => {
        const inst = instances.find((x) => x.id === Number(btn.dataset.dbDel));
        if (inst) openDbDeleteModal(inst, () => viewDatabases(main));
      };
    });
  };

  renderInstancesTable();

  main.querySelectorAll("[data-db-eng]").forEach((btn) => {
    btn.onclick = () => {
      state.databaseEngineFilter = btn.dataset.dbEng;
      main.querySelectorAll("[data-db-eng]").forEach((el) =>
        el.classList.toggle("active", el.dataset.dbEng === state.databaseEngineFilter)
      );
      renderInstancesTable();
    };
  });

  document.getElementById("db-search").oninput = (e) => {
    state.databaseQuery = e.target.value;
    renderInstancesTable();
  };
  document.getElementById("db-refresh").onclick = () => viewDatabases(main);
  document.getElementById("db-goto-docker").onclick = () => {
    state.dockerTab = "networks";
    navigateTo("docker");
  };

  const createBtn = document.getElementById("db-create-btn");
  if (createBtn) {
    createBtn.onclick = () =>
      openDbCreateModal({
        networks,
        catalog,
        portStart,
        portEnd,
        suggestedPort,
        onDone: () => viewDatabases(main),
      });
  }

  const dockerGotoBtn = document.getElementById("db-docker-goto");
  if (dockerGotoBtn) {
    dockerGotoBtn.onclick = () => navigateTo("docker");
  }

  const dockerCtaBtn = document.getElementById("db-docker-cta");
  if (dockerCtaBtn) {
    dockerCtaBtn.onclick = dockerStatus.installed
      ? async () => {
          dockerCtaBtn.disabled = true;
          try {
            await api(`/api/users/${targetSlug()}/docker/start`, { method: "POST" });
            toast("Docker 服务已启动");
            await viewDatabases(main);
          } catch (err) {
            toast(err.message, "err");
            dockerCtaBtn.disabled = false;
          }
        }
      : async () => {
          try {
            const res = await api(`/api/users/${targetSlug()}/docker/init`, { method: "POST" });
            openJobModal(res.job_id, "初始化 Docker", () => viewDatabases(main));
          } catch (err) {
            toast(err.message, "err");
          }
        };
  }
}

/* 5. Antigravity CLI */
function compareSemver(a, b) {
  const parse = (s) => {
    const [core, pre = ""] = String(s || "").replace(/^[vV]/, "").split("-", 2);
    const nums = core.split(".").map((n) => parseInt(n, 10) || 0);
    return [nums[0] || 0, nums[1] || 0, nums[2] || 0, pre ? 0 : 1, pre];
  };
  const ka = parse(a);
  const kb = parse(b);
  for (let i = 0; i < 4; i++) {
    if (ka[i] !== kb[i]) return ka[i] > kb[i] ? 1 : -1;
  }
  return ka[4].localeCompare(kb[4]);
}

function openAgyChangelogModal({ endpoint, currentVersion = "", latestVersion = "" }) {
  openModal(
    "Antigravity CLI 更新日志",
    `<div id="chg-wrap" class="small muted">正在加载版本说明…</div>`,
    {
      size: "lg",
      onMount: async () => {
        const wrap = document.getElementById("chg-wrap");
        try {
          const res = await api(endpoint);
          const entries = res.entries || [];
          if (entries.length === 0) {
            wrap.innerHTML = `<div class="empty-state"><div class="small">暂无更新日志</div></div>`;
            return;
          }
          wrap.className = "changelog-list";
          wrap.innerHTML = entries
            .map(
              (item) => `
              <div class="changelog-item">
                <div class="row">
                  <span class="mono" style="font-weight:700;font-size:14px">v${esc(item.version)}</span>
                  ${item.version === latestVersion ? '<span class="badge badge-info">官方最新</span>' : ""}
                  ${item.version === currentVersion ? '<span class="badge badge-success">当前安装</span>' : ""}
                </div>
                <div class="changelog-notes">${esc(item.notes || "")}</div>
              </div>`
            )
            .join("");
        } catch (err) {
          wrap.innerHTML = `<div style="color:var(--danger)">${esc(err.message)}</div>`;
        }
      },
    }
  );
}

async function viewAgy(main, { forceCheck = false } = {}) {
  const qs = forceCheck ? "?check_upstream=true&force_check=true" : "?check_upstream=true";
  const [info, cfg] = await Promise.all([
    api(`/api/users/${targetSlug()}/agy${qs}`),
    api(`/api/users/${targetSlug()}/agy/settings`),
  ]);
  const rc = info.remote_control || { status: "inactive", active: false, instance_name: "", url: "https://antigravity.google.com" };
  const uname = state.targetProfile.username;
  const cachedVers = info.available_versions || [];
  const latestVer = info.latest_version || "";
  const upstreamVer = info.upstream_version || "";
  const defaultVer = info.default_version || "";
  const autoUpdate = info.auto_update !== false;

  const versionOptions = [];
  if (upstreamVer || latestVer) {
    versionOptions.push({
      value: "latest",
      label: `官方最新版 (${upstreamVer || latestVer})`,
      semver: upstreamVer || latestVer,
    });
  } else {
    versionOptions.push({
      value: "latest",
      label: "官方最新版（在线获取）",
      semver: "",
    });
  }
  for (const v of cachedVers) {
    const tags = [];
    if (v === info.version) tags.push("当前");
    if (v === defaultVer) tags.push("平台默认");
    versionOptions.push({
      value: v,
      label: `v${v}${tags.length ? ` (${tags.join(" · ")})` : ""}`,
      semver: v,
    });
  }
  if (cachedVers.length === 0 && defaultVer) {
    versionOptions.push({
      value: "",
      label: `平台默认版本 (v${defaultVer})`,
      semver: defaultVer,
    });
  }

  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>Antigravity CLI ${statusBadge(info.status)}</h2>
        <p class="page-sub">安装路径 <span class="mono">${esc(info.binary_path || "~/.local/bin/agy")}</span></p>
      </div>
      <div class="row">
        ${
          info.installed && info.update_available && latestVer
            ? `<button class="btn btn-sm btn-primary" id="agy-upgrade-top">升级至 v${esc(latestVer)}</button>`
            : !info.installed
              ? `<button class="btn btn-sm btn-primary" id="agy-install-top">安装 CLI</button>`
              : ""
        }
        <button class="btn btn-sm" id="agy-check-up">检查更新</button>
        ${info.installed || cachedVers.length > 0 || defaultVer ? `<button class="btn btn-sm" id="agy-changelog">更新日志</button>` : ""}
        ${
          info.installed
            ? `<button class="btn btn-sm ${info.logged_in ? "" : "btn-primary"}" id="agy-login">${info.logged_in ? "重新认证" : "账号认证"}</button>`
            : ""
        }
        ${info.installed && info.logged_in ? `<button class="btn btn-sm btn-danger-outline" id="agy-logout">退出账号</button>` : ""}
      </div>
    </div>

    <div class="grid-3">
      <div class="stat-card">
        <div class="stat-label">CLI 版本</div>
        <div class="stat-value mono">${esc(info.version ? `v${info.version}` : "未安装")}</div>
        <div class="stat-sub row" style="gap:6px;margin-top:6px">
          ${
            info.installed && info.update_available && latestVer
              ? `<span class="badge badge-warning">可升级 v${esc(latestVer)}</span>`
              : info.installed && info.version
                ? `<span class="badge badge-success">已是最新</span>`
                : defaultVer
                  ? `<span class="badge">默认 v${esc(defaultVer)}</span>`
                  : ""
          }
          ${info.installed ? (autoUpdate ? '<span class="badge">自动更新开启</span>' : '<span class="badge badge-info">版本已锁定</span>') : ""}
        </div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Google 账号认证</div>
        <div class="stat-value">${info.logged_in ? '<span class="badge badge-success badge-dot">已登录</span>' : '<span class="badge">未登录</span>'}</div>
        ${info.account_info ? `<div class="stat-sub truncate" title="${esc(info.account_info)}">${esc(info.account_info)}</div>` : ""}
      </div>
      <div class="stat-card">
        <div class="stat-label">远程控制守护进程</div>
        <div class="stat-value">${rc.active ? '<span class="badge badge-success badge-dot">运行中</span>' : '<span class="badge">未开启</span>'}</div>
        ${rc.instance_name ? `<div class="stat-sub mono truncate" title="${esc(rc.instance_name)}">${esc(rc.instance_name)}</div>` : ""}
      </div>
    </div>

    <div class="card">
      <div class="row-between" style="margin-bottom:12px">
        <h3 style="margin:0">版本管理</h3>
        <div class="row">
          ${defaultVer ? `<span class="badge">平台默认 v${esc(defaultVer)}</span>` : ""}
          ${upstreamVer ? `<span class="badge badge-info">官方最新 v${esc(upstreamVer)}</span>` : ""}
          ${cachedVers.length > 0 ? `<span class="badge">本地已缓存 ${cachedVers.length} 个版本</span>` : ""}
        </div>
      </div>

      <div class="row" style="align-items:flex-end;margin-bottom:${info.installed ? "12px" : "0"}">
        <div class="field" style="flex:1;min-width:230px;margin-bottom:0">
          <label for="agy-ver-select">${info.installed ? "目标版本（升级 / 切换 / 回滚）" : "选择安装版本"}</label>
          <select id="agy-ver-select">
            ${versionOptions
              .map(
                (opt) =>
                  `<option value="${esc(opt.value)}" data-semver="${esc(opt.semver)}">${esc(opt.label)}</option>`
              )
              .join("")}
          </select>
        </div>
        <div class="field" style="margin-bottom:6px">
          <label class="inline-check">
            <input type="checkbox" id="agy-pin-check" ${!autoUpdate ? "checked" : ""} />
            锁定所选版本（关闭后台自动更新）
          </label>
        </div>
        <button class="btn btn-primary" id="agy-switch-ver">${info.installed ? "应用所选版本" : "安装所选版本"}</button>
        ${info.installed ? `<button class="btn" id="agy-fix-path">修复 PATH</button>` : ""}
      </div>

      ${
        info.installed
          ? `
        <div class="version-bar">
          <div>
            <div style="font-weight:600;font-size:13px">${autoUpdate ? "后台自动更新：已开启" : "后台自动更新：已关闭（版本锁定）"}</div>
            <div class="small muted">${
              autoUpdate
                ? "CLI 在日常运行期间会自动跟进官方新版本。"
                : "已锁定当前版本，CLI 与远程控制守护进程不会自动覆盖升级。"
            }</div>
          </div>
          <button class="btn btn-sm" id="agy-toggle-au">${autoUpdate ? "锁定当前版本" : "开启自动更新"}</button>
        </div>`
          : ""
      }
    </div>

    ${
      info.installed
        ? `
    <div class="card">
      <div class="row-between" style="margin-bottom:10px">
        <h3 style="margin:0">远程控制 (Remote Control)</h3>
        ${rc.active ? '<span class="badge badge-success badge-dot">在线</span>' : '<span class="badge">离线</span>'}
      </div>
      ${
        !info.logged_in
          ? `<p class="muted small" style="margin:0">完成上方账号认证后即可开启远程控制服务。</p>`
          : `
        <div class="row" style="align-items:flex-end">
          <div class="field" style="flex:1;min-width:220px;margin-bottom:0">
            <label for="agy-rc-name">实例名称（可选）</label>
            <input id="agy-rc-name" type="text" value="${esc(rc.instance_name || "")}" placeholder="${esc(uname)}-server" pattern="[A-Za-z0-9._-]{0,64}" ${rc.active ? "disabled" : ""} />
          </div>
          ${
            rc.active
              ? `<a class="btn btn-primary" href="${esc(rc.url || "https://antigravity.google.com")}" target="_blank" rel="noopener noreferrer">打开远程控制台 ↗</a>
                 <button class="btn btn-danger-outline" id="agy-rc-stop">停止服务</button>`
              : `<button class="btn btn-primary" id="agy-rc-start">开启远程控制</button>`
          }
        </div>
      `
      }
    </div>`
        : ""
    }

    <div class="card">
      <div class="row-between" style="margin-bottom:10px">
        <h3 style="margin:0">配置文件 (settings.json)</h3>
        <div class="row">
          <button class="btn btn-sm" id="agy-fmt">格式化</button>
          <button class="btn btn-sm" id="agy-merge">合并默认模板</button>
          <button class="btn btn-sm" id="agy-replace">重置为默认模板</button>
          <button class="btn btn-sm btn-primary" id="agy-save">保存</button>
        </div>
      </div>
      <textarea id="agy-editor" class="code-input">${esc(cfg.raw || "{}\n")}</textarea>
    </div>
  `;

  const triggerInstall = async ({ overwrite = false, version = "", pinVersion = null, title = "安装 Antigravity CLI" } = {}) => {
    try {
      const body = { overwrite, version };
      if (pinVersion !== null) body.pin_version = pinVersion;
      const res = await api(`/api/users/${targetSlug()}/agy/install`, {
        method: "POST",
        body,
      });
      openJobModal(res.job_id, title, () => viewAgy(main));
    } catch (err) {
      toast(err.message, "err");
    }
  };

  const verSelect = document.getElementById("agy-ver-select");
  const pinCheck = document.getElementById("agy-pin-check");
  if (verSelect && pinCheck) {
    verSelect.onchange = () => {
      const chosenSemver = verSelect.selectedOptions[0]?.dataset?.semver || "";
      if (chosenSemver && latestVer && compareSemver(chosenSemver, latestVer) < 0) {
        pinCheck.checked = true;
      }
    };
  }

  document.getElementById("agy-switch-ver").onclick = () => {
    const ver = verSelect.value;
    const label = ver === "latest" ? "官方最新版" : ver ? `v${ver}` : "平台默认版";
    triggerInstall({
      overwrite: true,
      version: ver,
      pinVersion: pinCheck.checked,
      title: info.installed ? `切换至 ${label}` : `安装 ${label}`,
    });
  };

  const upTopBtn = document.getElementById("agy-upgrade-top");
  if (upTopBtn) {
    upTopBtn.onclick = () =>
      triggerInstall({
        overwrite: true,
        version: "latest",
        pinVersion: false,
        title: `升级至 v${latestVer}`,
      });
  }

  const instTopBtn = document.getElementById("agy-install-top");
  if (instTopBtn) {
    instTopBtn.onclick = () =>
      triggerInstall({
        overwrite: false,
        version: defaultVer ? "" : "latest",
        title: "安装 Antigravity CLI",
      });
  }

  const fixPathBtn = document.getElementById("agy-fix-path");
  if (fixPathBtn) {
    fixPathBtn.onclick = () => triggerInstall({ overwrite: false, title: "修复 CLI 环境路径" });
  }

  document.getElementById("agy-check-up").onclick = async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    btn.textContent = "检查中…";
    try {
      await viewAgy(main, { forceCheck: true });
      toast("已刷新官方版本信息");
    } catch (err) {
      toast(err.message, "err");
      btn.disabled = false;
      btn.textContent = "检查更新";
    }
  };

  const chgBtn = document.getElementById("agy-changelog");
  if (chgBtn) {
    chgBtn.onclick = () =>
      openAgyChangelogModal({
        endpoint: `/api/users/${targetSlug()}/agy/changelog?limit=12`,
        currentVersion: info.version || "",
        latestVersion: upstreamVer || latestVer,
      });
  }

  const toggleAuBtn = document.getElementById("agy-toggle-au");
  if (toggleAuBtn) {
    toggleAuBtn.onclick = async () => {
      toggleAuBtn.disabled = true;
      try {
        await api(`/api/users/${targetSlug()}/agy/auto-update`, {
          method: "PUT",
          body: { enabled: !autoUpdate },
        });
        toast(!autoUpdate ? "已开启后台自动更新" : "已锁定当前版本");
        await viewAgy(main);
      } catch (err) {
        toast(err.message, "err");
        toggleAuBtn.disabled = false;
      }
    };
  }

  const startRemoteControl = async (name = "") => {
    const startBtn = document.getElementById("agy-rc-start");
    if (startBtn) {
      startBtn.disabled = true;
      startBtn.textContent = "启动中…";
    }
    try {
      await api(`/api/users/${targetSlug()}/agy/remote-control/start`, {
        method: "POST",
        body: { name: name.trim() },
      });
      toast("远程控制已开启");
      await viewAgy(main);
    } catch (err) {
      toast(err.message, "err");
      if (startBtn) {
        startBtn.disabled = false;
        startBtn.textContent = "开启远程控制";
      }
    }
  };

  const rcStartBtn = document.getElementById("agy-rc-start");
  if (rcStartBtn) {
    rcStartBtn.onclick = () => startRemoteControl(document.getElementById("agy-rc-name")?.value || "");
  }
  const rcStopBtn = document.getElementById("agy-rc-stop");
  if (rcStopBtn) {
    rcStopBtn.onclick = async () => {
      rcStopBtn.disabled = true;
      try {
        await api(`/api/users/${targetSlug()}/agy/remote-control/stop`, { method: "POST" });
        toast("远程控制已停止");
        await viewAgy(main);
      } catch (err) {
        toast(err.message, "err");
        rcStopBtn.disabled = false;
      }
    };
  }

  const loginBtn = document.getElementById("agy-login");
  if (loginBtn) {
    loginBtn.onclick = async () => {
      loginBtn.disabled = true;
      const origText = loginBtn.textContent;
      loginBtn.textContent = "获取链接…";
      let session;
      try {
        session = await api(`/api/users/${targetSlug()}/agy/login/start`, { method: "POST" });
      } catch (err) {
        toast(err.message, "err");
        loginBtn.disabled = false;
        loginBtn.textContent = origText;
        return;
      }
      loginBtn.disabled = false;
      loginBtn.textContent = origText;

      let completed = false;
      const sid = session.session_id;
      const slug = targetSlug();
      openModal(
        "Google 账号登录授权",
        `
          <form id="agy-auth-form">
            <p class="small muted" style="margin-top:0">1. 打开授权页面完成 Google 登录：</p>
            <div class="row" style="margin-bottom:10px">
              <a class="btn btn-primary" href="${esc(session.auth_url)}" target="_blank" rel="noopener noreferrer">打开授权页面 ↗</a>
              <button type="button" class="btn" id="al-copy-url">复制链接</button>
            </div>
            <div class="code-box small" style="margin-bottom:14px;max-height:78px">${esc(session.auth_url)}</div>
            <div class="field">
              <label for="al-code">2. 粘贴授权码或回调 URL</label>
              <input id="al-code" type="text" required autocomplete="off" placeholder="4/0A... 或 https://antigravity.google/oauth-callback?code=..." />
            </div>
            <div class="field">
              <label class="inline-check"><input type="checkbox" id="al-auto-rc" checked /> 登录完成后自动开启远程控制</label>
            </div>
            <div id="al-err" class="small" style="color:var(--danger);margin-bottom:10px"></div>
            <div class="row" style="justify-content:flex-end">
              <button type="button" class="btn" id="al-cancel">取消</button>
              <button type="submit" class="btn btn-primary" id="al-submit">完成认证</button>
            </div>
          </form>
        `,
        {
          backdropClose: false,
          onClose: () => {
            if (!completed) {
              api(`/api/users/${slug}/agy/login/cancel`, {
                method: "POST",
                body: { session_id: sid },
              }).catch(() => {});
            }
          },
          onMount: () => {
            document.getElementById("al-copy-url").onclick = () => copyText(session.auth_url);
            document.getElementById("al-cancel").onclick = closeModal;
            document.getElementById("agy-auth-form").onsubmit = async (e) => {
              e.preventDefault();
              const errEl = document.getElementById("al-err");
              const subBtn = document.getElementById("al-submit");
              const autoRc = document.getElementById("al-auto-rc").checked;
              errEl.textContent = "";
              subBtn.disabled = true;
              subBtn.textContent = "验证中…";
              try {
                const res = await api(`/api/users/${slug}/agy/login/complete`, {
                  method: "POST",
                  body: {
                    session_id: sid,
                    code: document.getElementById("al-code").value.trim(),
                  },
                });
                completed = true;
                closeModal();
                toast("账号认证成功");
                if (autoRc && !res.status?.remote_control?.active) {
                  await viewAgy(main);
                  await startRemoteControl(res.status?.remote_control?.instance_name || "");
                } else {
                  await viewAgy(main);
                }
              } catch (err) {
                errEl.textContent = `${err.message}（如需重试请关闭窗口后重新获取授权链接）`;
                subBtn.disabled = false;
                subBtn.textContent = "完成认证";
              }
            };
          },
        }
      );
    };
  }

  const logoutBtn = document.getElementById("agy-logout");
  if (logoutBtn) {
    logoutBtn.onclick = async () => {
      const { confirmed } = await confirmModal({
        title: "退出 CLI 账号",
        message: "确认退出当前账号并清除已保存的登录凭据？",
        confirmText: "退出账号",
        danger: true,
      });
      if (!confirmed) return;
      logoutBtn.disabled = true;
      try {
        await api(`/api/users/${targetSlug()}/agy/logout`, { method: "POST" });
        toast("已退出登录");
        await viewAgy(main);
      } catch (err) {
        toast(err.message, "err");
        logoutBtn.disabled = false;
      }
    };
  }

  const editor = document.getElementById("agy-editor");
  document.getElementById("agy-fmt").onclick = () => {
    try {
      editor.value = JSON.stringify(JSON.parse(editor.value), null, 2) + "\n";
    } catch (err) {
      toast(`JSON 格式错误：${err.message}`, "err");
    }
  };
  document.getElementById("agy-save").onclick = async () => {
    try {
      const res = await api(`/api/users/${targetSlug()}/agy/settings`, {
        method: "PUT",
        body: { raw: editor.value },
      });
      editor.value = res.raw;
      toast("配置已保存");
    } catch (err) {
      toast(err.message, "err");
    }
  };
  const applyTpl = async (mode) => {
    if (mode === "replace") {
      const { confirmed } = await confirmModal({
        title: "重置配置文件",
        message: "确认用全局默认模板覆盖当前 settings.json？",
        confirmText: "确认覆盖",
        danger: true,
      });
      if (!confirmed) return;
    }
    try {
      const res = await api(`/api/users/${targetSlug()}/agy/settings/apply-template`, {
        method: "POST",
        body: { mode },
      });
      editor.value = res.raw;
      toast(mode === "replace" ? "已重置为默认模板" : "已合并默认模板");
    } catch (err) {
      toast(err.message, "err");
    }
  };
  document.getElementById("agy-merge").onclick = () => applyTpl("merge");
  document.getElementById("agy-replace").onclick = () => applyTpl("replace");
}

/* 6. Admin Users */
function showLinkModal(title, url, expiresAt) {
  openModal(
    title,
    `
      <p class="small muted" style="margin-top:0">有效期至 ${esc(fmtTime(expiresAt))}（单次有效）</p>
      <div class="code-box" style="margin-bottom:14px">${esc(url)}</div>
      <div class="row" style="justify-content:flex-end">
        <button class="btn btn-primary" id="lnk-copy">复制链接</button>
        <button class="btn" id="lnk-done">关闭</button>
      </div>
    `,
    {
      onMount: () => {
        document.getElementById("lnk-copy").onclick = () => copyText(url);
        document.getElementById("lnk-done").onclick = closeModal;
      },
    }
  );
}

async function viewAdminUsers(main) {
  const { users } = await api("/api/admin/users");
  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>用户管理</h2>
        <p class="page-sub">管理账号生命周期、端口分配与代管工作台</p>
      </div>
      <div class="row">
        <button class="btn" id="au-import">同步系统用户</button>
        <button class="btn btn-primary" id="au-create">+ 创建用户</button>
      </div>
    </div>
    <div class="card card-tight">
      <div class="table-wrap">
        <table>
          <thead><tr><th>用户</th><th>角色</th><th>状态</th><th>端口段</th><th>密钥 / 路由</th><th>操作</th></tr></thead>
          <tbody>
            ${users
              .map(
                (u) => `
              <tr>
                <td>
                  <div class="mono" style="font-weight:600">${esc(u.username)}</div>
                  <div class="small muted">${esc(u.email || u.home_dir)}</div>
                </td>
                <td>${roleBadge(u.role)}</td>
                <td>${statusBadge(u.status)}</td>
                <td class="mono small tabular">${u.port_start ? `${u.port_start}–${u.port_end}` : "-"}</td>
                <td class="small tabular">${u.ssh_key_count} / ${u.route_count}</td>
                <td>
                  <div class="row">
                    <button class="btn btn-sm" data-manage="${esc(u.username)}">工作台</button>
                    <button class="btn btn-sm" data-edit="${esc(u.username)}">编辑</button>
                    ${
                      u.status === "unmanaged"
                        ? `<button class="btn btn-sm btn-primary" data-adopt="${esc(u.username)}">纳管</button>`
                        : ""
                    }
                    ${
                      u.status === "active" || u.status === "pending"
                        ? `<button class="btn btn-sm" data-reset="${esc(u.username)}">${u.status === "pending" ? "激活链接" : "重置密码"}</button>`
                        : ""
                    }
                    ${
                      u.role !== "superadmin" && u.username !== state.me.username
                        ? u.status === "suspended"
                          ? `<button class="btn btn-sm" data-resume="${esc(u.username)}">恢复</button>
                             <button class="btn btn-sm btn-danger" data-delete="${esc(u.username)}">删除</button>`
                          : `<button class="btn btn-sm btn-danger-outline" data-suspend="${esc(u.username)}">冻结</button>`
                        : ""
                    }
                  </div>
                </td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById("au-import").onclick = async () => {
    try {
      const res = await api("/api/admin/users/import", { method: "POST" });
      toast(res.imported.length > 0 ? `已同步 ${res.imported.length} 个系统用户` : "没有发现新的系统用户");
      await viewAdminUsers(main);
    } catch (err) {
      toast(err.message, "err");
    }
  };

  document.getElementById("au-create").onclick = () => {
    openModal(
      "创建新用户",
      `
        <form id="cu-form">
          <div class="grid-2">
            <div class="field"><label>用户名 *</label><input id="cu-user" type="text" pattern="[a-z][a-z0-9_-]{1,31}" required placeholder="alice" /></div>
            <div class="field">
              <label>角色</label>
              <select id="cu-role">
                <option value="user">普通用户</option>
                ${state.me.role === "superadmin" ? '<option value="admin">管理员</option>' : ""}
              </select>
            </div>
          </div>
          <div class="grid-2">
            <div class="field"><label>显示名称</label><input id="cu-name" type="text" placeholder="Alice" /></div>
            <div class="field"><label>邮箱（可选）</label><input id="cu-email" type="email" /></div>
          </div>
          <div class="grid-2">
            <div class="field"><label>起始端口（留空自动分配）</label><input id="cu-ps" type="number" min="1024" max="65535" /></div>
            <div class="field"><label>结束端口（留空自动分配）</label><input id="cu-pe" type="number" min="1024" max="65535" /></div>
          </div>
          <div class="row" style="justify-content:flex-end">
            <button type="button" class="btn" id="cu-cancel">取消</button>
            <button type="submit" class="btn btn-primary">创建并生成激活链接</button>
          </div>
        </form>
      `,
      {
        onMount: () => {
          document.getElementById("cu-cancel").onclick = closeModal;
          document.getElementById("cu-form").onsubmit = async (e) => {
            e.preventDefault();
            const ps = document.getElementById("cu-ps").value;
            const pe = document.getElementById("cu-pe").value;
            try {
              const res = await api("/api/admin/users", {
                method: "POST",
                body: {
                  username: document.getElementById("cu-user").value.trim(),
                  role: document.getElementById("cu-role").value,
                  display_name: document.getElementById("cu-name").value.trim(),
                  email: document.getElementById("cu-email").value.trim(),
                  port_start: ps ? Number(ps) : null,
                  port_end: pe ? Number(pe) : null,
                },
              });
              closeModal();
              showLinkModal(`用户 ${res.user.username} 已创建`, res.activation_url, res.expires_at);
              await viewAdminUsers(main);
            } catch (err) {
              toast(err.message, "err");
            }
          };
        },
      }
    );
  };

  main.querySelectorAll("[data-manage]").forEach((btn) => {
    btn.onclick = async () => {
      state.impersonate = btn.dataset.manage === state.me.username ? null : btn.dataset.manage;
      state.section = "overview";
      await renderShell();
    };
  });

  main.querySelectorAll("[data-edit]").forEach((btn) => {
    const u = users.find((x) => x.username === btn.dataset.edit);
    btn.onclick = () => {
      openModal(
        `编辑用户 · ${u.username}`,
        `
          <form id="eu-form">
            <div class="grid-2">
              <div class="field"><label>显示名称</label><input id="eu-name" type="text" value="${esc(u.display_name)}" /></div>
              <div class="field"><label>邮箱</label><input id="eu-email" type="email" value="${esc(u.email)}" /></div>
            </div>
            <div class="grid-2">
              <div class="field"><label>起始端口</label><input id="eu-ps" type="number" value="${esc(u.port_start ?? "")}" /></div>
              <div class="field"><label>结束端口</label><input id="eu-pe" type="number" value="${esc(u.port_end ?? "")}" /></div>
            </div>
            ${
              state.me.role === "superadmin" && u.role !== "superadmin"
                ? `<div class="field"><label>角色</label><select id="eu-role"><option value="user" ${u.role === "user" ? "selected" : ""}>普通用户</option><option value="admin" ${u.role === "admin" ? "selected" : ""}>管理员</option></select></div>`
                : ""
            }
            <div class="row" style="justify-content:flex-end">
              <button type="button" class="btn" id="eu-cancel">取消</button>
              <button type="submit" class="btn btn-primary">保存</button>
            </div>
          </form>
        `,
        {
          onMount: () => {
            document.getElementById("eu-cancel").onclick = closeModal;
            document.getElementById("eu-form").onsubmit = async (e) => {
              e.preventDefault();
              try {
                const body = {
                  display_name: document.getElementById("eu-name").value.trim(),
                  email: document.getElementById("eu-email").value.trim(),
                  port_start: Number(document.getElementById("eu-ps").value),
                  port_end: Number(document.getElementById("eu-pe").value),
                };
                const roleEl = document.getElementById("eu-role");
                if (roleEl) body.role = roleEl.value;
                await api(`/api/admin/users/${encodeURIComponent(u.username)}`, { method: "PATCH", body });
                toast("用户信息已更新");
                closeModal();
                await viewAdminUsers(main);
              } catch (err) {
                toast(err.message, "err");
              }
            };
          },
        }
      );
    };
  });

  main.querySelectorAll("[data-adopt]").forEach((btn) => {
    const uname = btn.dataset.adopt;
    btn.onclick = () => {
      openModal(
        `纳管系统用户 · ${uname}`,
        `
          <form id="ad-form">
            <div class="field">
              <label>角色</label>
              <select id="ad-role">
                <option value="user">普通用户</option>
                ${state.me.role === "superadmin" ? '<option value="admin">管理员</option>' : ""}
              </select>
            </div>
            <div class="row" style="justify-content:flex-end">
              <button type="button" class="btn" id="ad-cancel">取消</button>
              <button type="submit" class="btn btn-primary">纳管并生成激活链接</button>
            </div>
          </form>
        `,
        {
          size: "sm",
          onMount: () => {
            document.getElementById("ad-cancel").onclick = closeModal;
            document.getElementById("ad-form").onsubmit = async (e) => {
              e.preventDefault();
              try {
                const res = await api(`/api/admin/users/${encodeURIComponent(uname)}/adopt`, {
                  method: "POST",
                  body: { role: document.getElementById("ad-role").value },
                });
                closeModal();
                showLinkModal(`已纳管 ${uname}`, res.activation_url, res.expires_at);
                await viewAdminUsers(main);
              } catch (err) {
                toast(err.message, "err");
              }
            };
          },
        }
      );
    };
  });

  main.querySelectorAll("[data-reset]").forEach((btn) => {
    btn.onclick = async () => {
      const uname = btn.dataset.reset;
      try {
        const res = await api(`/api/admin/users/${encodeURIComponent(uname)}/reset-link`, { method: "POST" });
        showLinkModal(`${uname} 登录链接`, res.activation_url, res.expires_at);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  main.querySelectorAll("[data-suspend]").forEach((btn) => {
    btn.onclick = async () => {
      const uname = btn.dataset.suspend;
      const { confirmed } = await confirmModal({
        title: `冻结用户 ${uname}`,
        message: "冻结后将暂停该用户的 SSH 登录、容器服务与反向代理路由；家目录数据保留，可随时恢复。",
        confirmText: "冻结用户",
        danger: true,
      });
      if (!confirmed) return;
      try {
        await api(`/api/admin/users/${encodeURIComponent(uname)}/suspend`, { method: "POST" });
        toast(`已冻结 ${uname}`);
        await viewAdminUsers(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  main.querySelectorAll("[data-resume]").forEach((btn) => {
    btn.onclick = async () => {
      const uname = btn.dataset.resume;
      try {
        await api(`/api/admin/users/${encodeURIComponent(uname)}/resume`, { method: "POST" });
        toast(`已恢复 ${uname}`);
        await viewAdminUsers(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  main.querySelectorAll("[data-delete]").forEach((btn) => {
    const uname = btn.dataset.delete;
    btn.onclick = () => {
      openModal(
        `删除用户 · ${uname}`,
        `
          <p class="small" style="color:var(--danger);margin-top:0">将移除系统账号、家目录、SSH 密钥与反向代理配置，并释放端口段。</p>
          <form id="du-form">
            <div class="field"><label class="inline-check"><input type="checkbox" id="du-arch" checked /> 删除前归档备份家目录</label></div>
            <div class="field"><label>输入用户名 <span class="mono">${esc(uname)}</span> 确认</label><input id="du-confirm" type="text" required autocomplete="off" /></div>
            <div class="row" style="justify-content:flex-end">
              <button type="button" class="btn" id="du-cancel">取消</button>
              <button type="submit" class="btn btn-danger">确认删除</button>
            </div>
          </form>
        `,
        {
          size: "sm",
          onMount: () => {
            document.getElementById("du-cancel").onclick = closeModal;
            document.getElementById("du-form").onsubmit = async (e) => {
              e.preventDefault();
              const confirmName = document.getElementById("du-confirm").value.trim();
              const archive = document.getElementById("du-arch").checked;
              try {
                const res = await api(
                  `/api/admin/users/${encodeURIComponent(uname)}?confirm=${encodeURIComponent(confirmName)}&archive=${archive}`,
                  { method: "DELETE" }
                );
                toast(res.archive_path ? `已删除并归档至 ${res.archive_path}` : `已删除 ${uname}`);
                closeModal();
                await viewAdminUsers(main);
              } catch (err) {
                toast(err.message, "err");
              }
            };
          },
        }
      );
    };
  });
}

/* 7. Admin Domains */
async function viewAdminDomains(main) {
  const [{ domains }, { labels }] = await Promise.all([
    api("/api/domains"),
    api("/api/admin/reserved-labels"),
  ]);
  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>域名与证书</h2>
        <p class="page-sub">管理平台基础泛域名、源站证书与子域名保留词</p>
      </div>
      <button class="btn btn-primary" id="ad-add-dom">+ 添加基础域名</button>
    </div>
    <div class="card card-tight">
      ${
        domains.length === 0
          ? `<div class="empty-state"><div class="empty-state-title">暂无基础域名</div></div>`
          : `<div class="table-wrap">
               <table>
                 <thead><tr><th>域名</th><th>TLS 模式</th><th>证书到期</th><th>状态</th><th>操作</th></tr></thead>
                 <tbody>
                   ${domains
                     .map(
                       (d) => `
                     <tr>
                       <td class="mono" style="font-weight:600">${esc(d.domain)}</td>
                       <td>${statusBadge(d.tls_mode)}</td>
                       <td class="small muted">${esc(fmtTime(d.cert_expires_at))}</td>
                       <td>${d.enabled ? statusBadge("active") : statusBadge("stopped")}</td>
                       <td>
                         <div class="row">
                           <button class="btn btn-sm btn-primary" data-up-cert="${d.id}" data-dom="${esc(d.domain)}">配置证书</button>
                           <button class="btn btn-sm" data-tog-dom="${d.id}" data-en="${d.enabled ? 1 : 0}">${d.enabled ? "禁用" : "启用"}</button>
                           <button class="btn btn-sm btn-danger-outline" data-del-dom="${d.id}" data-dom="${esc(d.domain)}">删除</button>
                         </div>
                       </td>
                     </tr>`
                     )
                     .join("")}
                 </tbody>
               </table>
             </div>`
      }
    </div>
    <div class="card">
      <div class="row-between" style="margin-bottom:12px">
        <h3 style="margin:0">子域名保留词</h3>
        <form id="rl-form" class="row">
          <input id="rl-input" type="text" placeholder="添加保留词" style="width:160px" required />
          <button class="btn btn-sm btn-primary" type="submit">添加</button>
        </form>
      </div>
      <div class="chip-list">
        ${labels.map((l) => `<span class="chip">${esc(l)}<button data-del-lbl="${esc(l)}" title="移除">×</button></span>`).join("")}
      </div>
    </div>
  `;

  document.getElementById("ad-add-dom").onclick = () => {
    openModal(
      "添加基础域名",
      `
        <form id="dom-form">
          <div class="field"><label>域名</label><input id="df-dom" type="text" required placeholder="example.com" /></div>
          <div class="row" style="justify-content:flex-end">
            <button type="button" class="btn" id="df-cancel">取消</button>
            <button type="submit" class="btn btn-primary">添加</button>
          </div>
        </form>
      `,
      {
        size: "sm",
        onMount: () => {
          document.getElementById("df-cancel").onclick = closeModal;
          document.getElementById("dom-form").onsubmit = async (e) => {
            e.preventDefault();
            try {
              await api("/api/admin/domains", {
                method: "POST",
                body: { domain: document.getElementById("df-dom").value.trim() },
              });
              toast("基础域名已添加");
              closeModal();
              await viewAdminDomains(main);
            } catch (err) {
              toast(err.message, "err");
            }
          };
        },
      }
    );
  };

  main.querySelectorAll("[data-up-cert]").forEach((btn) => {
    btn.onclick = () => {
      const dom = btn.dataset.dom;
      openModal(
        `配置源站证书 · ${dom}`,
        `
          <form id="cert-form">
            <p class="small muted" style="margin-top:0">更新后将自动应用至该域名下的所有 HTTPS 路由。</p>
            <div class="field"><label>证书内容 (Certificate PEM)</label><textarea id="cf-cert" class="code-input" style="min-height:110px" required></textarea></div>
            <div class="field"><label>私钥内容 (Private Key PEM)</label><textarea id="cf-key" class="code-input" style="min-height:110px" required></textarea></div>
            <div class="row" style="justify-content:flex-end">
              <button type="button" class="btn" id="cf-cancel">取消</button>
              <button type="submit" class="btn btn-primary">保存并应用</button>
            </div>
          </form>
        `,
        {
          onMount: () => {
            document.getElementById("cf-cancel").onclick = closeModal;
            document.getElementById("cert-form").onsubmit = async (e) => {
              e.preventDefault();
              try {
                await api(`/api/admin/domains/${btn.dataset.upCert}/cert`, {
                  method: "POST",
                  body: {
                    cert_pem: document.getElementById("cf-cert").value,
                    key_pem: document.getElementById("cf-key").value,
                  },
                });
                toast("证书已生效");
                closeModal();
                await viewAdminDomains(main);
              } catch (err) {
                toast(err.message, "err");
              }
            };
          },
        }
      );
    };
  });

  main.querySelectorAll("[data-tog-dom]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        await api(`/api/admin/domains/${btn.dataset.togDom}`, {
          method: "PATCH",
          body: { enabled: btn.dataset.en !== "1" },
        });
        toast("状态已更新");
        await viewAdminDomains(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  main.querySelectorAll("[data-del-dom]").forEach((btn) => {
    btn.onclick = async () => {
      const { confirmed } = await confirmModal({
        title: "删除基础域名",
        message: `确认删除基础域名 ${btn.dataset.dom}？`,
        confirmText: "删除",
        danger: true,
      });
      if (!confirmed) return;
      try {
        await api(`/api/admin/domains/${btn.dataset.delDom}`, { method: "DELETE" });
        toast("已删除基础域名");
        await viewAdminDomains(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  document.getElementById("rl-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api("/api/admin/reserved-labels", {
        method: "POST",
        body: { label: document.getElementById("rl-input").value.trim() },
      });
      await viewAdminDomains(main);
    } catch (err) {
      toast(err.message, "err");
    }
  };

  main.querySelectorAll("[data-del-lbl]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        await api(`/api/admin/reserved-labels/${encodeURIComponent(btn.dataset.delLbl)}`, { method: "DELETE" });
        await viewAdminDomains(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });
}

/* 8. Admin Settings & Audit */
function openAgyRolloutModal({ agyVer, prefillVersion = "", onDone }) {
  const versions = agyVer.versions || [];
  const upVer = agyVer.upstream?.latest_version || "";
  const defVer = agyVer.default_version || "";
  const userVers = agyVer.user_versions || [];

  const verOpts = [];
  if (defVer) {
    verOpts.push({ value: defVer, label: `v${defVer}（平台默认）` });
  }
  if (upVer && upVer !== defVer) {
    verOpts.push({ value: "latest", label: `官方最新版 (v${upVer})` });
  }
  for (const v of versions) {
    if (!verOpts.some((o) => o.value === v.version)) {
      verOpts.push({ value: v.version, label: `v${v.version}` });
    }
  }
  if (verOpts.length === 0) {
    verOpts.push({ value: "latest", label: "官方最新版（在线获取）" });
  }

  openModal(
    "批量同步用户 CLI 版本",
    `
      <form id="agy-ro-form">
        <div class="field">
          <label for="ro-ver">目标版本</label>
          <select id="ro-ver">
            ${verOpts
              .map(
                (o) =>
                  `<option value="${esc(o.value)}" ${prefillVersion && o.value === prefillVersion ? "selected" : ""}>${esc(o.label)}</option>`
              )
              .join("")}
          </select>
        </div>
        <div class="field">
          <label for="ro-pin">自动更新策略</label>
          <select id="ro-pin">
            <option value="">保持各用户现有设置</option>
            <option value="false">允许后台自动更新</option>
            <option value="true">锁定所选版本（关闭后台自动更新）</option>
          </select>
        </div>
        <div class="field">
          <label>同步范围</label>
          <label class="inline-check" style="margin-bottom:8px">
            <input type="checkbox" id="ro-installed-only" checked />
            自动同步所有已安装 CLI 的活跃用户
          </label>
          <div id="ro-users-box" class="hidden" style="border:1px solid var(--border);border-radius:8px;padding:10px;max-height:160px;overflow-y:auto">
            ${
              userVers.length === 0
                ? `<div class="muted small">暂无可选用户</div>`
                : userVers
                    .map(
                      (u) => `
                  <label class="inline-check" style="display:flex;margin-bottom:6px">
                    <input type="checkbox" data-ro-user="${esc(u.username)}" ${u.installed ? "checked" : ""} />
                    <span class="mono">${esc(u.username)}</span>
                    <span class="muted small">(${u.installed ? `当前 v${esc(u.version || "?")}` : "未安装"})</span>
                  </label>`
                    )
                    .join("")
            }
          </div>
        </div>
        <div class="row" style="justify-content:flex-end">
          <button type="button" class="btn" id="ro-cancel">取消</button>
          <button type="submit" class="btn btn-primary" id="ro-submit">开始推送</button>
        </div>
      </form>
    `,
    {
      onMount: (body) => {
        document.getElementById("ro-cancel").onclick = closeModal;
        const onlyChk = document.getElementById("ro-installed-only");
        const box = document.getElementById("ro-users-box");
        onlyChk.onchange = () => box.classList.toggle("hidden", onlyChk.checked);

        document.getElementById("agy-ro-form").onsubmit = async (e) => {
          e.preventDefault();
          const btn = document.getElementById("ro-submit");
          const pinRaw = document.getElementById("ro-pin").value;
          const payload = {
            version: document.getElementById("ro-ver").value,
            pin_version: pinRaw === "" ? null : pinRaw === "true",
          };
          if (!onlyChk.checked) {
            payload.usernames = Array.from(body.querySelectorAll("[data-ro-user]:checked")).map(
              (el) => el.dataset.roUser
            );
          }
          btn.disabled = true;
          try {
            const res = await api("/api/admin/agy/versions/rollout", {
              method: "POST",
              body: payload,
            });
            closeModal();
            openJobModal(res.job_id, "批量同步 Antigravity CLI 版本", onDone);
          } catch (err) {
            btn.disabled = false;
            toast(err.message, "err");
          }
        };
      },
    }
  );
}

async function viewAdminSettings(main, { forceCheck = false } = {}) {
  const verQs = forceCheck ? "?check_upstream=true&force_check=true" : "?check_upstream=true";
  const [sys, cfg, agyVer, jobsRes, auditRes] = await Promise.all([
    api("/api/admin/system"),
    api("/api/admin/settings"),
    api(`/api/admin/agy/versions${verQs}`).catch(() => ({
      default_version: "",
      versions: [],
      upstream: {},
      user_versions: [],
    })),
    api("/api/jobs?limit=25"),
    api("/api/admin/audit?limit=50"),
  ]);
  const w = sys.worker || {};
  const up = agyVer.upstream || {};
  const cachedVers = agyVer.versions || [];
  const userVers = agyVer.user_versions || [];

  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>系统与审计</h2>
        <p class="page-sub">监控主机资源、管理托管 CLI 版本库、全局默认参数与审计记录</p>
      </div>
    </div>
    <div class="grid-4">
      <div class="stat-card"><div class="stat-label">Worker 服务</div><div class="stat-value">${sys.worker_ok ? statusBadge("ready") : statusBadge("error")}</div></div>
      <div class="stat-card"><div class="stat-label">Nginx 网关</div><div class="stat-value">${w.nginx_running ? statusBadge("ready") : statusBadge("stopped")}</div></div>
      <div class="stat-card"><div class="stat-label">数据盘剩余</div><div class="stat-value mono">${w.disk_data ? fmtBytes(w.disk_data.free) : "-"}</div></div>
      <div class="stat-card"><div class="stat-label">活跃用户 / 路由</div><div class="stat-value mono">${sys.counts?.users_active ?? 0} / ${sys.counts?.routes_enabled ?? 0}</div></div>
    </div>

    <div class="card">
      <div class="row-between" style="margin-bottom:14px">
        <div>
          <div class="row">
            <h3 style="margin:0">Antigravity CLI 版本库</h3>
            ${up.platform ? `<span class="badge mono">${esc(up.platform)}</span>` : ""}
            ${agyVer.default_version ? `<span class="badge badge-success">默认 v${esc(agyVer.default_version)}</span>` : `<span class="badge badge-warning">未配置默认种子</span>`}
            ${
              up.latest_version
                ? up.update_available
                  ? `<span class="badge badge-warning">官方新版 v${esc(up.latest_version)}</span>`
                  : `<span class="badge badge-info">官方最新 v${esc(up.latest_version)}</span>`
                : ""
            }
          </div>
        </div>
        <div class="row">
          <button class="btn btn-sm" id="adm-agy-check">检查更新</button>
          ${cachedVers.length > 0 || agyVer.default_version ? `<button class="btn btn-sm" id="adm-agy-chg">更新日志</button>` : ""}
          <button class="btn btn-sm" id="adm-agy-rollout">批量同步用户</button>
          <button class="btn btn-sm btn-primary" id="adm-agy-pull">${
            up.latest_version && !up.cached ? `拉取 v${esc(up.latest_version)}` : "拉取官方最新版"
          }</button>
        </div>
      </div>

      ${
        cachedVers.length === 0
          ? `<div class="empty-state" style="padding:22px 12px">
               <div class="empty-state-title">本地版本库为空</div>
               <div class="small">点击右上角「拉取官方最新版」下载并缓存 CLI 二进制。</div>
             </div>`
          : `<div class="table-wrap" style="margin-bottom:${userVers.length ? "14px" : "0"}">
               <table>
                 <thead><tr><th>版本</th><th>状态</th><th>体积</th><th>来源</th><th>入库时间</th><th>操作</th></tr></thead>
                 <tbody>
                   ${cachedVers
                     .map(
                       (v) => `
                     <tr>
                       <td class="mono" style="font-weight:700">v${esc(v.version)}</td>
                       <td>
                         <div class="row" style="gap:6px">
                           ${v.is_default ? '<span class="badge badge-success">平台默认</span>' : '<span class="badge">历史缓存</span>'}
                           ${up.latest_version === v.version ? '<span class="badge badge-info">官方最新</span>' : ""}
                         </div>
                       </td>
                       <td class="mono small tabular">${esc(fmtBytes(v.size))}</td>
                       <td class="small muted">${v.source === "upstream" ? "官方拉取" : "初始种子"}</td>
                       <td class="small muted">${esc(fmtTime(v.installed_at))}</td>
                       <td>
                         <div class="row">
                           ${
                             !v.is_default
                               ? `<button class="btn btn-xs btn-primary" data-ver-def="${esc(v.version)}">设为默认</button>`
                               : ""
                           }
                           <button class="btn btn-xs" data-ver-push="${esc(v.version)}">推送给用户</button>
                           ${
                             !v.is_default
                               ? `<button class="btn btn-xs btn-danger-outline" data-ver-del="${esc(v.version)}">删除</button>`
                               : ""
                           }
                         </div>
                       </td>
                     </tr>`
                     )
                     .join("")}
                 </tbody>
               </table>
             </div>`
      }

      ${
        userVers.length > 0
          ? `
        <div>
          <div class="small muted" style="margin-bottom:6px;font-weight:600">各用户当前安装状态</div>
          <div class="chip-list">
            ${userVers
              .map(
                (u) =>
                  `<span class="chip">${esc(u.username)} · ${
                    u.installed
                      ? `v${esc(u.version || "?")}${u.auto_update ? "" : " (锁定)"}`
                      : "未安装"
                  }</span>`
              )
              .join("")}
          </div>
        </div>`
          : ""
      }
    </div>

    <div class="card">
      <h3>全局默认参数</h3>
      <div class="field" style="max-width:240px">
        <label>新用户默认端口段大小</label>
        <input id="gs-pblock" type="number" min="5" max="2000" value="${esc(cfg.default_port_block_size)}" />
      </div>
      <div class="field">
        <label>Antigravity CLI 默认 settings.json 模板</label>
        <textarea id="gs-tpl" class="code-input">${esc(cfg.agy_default_settings_json)}</textarea>
      </div>
      <button class="btn btn-primary" id="gs-save">保存参数</button>
    </div>
    <div class="card card-tight">
      <div class="card-header"><h3>最近后台任务</h3></div>
      ${
        jobsRes.jobs.length === 0
          ? `<div class="empty-state"><div class="small">暂无后台任务</div></div>`
          : `<div class="table-wrap">
               <table>
                 <thead><tr><th>任务</th><th>目标用户</th><th>操作人</th><th>状态</th><th>时间</th></tr></thead>
                 <tbody>
                   ${jobsRes.jobs
                     .map(
                       (j) => `
                     <tr>
                       <td class="mono">${esc(j.action)}</td>
                       <td class="mono">${esc(j.target_username || "-")}</td>
                       <td class="mono">${esc(j.actor_username || "-")}</td>
                       <td>${statusBadge(j.status)}</td>
                       <td class="small muted">${esc(fmtTime(j.created_at))}</td>
                     </tr>`
                     )
                     .join("")}
                 </tbody>
               </table>
             </div>`
      }
    </div>
    <div class="card card-tight">
      <div class="card-header"><h3>操作审计日志</h3></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>时间</th><th>操作人</th><th>动作</th><th>对象</th><th>来源 IP</th></tr></thead>
          <tbody>
            ${auditRes.logs
              .map(
                (l) => `
              <tr>
                <td class="small muted">${esc(fmtTime(l.created_at))}</td>
                <td class="mono">${esc(l.actor_username)}</td>
                <td class="mono">${esc(l.action)}</td>
                <td class="mono">${esc(l.target)}</td>
                <td class="mono small muted">${esc(l.ip_address || "-")}</td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById("adm-agy-check").onclick = async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    btn.textContent = "检查中…";
    try {
      await viewAdminSettings(main, { forceCheck: true });
      toast("已刷新官方版本信息");
    } catch (err) {
      toast(err.message, "err");
      btn.disabled = false;
      btn.textContent = "检查更新";
    }
  };

  const admChgBtn = document.getElementById("adm-agy-chg");
  if (admChgBtn) {
    admChgBtn.onclick = () =>
      openAgyChangelogModal({
        endpoint: "/api/admin/agy/changelog?limit=12",
        currentVersion: agyVer.default_version || "",
        latestVersion: up.latest_version || "",
      });
  }

  document.getElementById("adm-agy-rollout").onclick = () =>
    openAgyRolloutModal({ agyVer, onDone: () => viewAdminSettings(main) });

  document.getElementById("adm-agy-pull").onclick = async () => {
    const { confirmed, extra: setDefault } = await confirmModal({
      title: "拉取官方最新 CLI 版本",
      message: up.latest_version
        ? `即将下载并校验 Antigravity CLI v${up.latest_version} 至宿主机版本库。`
        : "即将查询官方清单并拉取最新版 Antigravity CLI 至宿主机版本库。",
      confirmText: "开始拉取",
      extraCheckLabel: "拉取完成后设为平台默认版本",
      extraCheckDefault: true,
    });
    if (!confirmed) return;
    try {
      const res = await api("/api/admin/agy/versions/pull", {
        method: "POST",
        body: { set_default: setDefault },
      });
      openJobModal(res.job_id, "拉取官方 Antigravity CLI", () => viewAdminSettings(main));
    } catch (err) {
      toast(err.message, "err");
    }
  };

  main.querySelectorAll("[data-ver-def]").forEach((btn) => {
    btn.onclick = async () => {
      const ver = btn.dataset.verDef;
      btn.disabled = true;
      try {
        await api("/api/admin/agy/versions/default", {
          method: "POST",
          body: { version: ver },
        });
        toast(`已将 v${ver} 设为平台默认版本`);
        await viewAdminSettings(main);
      } catch (err) {
        toast(err.message, "err");
        btn.disabled = false;
      }
    };
  });

  main.querySelectorAll("[data-ver-push]").forEach((btn) => {
    btn.onclick = () =>
      openAgyRolloutModal({
        agyVer,
        prefillVersion: btn.dataset.verPush,
        onDone: () => viewAdminSettings(main),
      });
  });

  main.querySelectorAll("[data-ver-del]").forEach((btn) => {
    btn.onclick = async () => {
      const ver = btn.dataset.verDel;
      const { confirmed } = await confirmModal({
        title: `删除缓存版本 v${ver}`,
        message: `确认从宿主机版本库移除 v${ver}？已安装该版本的用户不受影响。`,
        confirmText: "删除缓存",
        danger: true,
      });
      if (!confirmed) return;
      try {
        await api(`/api/admin/agy/versions/${encodeURIComponent(ver)}`, { method: "DELETE" });
        toast(`已删除缓存版本 v${ver}`);
        await viewAdminSettings(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  document.getElementById("gs-save").onclick = async () => {
    try {
      const res = await api("/api/admin/settings", {
        method: "PUT",
        body: {
          default_port_block_size: Number(document.getElementById("gs-pblock").value),
          agy_default_settings_json: document.getElementById("gs-tpl").value,
        },
      });
      document.getElementById("gs-tpl").value = res.agy_default_settings_json;
      toast("全局参数已保存");
    } catch (err) {
      toast(err.message, "err");
    }
  };
}

/* =========================================================================
   Remote Terminal (GNU Screen Persistent Manager + xterm.js WebSocket PTY)
   ========================================================================= */
let _xtermLoaderPromise = null;

function loadScriptOnce(src) {
  return new Promise((resolve, reject) => {
    const existing = document.querySelector(`script[data-vendor-src="${src}"]`);
    if (existing && existing.dataset.loaded === "true") {
      resolve();
      return;
    }
    const script = document.createElement("script");
    script.src = src;
    script.async = false;
    script.dataset.vendorSrc = src;
    script.onload = () => {
      script.dataset.loaded = "true";
      resolve();
    };
    script.onerror = () => reject(new Error(`加载终端组件失败：${src}`));
    document.head.appendChild(script);
  });
}

function ensureXtermLoaded() {
  if (window.Terminal && window.FitAddon?.FitAddon) return Promise.resolve();
  if (!_xtermLoaderPromise) {
    _xtermLoaderPromise = (async () => {
      await loadScriptOnce("/static/vendor/xterm.js?v=11");
      await loadScriptOnce("/static/vendor/addon-fit.js?v=11");
      if (!window.Terminal || !window.FitAddon?.FitAddon) {
        throw new Error("终端渲染引擎初始化失败");
      }
    })().catch((err) => {
      _xtermLoaderPromise = null;
      throw err;
    });
  }
  return _xtermLoaderPromise;
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function screenLocalAttachCmd(username, sshHost, sessionId) {
  const host = sshHost || location.hostname;
  return `ssh ${username}@${host} -t "screen -x ${sessionId}"`;
}

function openCreateScreenModal({ homeDir, onCreated }) {
  const defaultName = `work-${Math.random().toString(36).slice(2, 6)}`;
  openModal(
    "新建 Screen 持久会话",
    `
      <div class="field">
        <label>会话名称 <span class="muted small">（字母/数字开头，支持 . _ -）</span></label>
        <input id="sc-name" class="mono" value="${esc(defaultName)}" placeholder="例如 dev / train / bot" />
      </div>
      <div class="field">
        <label>工作目录</label>
        <input id="sc-cwd" class="mono" value="${esc(homeDir || "~")}" placeholder="~" />
      </div>
      <div class="field">
        <label>初始命令 <span class="muted small">（留空则直接启动交互式登录 Shell）</span></label>
        <input id="sc-cmd" class="mono" placeholder="例如 python3 train.py 或 htop" />
      </div>
      <div class="grid-2">
        <div class="field">
          <label>滚屏历史行数</label>
          <input id="sc-scrollback" type="number" min="100" max="100000" value="10000" />
        </div>
        <div class="field" style="display:flex;flex-direction:column;justify-content:flex-end;gap:8px;padding-bottom:4px">
          <label style="display:flex;align-items:center;gap:8px;margin:0;cursor:pointer">
            <input type="checkbox" id="sc-keep-open" checked style="width:auto" />
            <span>命令退出后保留 Shell</span>
          </label>
          <label style="display:flex;align-items:center;gap:8px;margin:0;cursor:pointer">
            <input type="checkbox" id="sc-auto-attach" checked style="width:auto" />
            <span>创建后立即接入终端</span>
          </label>
        </div>
      </div>
      <div id="sc-err" class="small" style="color:var(--danger);min-height:18px"></div>
      <div class="row-end" style="margin-top:8px">
        <button class="btn" id="sc-cancel">取消</button>
        <button class="btn btn-primary" id="sc-submit">创建会话</button>
      </div>
    `,
    {
      onMount: () => {
        const nameEl = document.getElementById("sc-name");
        nameEl.focus();
        nameEl.select();
        document.getElementById("sc-cancel").onclick = closeModal;
        const submit = async () => {
          const errEl = document.getElementById("sc-err");
          const btn = document.getElementById("sc-submit");
          errEl.textContent = "";
          const name = nameEl.value.trim();
          if (!name) {
            errEl.textContent = "请输入会话名称";
            return;
          }
          btn.disabled = true;
          btn.textContent = "创建中…";
          try {
            const res = await api(`/api/users/${targetSlug()}/terminal/sessions`, {
              method: "POST",
              body: {
                name,
                cwd: document.getElementById("sc-cwd").value.trim(),
                command: document.getElementById("sc-cmd").value.trim(),
                keep_open: document.getElementById("sc-keep-open").checked,
                scrollback: Number(document.getElementById("sc-scrollback").value || 10000),
              },
            });
            const autoAttach = document.getElementById("sc-auto-attach").checked;
            closeModal();
            toast(`已创建持久会话 ${name}`);
            if (onCreated) await onCreated(res.session || { id: name, name }, autoAttach);
          } catch (err) {
            errEl.textContent = err.message;
            btn.disabled = false;
            btn.textContent = "创建会话";
          }
        };
        document.getElementById("sc-submit").onclick = submit;
        nameEl.onkeydown = (e) => { if (e.key === "Enter") submit(); };
      },
    }
  );
}

function openScreenCaptureModal(sessionObj, { onChanged } = {}) {
  let lines = 300;
  openModal(
    `会话输出快照 · ${sessionObj.name}`,
    `
      <div class="row-between" style="margin-bottom:10px;gap:8px;flex-wrap:wrap">
        <div class="row" style="gap:8px">
          <span class="mono small muted">${esc(sessionObj.id)}</span>
          ${statusBadge(sessionObj.state)}
        </div>
        <div class="row" style="gap:6px">
          <select id="cap-lines" style="width:auto;padding:5px 8px">
            <option value="100">最近 100 行</option>
            <option value="300" selected>最近 300 行</option>
            <option value="1000">最近 1000 行</option>
          </select>
          <button class="btn btn-sm" id="cap-refresh">刷新</button>
          <button class="btn btn-sm" id="cap-copy">复制</button>
        </div>
      </div>
      <pre class="journal-pre" id="cap-out">加载中…</pre>
      <div class="row" style="margin-top:12px;gap:8px">
        <input id="cap-send-input" class="mono" placeholder="向该会话后台发送一条命令（按回车发送）…" style="flex:1" />
        <button class="btn btn-primary btn-sm" id="cap-send-btn">发送命令</button>
        <button class="btn btn-sm btn-danger" id="cap-ctrlc" title="发送中断信号 Ctrl+C">Ctrl+C</button>
      </div>
    `,
    {
      size: "modal-lg",
      onMount: () => {
        const outEl = document.getElementById("cap-out");
        const loadCapture = async () => {
          outEl.textContent = "正在抓取滚屏缓冲…";
          try {
            const res = await api(
              `/api/users/${targetSlug()}/terminal/sessions/${encodeURIComponent(sessionObj.id)}/capture?lines=${lines}`
            );
            outEl.textContent = res.content || "（当前缓冲区为空）";
            outEl.scrollTop = outEl.scrollHeight;
          } catch (err) {
            outEl.textContent = `获取失败：${err.message}`;
          }
        };
        document.getElementById("cap-lines").onchange = (e) => {
          lines = Number(e.target.value || 300);
          loadCapture();
        };
        document.getElementById("cap-refresh").onclick = loadCapture;
        document.getElementById("cap-copy").onclick = () => copyText(outEl.textContent || "");

        const sendCmd = async (text, appendEnter = true) => {
          try {
            await api(
              `/api/users/${targetSlug()}/terminal/sessions/${encodeURIComponent(sessionObj.id)}/send`,
              { method: "POST", body: { text, append_enter: appendEnter } }
            );
            toast(appendEnter ? "命令已发送到会话" : "已发送中断信号 Ctrl+C");
            setTimeout(loadCapture, 350);
            if (onChanged) onChanged();
          } catch (err) {
            toast(err.message, "err");
          }
        };
        const inputEl = document.getElementById("cap-send-input");
        document.getElementById("cap-send-btn").onclick = () => {
          const val = inputEl.value;
          if (!val) return;
          inputEl.value = "";
          sendCmd(val, true);
        };
        inputEl.onkeydown = (e) => {
          if (e.key === "Enter") {
            const val = inputEl.value;
            if (!val) return;
            inputEl.value = "";
            sendCmd(val, true);
          }
        };
        document.getElementById("cap-ctrlc").onclick = () => sendCmd("\x03", false);
        loadCapture();
      },
    }
  );
}

async function viewTerminal(main) {
  const data = await api(`/api/users/${targetSlug()}/terminal/sessions`);
  let sessions = data.sessions || [];
  const username = data.username || state.targetProfile?.username || state.me.username;
  const sshHost = data.ssh_host || state.sshHost || location.hostname;
  const homeDir = data.home_dir || state.targetProfile?.home_dir || "~";

  const aliveCount = sessions.filter((s) => s.state !== "dead").length;
  const deadCount = sessions.filter((s) => s.state === "dead").length;

  main.innerHTML = `
    <div class="page-head">
      <div>
        <div class="row" style="gap:10px;flex-wrap:wrap">
          <h1>远程终端</h1>
          <span class="badge ${data.linger ? "badge-success badge-dot" : "badge-warning badge-dot"}">
            ${data.linger ? "Linger 持久驻留" : "Linger 未开启"}
          </span>
          <span class="badge badge-info" id="term-alive-badge">活跃会话 ${aliveCount}</span>
        </div>
        <div class="page-sub">基于 GNU Screen 的网页交互终端，关闭或切换页面后会话仍在 <span class="mono">${esc(username)}</span> 后台持续运行</div>
      </div>
      <div class="row" style="flex-wrap:wrap;gap:8px">
        <button class="btn btn-primary" id="btn-sc-new">+ 新建持久会话</button>
        <button class="btn" id="btn-sc-quick">快速 Shell</button>
        ${deadCount > 0 ? `<button class="btn btn-danger" id="btn-sc-wipe">清理失效 (${deadCount})</button>` : ""}
        <button class="btn" id="btn-sc-refresh">刷新列表</button>
      </div>
    </div>

    ${
      !data.installed
        ? `<div class="card"><p style="color:var(--danger);margin:0">宿主机未检测到 GNU screen，请先在主机安装 <code>screen</code>。</p></div>`
        : ""
    }

    <div class="term-workspace">
      <div class="card term-sessions-card">
        <div class="term-sessions-head">
          <h3 style="margin:0;font-size:14.5px">Screen 持久会话</h3>
          <span class="small muted mono">${esc(username)}</span>
        </div>
        <div class="term-sessions-list" id="term-sessions-list"></div>
      </div>

      <div class="card term-stage-card" id="term-stage-card">
        <div class="term-toolbar">
          <div class="term-toolbar-left">
            <span class="term-dots" aria-hidden="true"><span></span><span></span><span></span></span>
            <span class="term-session-title mono" id="term-active-title">未接入会话</span>
            <span class="term-conn-pill" id="term-conn-pill">待连接</span>
          </div>
          <div class="term-toolbar-actions">
            <button class="term-btn" id="tb-ctrlc" title="向终端发送 Ctrl+C">Ctrl+C</button>
            <button class="term-btn" id="tb-clear" title="清屏 (Ctrl+L)">清屏</button>
            <button class="term-btn" id="tb-font-dec" title="缩小字号">A-</button>
            <button class="term-btn" id="tb-font-inc" title="放大字号">A+</button>
            <button class="term-btn" id="tb-reconnect" title="重新接入当前会话">重连</button>
            <button class="term-btn danger" id="tb-detach" title="仅断开网页视图，保留后台持久运行">分离</button>
            <button class="term-btn" id="tb-fullscreen" title="全屏切换">全屏</button>
          </div>
        </div>

        <div class="term-viewport-wrap">
          <div class="term-xterm-host" id="term-xterm-host"></div>
          <div class="term-empty-overlay" id="term-empty-overlay">
            <div class="term-empty-icon">${ICONS.terminal}</div>
            <div style="font-size:15px;font-weight:700;color:#f8fafc">选择一个持久会话，或新建交互终端</div>
            <div class="small" style="color:#94a3b8;max-width:420px;line-height:1.6">
              所有终端运行在独立的 <code style="color:#c7d2fe">screen</code> 会话中；断网、刷新浏览器或点击「分离」都不会中断任务，也可在本机终端使用 SSH 随时同步接入同一画面。
            </div>
            <div class="row" style="margin-top:4px;gap:8px">
              <button class="btn btn-primary" id="empty-quick-shell">立即新建交互 Shell</button>
              <button class="btn" id="empty-new-custom" style="background:#1c2432;border-color:#334155;color:#e2e8f0">自定义命令启动</button>
            </div>
          </div>
        </div>

        <div class="term-statusbar">
          <div class="row" style="gap:10px;min-width:0;flex:1">
            <span class="mono" id="term-size-label">-- × --</span>
            <span class="term-ssh-cmd mono" id="term-ssh-cmd">请选择左侧会话查看本地 SSH 接入命令</span>
          </div>
          <button class="term-btn" id="tb-copy-ssh">复制本地接入命令</button>
        </div>
      </div>
    </div>
  `;

  const listEl = document.getElementById("term-sessions-list");
  const titleEl = document.getElementById("term-active-title");
  const pillEl = document.getElementById("term-conn-pill");
  const xtermHost = document.getElementById("term-xterm-host");
  const emptyOverlay = document.getElementById("term-empty-overlay");
  const stageCard = document.getElementById("term-stage-card");
  const sizeLabel = document.getElementById("term-size-label");
  const sshCmdEl = document.getElementById("term-ssh-cmd");
  const aliveBadge = document.getElementById("term-alive-badge");

  let selectedSessionObj = null;

  const setConnPill = (cls, text) => {
    if (!pillEl) return;
    pillEl.className = `term-conn-pill ${cls}`;
    pillEl.textContent = text;
  };

  const refreshSessionsList = async () => {
    try {
      const latest = await api(`/api/users/${targetSlug()}/terminal/sessions`);
      sessions = latest.sessions || [];
      const alive = sessions.filter((s) => s.state !== "dead").length;
      if (aliveBadge) aliveBadge.textContent = `活跃会话 ${alive}`;
      renderSessionsList();
    } catch {}
  };

  const renderSessionsList = () => {
    if (!sessions.length) {
      listEl.innerHTML = `
        <div class="muted small" style="padding:24px 8px;text-align:center;line-height:1.7">
          暂无运行中的 Screen 会话<br/>点击上方「快速 Shell」或「新建持久会话」即可开始
        </div>`;
      return;
    }
    listEl.innerHTML = sessions
      .map((s) => {
        const isActive = state.terminalActiveSession === s.id;
        const isDead = s.state === "dead";
        const metaParts = [`#${s.pid}`];
        if (s.uptime_sec != null) metaParts.push(`运行 ${fmtDuration(s.uptime_sec)}`);
        if (s.rss_bytes != null && s.rss_bytes > 0) metaParts.push(fmtBytes(s.rss_bytes));
        const cmdPreview = s.foreground_cmd || s.cwd || "";
        return `
          <div class="screen-item ${isActive ? "active" : ""} ${isDead ? "dead" : ""}" data-sid="${esc(s.id)}">
            <div class="screen-item-top">
              <span class="screen-item-name truncate">
                <span class="screen-dot ${esc(s.state)}"></span>
                <span class="mono truncate">${esc(s.name)}</span>
              </span>
              ${statusBadge(s.state)}
            </div>
            <div class="screen-item-meta mono">
              ${metaParts.map((m) => `<span>${esc(m)}</span>`).join("")}
            </div>
            ${cmdPreview ? `<div class="screen-item-cmd mono" title="${esc(cmdPreview)}">${esc(cmdPreview)}</div>` : ""}
            <div class="screen-item-actions">
              ${
                !isDead
                  ? `<button class="btn btn-sm btn-primary" data-act="attach" data-sid="${esc(s.id)}">${isActive ? "聚焦" : "接入"}</button>
                     <button class="btn btn-sm" data-act="capture" data-sid="${esc(s.id)}">快照</button>
                     <button class="btn btn-sm" data-act="copyssh" data-sid="${esc(s.id)}">SSH</button>`
                  : ""
              }
              <button class="btn btn-sm btn-danger" data-act="kill" data-sid="${esc(s.id)}">${isDead ? "清理" : "终止"}</button>
            </div>
          </div>
        `;
      })
      .join("");

    listEl.querySelectorAll(".screen-item").forEach((card) => {
      card.onclick = (e) => {
        if (e.target.closest("button")) return;
        const sid = card.dataset.sid;
        const found = sessions.find((x) => x.id === sid);
        if (found && found.state !== "dead") {
          attachTerminalSession(found);
        }
      };
    });

    listEl.querySelectorAll("button[data-act]").forEach((btn) => {
      btn.onclick = async (e) => {
        e.stopPropagation();
        const act = btn.dataset.act;
        const sid = btn.dataset.sid;
        const found = sessions.find((x) => x.id === sid);
        if (!found) return;
        if (act === "attach") {
          await attachTerminalSession(found);
        } else if (act === "capture") {
          openScreenCaptureModal(found, { onChanged: refreshSessionsList });
        } else if (act === "copyssh") {
          copyText(screenLocalAttachCmd(username, sshHost, found.id));
        } else if (act === "kill") {
          const ok = await confirmModal({
            title: found.state === "dead" ? "清理失效会话" : "终止持久会话",
            message:
              found.state === "dead"
                ? `确认清理失效的 Screen 套接字 ${found.id}？`
                : `确认终止会话 ${found.name} (${found.id})？该会话内正在运行的进程将被停止。`,
            confirmText: found.state === "dead" ? "确认清理" : "确认终止",
            danger: true,
          });
          if (!ok) return;
          try {
            if (state.terminalActiveSession === found.id) {
              disposeTerminalRuntime({ sendDetach: false });
              state.terminalActiveSession = null;
              selectedSessionObj = null;
              titleEl.textContent = "未接入会话";
              setConnPill("", "已断开");
              emptyOverlay.style.display = "flex";
            }
            await api(
              `/api/users/${targetSlug()}/terminal/sessions/${encodeURIComponent(found.id)}`,
              { method: "DELETE" }
            );
            toast(`已移除会话 ${found.name}`);
            await refreshSessionsList();
          } catch (err) {
            toast(err.message, "err");
          }
        }
      };
    });
  };

  const attachTerminalSession = async (sessObj) => {
    disposeTerminalRuntime({ sendDetach: true });
    selectedSessionObj = sessObj;
    state.terminalActiveSession = sessObj.id;
    titleEl.textContent = `${sessObj.name} · ${sessObj.id}`;
    sshCmdEl.textContent = screenLocalAttachCmd(username, sshHost, sessObj.id);
    emptyOverlay.style.display = "none";
    setConnPill("connecting", "连接中…");
    renderSessionsList();

    try {
      await ensureXtermLoaded();
    } catch (err) {
      setConnPill("error", "组件加载失败");
      toast(err.message, "err");
      return;
    }

    xtermHost.innerHTML = "";
    const term = new window.Terminal({
      cursorBlink: true,
      fontSize: state.terminalFontSize,
      fontFamily: '"JetBrains Mono", "SF Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      scrollback: 5000,
      convertEol: false,
      theme: {
        background: "#0d1117",
        foreground: "#e6edf3",
        cursor: "#7c6cf8",
        cursorAccent: "#0d1117",
        selectionBackground: "rgba(124, 108, 248, 0.35)",
        black: "#161b22",
        red: "#ff7b72",
        green: "#3fb950",
        yellow: "#d29922",
        blue: "#58a6ff",
        magenta: "#bc8cff",
        cyan: "#39c5cf",
        white: "#b1bac4",
        brightBlack: "#6e7681",
        brightRed: "#ffa198",
        brightGreen: "#56d364",
        brightYellow: "#e3b341",
        brightBlue: "#79c0ff",
        brightMagenta: "#d2a8ff",
        brightCyan: "#56d4dd",
        brightWhite: "#f0f6fc",
      },
    });
    const fitAddon = new window.FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    term.open(xtermHost);
    fitAddon.fit();

    const cols = Math.max(40, Math.min(400, term.cols || 120));
    const rows = Math.max(10, Math.min(200, term.rows || 36));
    sizeLabel.textContent = `${cols} × ${rows}`;

    let ticketRes;
    try {
      ticketRes = await api(`/api/users/${targetSlug()}/terminal/ws-ticket`, {
        method: "POST",
        body: { session: sessObj.id },
      });
    } catch (err) {
      setConnPill("error", "鉴权失败");
      term.writeln(`\r\n\x1b[31m[错误] 无法获取终端连接票据：${err.message}\x1b[0m`);
      return;
    }

    const wsProto = location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl =
      `${wsProto}//${location.host}/api/users/${encodeURIComponent(targetSlug())}/terminal/ws` +
      `?ticket=${encodeURIComponent(ticketRes.ticket)}&cols=${cols}&rows=${rows}`;

    const ws = new WebSocket(wsUrl);
    const runtime = {
      ws,
      term,
      fitAddon,
      resizeObs: null,
      resizeTimer: null,
      pingTimer: null,
      onWindowResize: null,
      onKeyDown: null,
      sessionId: sessObj.id,
      disposed: false,
    };
    state.terminalRuntime = runtime;

    const syncResize = () => {
      if (runtime.disposed) return;
      if (runtime.resizeTimer) clearTimeout(runtime.resizeTimer);
      runtime.resizeTimer = setTimeout(() => {
        if (runtime.disposed) return;
        try {
          fitAddon.fit();
          const c = Math.max(20, Math.min(400, term.cols || 120));
          const r = Math.max(5, Math.min(200, term.rows || 36));
          sizeLabel.textContent = `${c} × ${r}`;
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: "resize", cols: c, rows: r }));
          }
        } catch {}
      }, 60);
    };

    if (typeof ResizeObserver !== "undefined") {
      runtime.resizeObs = new ResizeObserver(syncResize);
      runtime.resizeObs.observe(xtermHost);
    }
    runtime.onWindowResize = syncResize;
    window.addEventListener("resize", syncResize);
    runtime.onKeyDown = (e) => {
      if (e.key === "Escape" && stageCard.classList.contains("term-fullscreen")) {
        stageCard.classList.remove("term-fullscreen");
        syncResize();
      }
    };
    window.addEventListener("keydown", runtime.onKeyDown);

    term.onData((text) => {
      if (!runtime.disposed && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "input", data: text }));
      }
    });

    ws.onopen = () => {
      if (runtime.disposed) return;
      runtime.pingTimer = setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "ping" }));
        }
      }, 25000);
    };

    ws.onmessage = (ev) => {
      if (runtime.disposed) return;
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type === "ready") {
        setConnPill("connected", "已连接");
        term.focus();
        syncResize();
        refreshSessionsList();
      } else if (msg.type === "output" && msg.data) {
        term.write(b64ToBytes(msg.data));
      } else if (msg.type === "error") {
        setConnPill("error", "连接失败");
        term.writeln(`\r\n\x1b[31m[错误] ${msg.message || "终端异常"}\x1b[0m`);
      } else if (msg.type === "exit") {
        setConnPill("", "已退出 / 已分离");
        term.writeln(`\r\n\x1b[90m[终端连接已结束 — 如仅分离，后台 Screen 会话仍在持续运行]\x1b[0m`);
        refreshSessionsList();
      }
    };

    ws.onerror = () => {
      if (runtime.disposed) return;
      setConnPill("error", "连接异常");
    };

    ws.onclose = () => {
      if (runtime.disposed) return;
      if (runtime.pingTimer) {
        clearInterval(runtime.pingTimer);
        runtime.pingTimer = null;
      }
      if (pillEl && pillEl.classList.contains("connected")) {
        setConnPill("", "连接已断开");
      }
      refreshSessionsList();
    };
  };

  const quickCreateShell = async () => {
    const quickName = `shell-${Math.random().toString(36).slice(2, 6)}`;
    try {
      const res = await api(`/api/users/${targetSlug()}/terminal/sessions`, {
        method: "POST",
        body: { name: quickName, cwd: homeDir, command: "", keep_open: true, scrollback: 10000 },
      });
      toast(`已启动持久终端 ${quickName}`);
      await refreshSessionsList();
      const target = res.session || sessions.find((s) => s.name === quickName);
      if (target) await attachTerminalSession(target);
    } catch (err) {
      toast(err.message, "err");
    }
  };

  const openNewModal = () =>
    openCreateScreenModal({
      homeDir,
      onCreated: async (createdSess, autoAttach) => {
        await refreshSessionsList();
        const found = sessions.find((s) => s.id === createdSess.id || s.name === createdSess.name) || createdSess;
        if (autoAttach && found) await attachTerminalSession(found);
      },
    });

  document.getElementById("btn-sc-new").onclick = openNewModal;
  document.getElementById("empty-new-custom").onclick = openNewModal;
  document.getElementById("btn-sc-quick").onclick = quickCreateShell;
  document.getElementById("empty-quick-shell").onclick = quickCreateShell;
  document.getElementById("btn-sc-refresh").onclick = refreshSessionsList;

  const wipeBtn = document.getElementById("btn-sc-wipe");
  if (wipeBtn) {
    wipeBtn.onclick = async () => {
      try {
        await api(`/api/users/${targetSlug()}/terminal/wipe`, { method: "POST" });
        toast("已清理失效 Screen 套接字");
        await viewTerminal(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  }

  document.getElementById("tb-ctrlc").onclick = () => {
    const rt = state.terminalRuntime;
    if (rt && rt.ws && rt.ws.readyState === WebSocket.OPEN) {
      rt.ws.send(JSON.stringify({ type: "input", data: "\x03" }));
      rt.term?.focus();
    }
  };
  document.getElementById("tb-clear").onclick = () => {
    const rt = state.terminalRuntime;
    if (rt && rt.ws && rt.ws.readyState === WebSocket.OPEN) {
      rt.ws.send(JSON.stringify({ type: "input", data: "\x0c" }));
      rt.term?.focus();
    }
  };
  const changeFont = (delta) => {
    state.terminalFontSize = Math.max(11, Math.min(20, state.terminalFontSize + delta));
    localStorage.setItem("upanel_term_font", String(state.terminalFontSize));
    const rt = state.terminalRuntime;
    if (rt && rt.term) {
      rt.term.options.fontSize = state.terminalFontSize;
      rt.fitAddon?.fit();
      if (rt.ws?.readyState === WebSocket.OPEN) {
        rt.ws.send(JSON.stringify({ type: "resize", cols: rt.term.cols, rows: rt.term.rows }));
      }
      sizeLabel.textContent = `${rt.term.cols} × ${rt.term.rows}`;
    }
  };
  document.getElementById("tb-font-dec").onclick = () => changeFont(-1);
  document.getElementById("tb-font-inc").onclick = () => changeFont(1);
  document.getElementById("tb-reconnect").onclick = () => {
    if (selectedSessionObj) attachTerminalSession(selectedSessionObj);
  };
  document.getElementById("tb-detach").onclick = () => {
    if (!state.terminalRuntime) return;
    disposeTerminalRuntime({ sendDetach: true });
    setConnPill("", "已分离（后台运行中）");
    toast("已安全分离终端，Screen 会话继续在后台运行");
    refreshSessionsList();
  };
  document.getElementById("tb-fullscreen").onclick = () => {
    stageCard.classList.toggle("term-fullscreen");
    const rt = state.terminalRuntime;
    if (rt && rt.fitAddon) {
      setTimeout(() => {
        rt.fitAddon.fit();
        if (rt.ws?.readyState === WebSocket.OPEN) {
          rt.ws.send(JSON.stringify({ type: "resize", cols: rt.term.cols, rows: rt.term.rows }));
        }
        sizeLabel.textContent = `${rt.term.cols} × ${rt.term.rows}`;
      }, 60);
    }
  };
  document.getElementById("tb-copy-ssh").onclick = () => {
    if (!selectedSessionObj) {
      toast("请先选择左侧会话", "err");
      return;
    }
    copyText(screenLocalAttachCmd(username, sshHost, selectedSessionObj.id));
  };

  renderSessionsList();

  // Auto-reattach previously selected session if it is still alive
  if (state.terminalActiveSession) {
    const prev = sessions.find(
      (s) => s.id === state.terminalActiveSession && s.state !== "dead"
    );
    if (prev) {
      await attachTerminalSession(prev);
    } else {
      state.terminalActiveSession = null;
    }
  }
}

/* =========================================================================
   Systemd Service Manager (User `systemctl --user` & Admin `systemctl`)
   ========================================================================= */
function systemdStateBadge(rec) {
  const active = rec.active_state || "inactive";
  const sub = rec.sub_state || "";
  if (active === "active") {
    const label = sub && sub !== "running" ? `运行中 (${sub})` : "运行中";
    return `<span class="badge badge-success badge-dot">${esc(label)}</span>`;
  }
  if (active === "failed") {
    return `<span class="badge badge-danger badge-dot">异常失败</span>`;
  }
  if (active === "activating" || active === "reloading") {
    return `<span class="badge badge-info badge-dot">启动中</span>`;
  }
  if (active === "deactivating") {
    return `<span class="badge badge-warning badge-dot">停止中</span>`;
  }
  return `<span class="badge">${esc(sub ? `未运行 (${sub})` : "未运行")}</span>`;
}

function systemdBootBadge(ufState) {
  if (ufState === "enabled") return `<span class="badge badge-info">开机自启</span>`;
  if (ufState === "disabled") return `<span class="badge">手动启动</span>`;
  if (ufState === "static") return `<span class="badge">静态依赖</span>`;
  if (ufState === "masked") return `<span class="badge badge-danger">已屏蔽</span>`;
  return ufState ? `<span class="badge">${esc(ufState)}</span>` : "";
}

function buildSystemdIni({
  description,
  execStart,
  workingDirectory,
  user,
  restart,
  restartSec,
  envLines,
  scope,
}) {
  const lines = [
    "[Unit]",
    `Description=${description || "Custom Managed Service"}`,
    "After=network-online.target",
    "Wants=network-online.target",
    "",
    "[Service]",
    "Type=simple",
  ];
  if (scope === "system" && user) lines.push(`User=${user}`);
  if (workingDirectory) lines.push(`WorkingDirectory=${workingDirectory}`);
  for (const raw of (envLines || "").split("\n")) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    lines.push(`Environment="${trimmed.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`);
  }
  lines.push(`ExecStart=${execStart || "/usr/bin/python3 -m http.server 8000"}`);
  lines.push(`Restart=${restart || "on-failure"}`);
  if (restart !== "no") lines.push(`RestartSec=${restartSec || 3}`);
  lines.push("");
  lines.push("[Install]");
  lines.push(scope === "user" ? "WantedBy=default.target" : "WantedBy=multi-user.target");
  return lines.join("\n") + "\n";
}

function openSystemdLogsModal({ apiBase, unit, scope, logsUrl = "" }) {
  let lines = 200;
  let since = "";
  let priority = "";
  let keyword = "";
  let rawText = "";
  let autoTimer = null;

  const stopAuto = () => {
    if (autoTimer) {
      clearInterval(autoTimer);
      autoTimer = null;
    }
  };
  const endpointBase = logsUrl || `${apiBase}/units/${encodeURIComponent(unit)}/logs`;

  openModal(
    `服务日志 · ${unit}`,
    `
      <div class="row-between" style="margin-bottom:10px;gap:8px;flex-wrap:wrap">
        <div class="row" style="gap:6px;flex-wrap:wrap">
          <span class="badge badge-info">${scope === "user" ? "journalctl --user" : "journalctl (system)"}</span>
          <select id="jl-lines" style="width:auto;padding:5px 8px">
            <option value="100">100 行</option>
            <option value="200" selected>200 行</option>
            <option value="500">500 行</option>
            <option value="1000">1000 行</option>
          </select>
          <select id="jl-since" style="width:auto;padding:5px 8px">
            <option value="">全部时间</option>
            <option value="15 minutes ago">最近 15 分钟</option>
            <option value="1 hour ago">最近 1 小时</option>
            <option value="24 hours ago">最近 24 小时</option>
            <option value="today">今天</option>
          </select>
          <select id="jl-prio" style="width:auto;padding:5px 8px">
            <option value="">全部级别</option>
            <option value="err">仅错误 (err+)</option>
            <option value="warning">警告及以上</option>
            <option value="info">信息及以上</option>
          </select>
        </div>
        <div class="row" style="gap:6px">
          <label class="small muted" style="display:inline-flex;align-items:center;gap:5px;cursor:pointer;margin:0">
            <input type="checkbox" id="jl-auto" style="width:auto" /> 自动刷新
          </label>
          <button class="btn btn-sm" id="jl-refresh">刷新</button>
          <button class="btn btn-sm" id="jl-copy">复制</button>
          <button class="btn btn-sm" id="jl-dl">下载</button>
        </div>
      </div>
      <div class="field" style="margin-bottom:10px">
        <input id="jl-kw" placeholder="按关键字过滤日志行（本地即时筛选）…" />
      </div>
      <pre class="journal-pre" id="jl-out">正在加载日志…</pre>
    `,
    {
      size: "modal-lg",
      onClose: stopAuto,
      onMount: () => {
        const outEl = document.getElementById("jl-out");
        const renderFiltered = () => {
          if (!rawText) {
            outEl.textContent = "（暂无匹配日志记录）";
            return;
          }
          if (!keyword) {
            outEl.textContent = rawText;
          } else {
            const kw = keyword.toLowerCase();
            const filtered = rawText
              .split("\n")
              .filter((ln) => ln.toLowerCase().includes(kw))
              .join("\n");
            outEl.textContent = filtered || `（未找到包含 "${keyword}" 的日志行）`;
          }
          outEl.scrollTop = outEl.scrollHeight;
        };

        const loadLogs = async () => {
          try {
            const qs = new URLSearchParams({
              lines: String(lines),
              since,
              priority,
            });
            const res = await api(`${endpointBase}?${qs.toString()}`);
            rawText = res.content || "";
            renderFiltered();
          } catch (err) {
            outEl.textContent = `加载日志失败：${err.message}`;
          }
        };

        document.getElementById("jl-lines").onchange = (e) => {
          lines = Number(e.target.value || 200);
          loadLogs();
        };
        document.getElementById("jl-since").onchange = (e) => {
          since = e.target.value;
          loadLogs();
        };
        document.getElementById("jl-prio").onchange = (e) => {
          priority = e.target.value;
          loadLogs();
        };
        document.getElementById("jl-kw").oninput = (e) => {
          keyword = e.target.value.trim();
          renderFiltered();
        };
        document.getElementById("jl-auto").onchange = (e) => {
          stopAuto();
          if (e.target.checked) {
            autoTimer = setInterval(loadLogs, 4000);
          }
        };
        document.getElementById("jl-refresh").onclick = loadLogs;
        document.getElementById("jl-copy").onclick = () => copyText(outEl.textContent || "");
        document.getElementById("jl-dl").onclick = () =>
          downloadText(`${unit}.log`, outEl.textContent || "");
        loadLogs();
      },
    }
  );
}

async function openSystemdInspectModal({ apiBase, unit, scope, onChanged }) {
  let info;
  try {
    info = await api(`${apiBase}/units/${encodeURIComponent(unit)}`);
  } catch (err) {
    toast(err.message, "err");
    return;
  }
  const p = info.properties || {};
  const rec = info.record || {};
  const canEdit = Boolean(info.editable);
  const canDelete = Boolean(info.deletable);
  const isCritical = Boolean(info.is_critical);
  const isSelfLocked = Boolean(info.is_self_locked);

  openModal(
    `服务详情 · ${unit}`,
    `
      <div class="row-between" style="margin-bottom:12px;gap:8px;flex-wrap:wrap">
        <div class="row" style="gap:6px;flex-wrap:wrap">
          ${systemdStateBadge(rec)}
          ${systemdBootBadge(rec.unit_file_state)}
          ${info.is_custom ? `<span class="badge badge-info">自定义单元</span>` : `<span class="badge">内置单元</span>`}
          ${isCritical ? `<span class="badge badge-warning">核心受保护</span>` : ""}
        </div>
        <div class="row" style="gap:6px;flex-wrap:wrap">
          <button class="btn btn-sm" data-uop="start" ${isSelfLocked ? "disabled" : ""}>启动</button>
          <button class="btn btn-sm" data-uop="restart" ${isSelfLocked ? "disabled" : ""}>重启</button>
          <button class="btn btn-sm" data-uop="reload" ${isSelfLocked ? "disabled" : ""}>重载</button>
          <button class="btn btn-sm btn-danger" data-uop="stop" ${isCritical ? "disabled" : ""}>停止</button>
          ${
            rec.unit_file_state === "enabled"
              ? `<button class="btn btn-sm" data-uop="disable" ${isCritical ? "disabled" : ""}>禁用自启</button>`
              : `<button class="btn btn-sm" data-uop="enable" ${isSelfLocked ? "disabled" : ""}>启用自启</button>`
          }
          ${
            rec.active_state === "failed"
              ? `<button class="btn btn-sm" data-uop="reset-failed">重置失败</button>`
              : ""
          }
        </div>
      </div>

      <div class="unit-props-grid" style="margin-bottom:14px">
        <div class="unit-prop-row"><span class="unit-prop-k">主进程 PID</span><span class="unit-prop-v mono">${esc(p.main_pid || "-")}</span></div>
        <div class="unit-prop-row"><span class="unit-prop-k">内存占用</span><span class="unit-prop-v mono">${esc(p.memory_bytes ? fmtBytes(p.memory_bytes) : "-")}</span></div>
        <div class="unit-prop-row"><span class="unit-prop-k">启动时间</span><span class="unit-prop-v mono">${esc(p.active_since || "-")}</span></div>
        <div class="unit-prop-row"><span class="unit-prop-k">重启策略</span><span class="unit-prop-v mono">${esc(p.restart || "-")}</span></div>
        <div class="unit-prop-row" style="grid-column:1 / -1"><span class="unit-prop-k">单元文件路径</span><span class="unit-prop-v mono">${esc(info.fragment_path || info.custom_path || "-")}</span></div>
        ${p.working_directory ? `<div class="unit-prop-row" style="grid-column:1 / -1"><span class="unit-prop-k">工作目录</span><span class="unit-prop-v mono">${esc(p.working_directory)}</span></div>` : ""}
        ${p.exec_start ? `<div class="unit-prop-row" style="grid-column:1 / -1"><span class="unit-prop-k">ExecStart</span><span class="unit-prop-v mono">${esc(p.exec_start)}</span></div>` : ""}
      </div>

      <div class="field">
        <div class="row-between" style="margin-bottom:6px">
          <label style="margin:0">单元文件内容 <span class="muted small">${canEdit ? "（可编辑）" : "（只读）"}</span></label>
          <button class="btn btn-sm" id="sd-copy-unit">复制内容</button>
        </div>
        <textarea id="sd-unit-editor" class="unit-editor-area" ${canEdit ? "" : "readonly"}>${esc(info.content || "")}</textarea>
      </div>

      <div id="sd-insp-err" class="small" style="color:var(--danger);min-height:18px"></div>
      <div class="row-between" style="margin-top:8px;gap:8px;flex-wrap:wrap">
        <div>
          ${canDelete ? `<button class="btn btn-danger btn-sm" id="sd-delete-unit">删除自定义服务</button>` : ""}
        </div>
        <div class="row" style="gap:8px">
          <button class="btn" id="sd-insp-close">关闭</button>
          ${
            canEdit
              ? `<button class="btn" id="sd-save-only">保存并重载</button>
                 <button class="btn btn-primary" id="sd-save-restart">保存并重启</button>`
              : ""
          }
        </div>
      </div>
    `,
    {
      size: "modal-lg",
      onMount: () => {
        const errEl = document.getElementById("sd-insp-err");
        const editorEl = document.getElementById("sd-unit-editor");
        document.getElementById("sd-insp-close").onclick = closeModal;
        document.getElementById("sd-copy-unit").onclick = () => copyText(editorEl.value || "");

        document.querySelectorAll("[data-uop]").forEach((btn) => {
          btn.onclick = async () => {
            const op = btn.dataset.uop;
            errEl.textContent = "";
            btn.disabled = true;
            try {
              await api(`${apiBase}/units/${encodeURIComponent(unit)}/action`, {
                method: "POST",
                body: { op },
              });
              toast(`已对 ${unit} 执行 ${op}`);
              closeModal();
              if (onChanged) await onChanged();
            } catch (err) {
              errEl.textContent = err.message;
              btn.disabled = false;
            }
          };
        });

        const saveUnit = async (restartAfter) => {
          errEl.textContent = "";
          try {
            await api(`${apiBase}/units/${encodeURIComponent(unit)}`, {
              method: "PUT",
              body: {
                content: editorEl.value,
                enable: false,
                start: restartAfter,
              },
            });
            toast(restartAfter ? `已保存并重启 ${unit}` : `已保存并重载 ${unit}`);
            closeModal();
            if (onChanged) await onChanged();
          } catch (err) {
            errEl.textContent = err.message;
          }
        };

        const saveOnlyBtn = document.getElementById("sd-save-only");
        const saveRestartBtn = document.getElementById("sd-save-restart");
        if (saveOnlyBtn) saveOnlyBtn.onclick = () => saveUnit(false);
        if (saveRestartBtn) saveRestartBtn.onclick = () => saveUnit(true);

        const delBtn = document.getElementById("sd-delete-unit");
        if (delBtn) {
          delBtn.onclick = async () => {
            const ok = await confirmModal({
              title: "删除自定义服务",
              message: `确认停止、禁用并删除自定义服务文件 ${unit}？此操作不可撤销。`,
              confirmText: "确认删除",
              danger: true,
            });
            if (!ok) return;
            try {
              await api(`${apiBase}/units/${encodeURIComponent(unit)}`, { method: "DELETE" });
              toast(`已删除自定义服务 ${unit}`);
              closeModal();
              if (onChanged) await onChanged();
            } catch (err) {
              errEl.textContent = err.message;
            }
          };
        }
      },
    }
  );
}

function openCreateSystemdUnitModal({ apiBase, scope, defaultCwd, defaultUser, onSaved }) {
  let mode = "wizard"; // wizard | raw
  let rawTouched = false;

  const initialIni = buildSystemdIni({
    description: "",
    execStart: "",
    workingDirectory: defaultCwd || "",
    user: scope === "system" ? defaultUser || "" : "",
    restart: "on-failure",
    restartSec: 3,
    envLines: "",
    scope,
  });

  openModal(
    scope === "user" ? "新建用户级 Systemd 服务" : "新建系统级 Systemd 服务",
    `
      <div class="row-between" style="margin-bottom:12px;gap:8px;flex-wrap:wrap">
        <div class="tabs" style="margin:0;border-bottom:none">
          <button class="tab-btn active" id="sdu-tab-wiz">可视化向导</button>
          <button class="tab-btn" id="sdu-tab-raw">原始 .service 编辑</button>
        </div>
        <span class="small muted mono">${scope === "user" ? "~/.config/systemd/user/" : "/etc/systemd/system/"}</span>
      </div>

      <div class="field">
        <label>服务名称 <span class="muted small">（自动补全 .service 后缀）</span></label>
        <input id="sdu-name" class="mono" placeholder="例如 my-api 或 worker-bot.service" />
      </div>

      <div id="sdu-wiz-pane">
        <div class="field">
          <label>服务描述 (Description)</label>
          <input id="sdu-desc" placeholder="例如 My Background API Server" />
        </div>
        <div class="field">
          <label>启动命令 (ExecStart) <span class="muted small">（建议使用绝对路径）</span></label>
          <input id="sdu-exec" class="mono" placeholder="例如 /usr/bin/python3 -m http.server 20105" />
        </div>
        <div class="grid-2">
          <div class="field">
            <label>工作目录 (WorkingDirectory)</label>
            <input id="sdu-cwd" class="mono" value="${esc(defaultCwd || "")}" placeholder="/path/to/app" />
          </div>
          ${
            scope === "system"
              ? `<div class="field">
                   <label>运行用户 (User，留空为 root)</label>
                   <input id="sdu-user" class="mono" value="${esc(defaultUser || "")}" placeholder="可选，例如 www-data" />
                 </div>`
              : `<div class="field">
                   <label>重启延迟 (RestartSec)</label>
                   <input id="sdu-rsec" type="number" min="0" max="300" value="3" />
                 </div>`
          }
        </div>
        <div class="grid-2">
          <div class="field">
            <label>重启策略 (Restart)</label>
            <select id="sdu-restart">
              <option value="on-failure" selected>on-failure（异常退出时重启）</option>
              <option value="always">always（总是自动拉起）</option>
              <option value="no">no（不自动重启）</option>
            </select>
          </div>
          ${
            scope === "system"
              ? `<div class="field">
                   <label>重启延迟 (RestartSec)</label>
                   <input id="sdu-rsec" type="number" min="0" max="300" value="3" />
                 </div>`
              : `<div class="field">
                   <label>说明</label>
                   <div class="small muted" style="padding-top:9px">默认挂载到 <code>default.target</code></div>
                 </div>`
          }
        </div>
        <div class="field">
          <label>环境变量 <span class="muted small">（每行一个 KEY=VALUE）</span></label>
          <textarea id="sdu-env" class="mono" rows="3" placeholder="PORT=20105&#10;NODE_ENV=production"></textarea>
        </div>
      </div>

      <div id="sdu-raw-pane" class="hidden">
        <div class="field">
          <label>Unit 文件内容 (.service)</label>
          <textarea id="sdu-raw" class="unit-editor-area">${esc(initialIni)}</textarea>
        </div>
      </div>

      <div class="row" style="gap:16px;margin:8px 0">
        <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer">
          <input type="checkbox" id="sdu-enable" checked style="width:auto" /> 设为开机自启 (enable)
        </label>
        <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer">
          <input type="checkbox" id="sdu-start" checked style="width:auto" /> 保存后立即启动 (start)
        </label>
      </div>
      <div id="sdu-err" class="small" style="color:var(--danger);min-height:18px"></div>
      <div class="row-end" style="margin-top:8px">
        <button class="btn" id="sdu-cancel">取消</button>
        <button class="btn btn-primary" id="sdu-submit">保存并应用</button>
      </div>
    `,
    {
      size: "modal-lg",
      onMount: () => {
        const wizPane = document.getElementById("sdu-wiz-pane");
        const rawPane = document.getElementById("sdu-raw-pane");
        const tabWiz = document.getElementById("sdu-tab-wiz");
        const tabRaw = document.getElementById("sdu-tab-raw");
        const rawEl = document.getElementById("sdu-raw");
        const errEl = document.getElementById("sdu-err");

        const syncWizardToRaw = () => {
          if (rawTouched) return;
          rawEl.value = buildSystemdIni({
            description: document.getElementById("sdu-desc").value.trim(),
            execStart: document.getElementById("sdu-exec").value.trim(),
            workingDirectory: document.getElementById("sdu-cwd").value.trim(),
            user: document.getElementById("sdu-user")?.value.trim() || "",
            restart: document.getElementById("sdu-restart").value,
            restartSec: Number(document.getElementById("sdu-rsec").value || 3),
            envLines: document.getElementById("sdu-env").value,
            scope,
          });
        };

        ["sdu-desc", "sdu-exec", "sdu-cwd", "sdu-user", "sdu-restart", "sdu-rsec", "sdu-env"].forEach(
          (id) => {
            const el = document.getElementById(id);
            if (el) {
              el.oninput = syncWizardToRaw;
              el.onchange = syncWizardToRaw;
            }
          }
        );
        rawEl.oninput = () => { rawTouched = true; };

        tabWiz.onclick = () => {
          mode = "wizard";
          tabWiz.classList.add("active");
          tabRaw.classList.remove("active");
          wizPane.classList.remove("hidden");
          rawPane.classList.add("hidden");
        };
        tabRaw.onclick = () => {
          syncWizardToRaw();
          mode = "raw";
          tabRaw.classList.add("active");
          tabWiz.classList.remove("active");
          rawPane.classList.remove("hidden");
          wizPane.classList.add("hidden");
        };

        document.getElementById("sdu-cancel").onclick = closeModal;
        document.getElementById("sdu-submit").onclick = async () => {
          errEl.textContent = "";
          let unitName = document.getElementById("sdu-name").value.trim();
          if (!unitName) {
            errEl.textContent = "请输入服务名称";
            return;
          }
          if (!unitName.includes(".")) unitName += ".service";
          if (mode === "wizard") {
            const execVal = document.getElementById("sdu-exec").value.trim();
            if (!execVal) {
              errEl.textContent = "请填写启动命令 (ExecStart)，或切换到原始编辑模式";
              return;
            }
            rawTouched = false;
            syncWizardToRaw();
          }
          const btn = document.getElementById("sdu-submit");
          btn.disabled = true;
          btn.textContent = "保存中…";
          try {
            await api(`${apiBase}/units/${encodeURIComponent(unitName)}`, {
              method: "PUT",
              body: {
                content: rawEl.value,
                enable: document.getElementById("sdu-enable").checked,
                start: document.getElementById("sdu-start").checked,
              },
            });
            closeModal();
            toast(`已创建并应用服务 ${unitName}`);
            if (onSaved) await onSaved();
          } catch (err) {
            errEl.textContent = err.message;
            btn.disabled = false;
            btn.textContent = "保存并应用";
          }
        };
      },
    }
  );
}

async function viewSystemd(main, { scope = "user" } = {}) {
  if (state.systemdScope !== scope) {
    state.systemdScope = scope;
    state.systemdFilter = "all";
    state.systemdQuery = "";
  }
  const isUserScope = scope === "user";
  const apiBase = isUserScope
    ? `/api/users/${targetSlug()}/systemd`
    : "/api/admin/systemd";

  const data = await api(
    `${apiBase}?include_transient=${state.systemdIncludeTransient ? "true" : "false"}`
  );
  const units = data.units || [];
  const summary = data.summary || {
    total: units.length,
    active: 0,
    failed: 0,
    inactive: 0,
    custom: 0,
    enabled: 0,
  };
  const activeUser = state.targetProfile || state.me;

  const pageTitle = isUserScope ? "用户级服务管理" : "宿主机系统服务";
  const pageSub = isUserScope
    ? `管理 ${esc(data.username || activeUser.username)} 的 systemctl --user 服务（目录 ${esc(data.custom_dir || "~/.config/systemd/user")}）`
    : `管理宿主机全局 systemctl 服务（自定义目录 ${esc(data.custom_dir || "/etc/systemd/system")}，核心系统服务已自动保护）`;

  main.innerHTML = `
    <div class="page-head">
      <div>
        <div class="row" style="gap:10px;flex-wrap:wrap">
          <h1>${pageTitle}</h1>
          ${
            isUserScope
              ? `<span class="badge ${data.linger ? "badge-success badge-dot" : "badge-warning badge-dot"}">
                   ${data.linger ? "Linger 已开启" : "Linger 未开启"}
                 </span>`
              : `<span class="badge badge-info">管理员 · 系统级</span>`
          }
        </div>
        <div class="page-sub">${pageSub}</div>
      </div>
      <div class="row" style="flex-wrap:wrap;gap:8px">
        ${
          isUserScope && isAdmin() && !state.impersonate
            ? `<button class="btn" id="sd-jump-sys">宿主机系统服务 →</button>`
            : !isUserScope
              ? `<button class="btn" id="sd-jump-user">← 我的用户服务</button>`
              : ""
        }
        ${
          isUserScope
            ? `<button class="btn" id="sd-toggle-linger">${data.linger ? "关闭 Linger" : "开启 Linger"}</button>`
            : ""
        }
        <button class="btn" id="sd-daemon-reload">daemon-reload</button>
        <button class="btn btn-primary" id="sd-new-unit">+ 新建服务</button>
      </div>
    </div>

    ${
      isUserScope && data.bus_active === false
        ? `<div class="card" style="border-color:var(--warning);background:var(--warning-bg)">
             <div class="row-between" style="gap:12px;flex-wrap:wrap">
               <div>
                 <div style="font-weight:700">当前用户的 systemd --user 会话尚未启动</div>
                 <div class="small muted">开启 Linger 后可自动拉起用户 systemd 实例，使服务在退出 SSH 后保持后台常驻。</div>
               </div>
               <button class="btn btn-primary" id="sd-init-linger">立即开启 Linger 并启动</button>
             </div>
           </div>`
        : ""
    }

    <div class="systemd-kpi-grid">
      <button class="systemd-kpi ${state.systemdFilter === "all" ? "active" : ""}" data-sdf="all">
        <div class="systemd-kpi-label">全部服务</div>
        <div class="systemd-kpi-val tabular">${summary.total}</div>
      </button>
      <button class="systemd-kpi ${state.systemdFilter === "active" ? "active" : ""}" data-sdf="active">
        <div class="systemd-kpi-label">运行中 (active)</div>
        <div class="systemd-kpi-val tabular" style="color:var(--success)">${summary.active}</div>
      </button>
      <button class="systemd-kpi ${state.systemdFilter === "failed" ? "active" : ""}" data-sdf="failed">
        <div class="systemd-kpi-label">异常失败 (failed)</div>
        <div class="systemd-kpi-val tabular" style="color:${summary.failed > 0 ? "var(--danger)" : "var(--text)"}">${summary.failed}</div>
      </button>
      <button class="systemd-kpi ${state.systemdFilter === "custom" ? "active" : ""}" data-sdf="custom">
        <div class="systemd-kpi-label">自定义单元</div>
        <div class="systemd-kpi-val tabular" style="color:var(--primary)">${summary.custom}</div>
      </button>
    </div>

    <div class="card">
      <div class="systemd-toolbar" style="margin-bottom:14px">
        <div class="systemd-filter-pills">
          ${[
            ["all", "全部"],
            ["active", "运行中"],
            ["inactive", "未运行"],
            ["failed", "失败"],
            ["enabled", "开机自启"],
            ["custom", "自定义"],
          ]
            .map(
              ([k, lbl]) =>
                `<button class="btn btn-sm ${state.systemdFilter === k ? "btn-primary" : ""}" data-sdf="${k}">${lbl}</button>`
            )
            .join("")}
        </div>
        <div class="row" style="gap:10px;flex-wrap:wrap">
          <label class="small muted" style="display:inline-flex;align-items:center;gap:5px;cursor:pointer;margin:0">
            <input type="checkbox" id="sd-inc-trans" ${state.systemdIncludeTransient ? "checked" : ""} style="width:auto" />
            显示瞬态单元
          </label>
          <input id="sd-search" placeholder="搜索服务名或描述…" value="${esc(state.systemdQuery)}" style="width:220px" />
          <button class="btn btn-sm" id="sd-refresh">刷新</button>
        </div>
      </div>

      <div class="table-wrap" id="sd-table-wrap"></div>
    </div>
  `;

  const tableWrap = document.getElementById("sd-table-wrap");

  const renderTable = () => {
    const q = (state.systemdQuery || "").trim().toLowerCase();
    const f = state.systemdFilter;
    const filtered = units.filter((u) => {
      if (f === "active" && u.active_state !== "active") return false;
      if (f === "failed" && u.active_state !== "failed") return false;
      if (f === "inactive" && (u.active_state === "active" || u.active_state === "failed")) return false;
      if (f === "enabled" && u.unit_file_state !== "enabled") return false;
      if (f === "custom" && !u.is_custom) return false;
      if (q) {
        const hay = `${u.unit} ${u.description || ""} ${u.fragment_path || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      tableWrap.innerHTML = `<div class="muted small" style="padding:28px;text-align:center">当前筛选条件下暂无匹配服务</div>`;
      return;
    }

    tableWrap.innerHTML = `
      <table>
        <thead>
          <tr>
            <th>服务单元</th>
            <th>状态</th>
            <th>PID / 内存</th>
            <th>自启状态</th>
            <th style="text-align:right">操作</th>
          </tr>
        </thead>
        <tbody>
          ${filtered
            .map((u) => {
              const running = u.active_state === "active";
              return `
                <tr>
                  <td>
                    <div class="unit-title-cell">
                      <div class="unit-name-row">
                        <span class="mono" style="font-weight:700">${esc(u.unit)}</span>
                        ${u.is_custom ? `<span class="badge badge-info">自定义</span>` : ""}
                        ${u.is_critical ? `<span class="badge badge-warning">受保护</span>` : ""}
                        ${u.transient ? `<span class="badge">瞬态</span>` : ""}
                      </div>
                      ${u.description ? `<div class="unit-desc" title="${esc(u.description)}">${esc(u.description)}</div>` : ""}
                    </div>
                  </td>
                  <td>${systemdStateBadge(u)}</td>
                  <td class="mono small tabular">
                    <div>${u.main_pid ? `PID ${u.main_pid}` : "-"}</div>
                    <div class="muted">${u.memory_bytes ? fmtBytes(u.memory_bytes) : "-"}</div>
                  </td>
                  <td>${systemdBootBadge(u.unit_file_state) || `<span class="muted small">-</span>`}</td>
                  <td style="text-align:right;white-space:nowrap">
                    <div class="row-end" style="gap:5px;flex-wrap:wrap">
                      ${
                        running
                          ? `<button class="btn btn-sm" data-sd-act="restart" data-unit="${esc(u.unit)}" ${u.is_self_locked ? 'disabled title="核心守护进程不可在面板重启"' : ""}>重启</button>
                             <button class="btn btn-sm btn-danger" data-sd-act="stop" data-unit="${esc(u.unit)}" ${u.is_critical ? 'disabled title="受保护的关键系统服务不可停止"' : ""}>停止</button>`
                          : `<button class="btn btn-sm btn-primary" data-sd-act="start" data-unit="${esc(u.unit)}" ${u.is_self_locked ? "disabled" : ""}>启动</button>`
                      }
                      <button class="btn btn-sm" data-sd-logs="${esc(u.unit)}">日志</button>
                      <button class="btn btn-sm" data-sd-inspect="${esc(u.unit)}">${u.editable ? "编辑" : "详情"}</button>
                    </div>
                  </td>
                </tr>
              `;
            })
            .join("")}
        </tbody>
      </table>
    `;

    tableWrap.querySelectorAll("[data-sd-act]").forEach((btn) => {
      btn.onclick = async () => {
        const op = btn.dataset.sdAct;
        const unit = btn.dataset.unit;
        if (op === "stop" && !isUserScope) {
          const ok = await confirmModal({
            title: "停止系统服务",
            message: `确认停止宿主机系统服务 ${unit}？`,
            confirmText: "确认停止",
            danger: true,
          });
          if (!ok) return;
        }
        btn.disabled = true;
        try {
          await api(`${apiBase}/units/${encodeURIComponent(unit)}/action`, {
            method: "POST",
            body: { op },
          });
          toast(`已对 ${unit} 执行 ${op}`);
          await viewSystemd(main, { scope });
        } catch (err) {
          toast(err.message, "err");
          btn.disabled = false;
        }
      };
    });

    tableWrap.querySelectorAll("[data-sd-logs]").forEach((btn) => {
      btn.onclick = () => openSystemdLogsModal({ apiBase, unit: btn.dataset.sdLogs, scope });
    });

    tableWrap.querySelectorAll("[data-sd-inspect]").forEach((btn) => {
      btn.onclick = () =>
        openSystemdInspectModal({
          apiBase,
          unit: btn.dataset.sdInspect,
          scope,
          onChanged: () => viewSystemd(main, { scope }),
        });
    });
  };

  renderTable();

  main.querySelectorAll("[data-sdf]").forEach((btn) => {
    btn.onclick = () => {
      state.systemdFilter = btn.dataset.sdf;
      main.querySelectorAll(".systemd-kpi").forEach((el) =>
        el.classList.toggle("active", el.dataset.sdf === state.systemdFilter)
      );
      main.querySelectorAll(".systemd-filter-pills [data-sdf]").forEach((el) =>
        el.classList.toggle("btn-primary", el.dataset.sdf === state.systemdFilter)
      );
      renderTable();
    };
  });

  document.getElementById("sd-search").oninput = (e) => {
    state.systemdQuery = e.target.value;
    renderTable();
  };
  document.getElementById("sd-inc-trans").onchange = async (e) => {
    state.systemdIncludeTransient = e.target.checked;
    await viewSystemd(main, { scope });
  };
  document.getElementById("sd-refresh").onclick = () => viewSystemd(main, { scope });
  document.getElementById("sd-daemon-reload").onclick = async () => {
    try {
      await api(`${apiBase}/daemon-reload`, { method: "POST" });
      toast("已完成 daemon-reload");
      await viewSystemd(main, { scope });
    } catch (err) {
      toast(err.message, "err");
    }
  };
  document.getElementById("sd-new-unit").onclick = () =>
    openCreateSystemdUnitModal({
      apiBase,
      scope,
      defaultCwd: isUserScope ? activeUser.home_dir || "" : "/opt",
      defaultUser: isUserScope ? activeUser.username : "",
      onSaved: () => viewSystemd(main, { scope }),
    });

  const jumpSys = document.getElementById("sd-jump-sys");
  if (jumpSys) jumpSys.onclick = () => navigateTo("admin-systemd");
  const jumpUser = document.getElementById("sd-jump-user");
  if (jumpUser) jumpUser.onclick = () => navigateTo("systemd");

  const doLinger = async (enabled) => {
    try {
      await api(`${apiBase}/linger`, { method: "POST", body: { enabled } });
      toast(enabled ? "已开启 Linger 并启动用户 systemd" : "已关闭 Linger");
      await viewSystemd(main, { scope });
    } catch (err) {
      toast(err.message, "err");
    }
  };
  const toggleLingerBtn = document.getElementById("sd-toggle-linger");
  if (toggleLingerBtn) toggleLingerBtn.onclick = () => doLinger(!data.linger);
  const initLingerBtn = document.getElementById("sd-init-linger");
  if (initLingerBtn) initLingerBtn.onclick = () => doLinger(true);
}

/* =========================================================================
   File Manager (User Home Jail & Admin Full-System Mode)
   ========================================================================= */
function fileIconTag(entry) {
  if (entry.kind === "dir") return `<span class="fm-icon dir">DIR</span>`;
  if (entry.is_image) return `<span class="fm-icon img">IMG</span>`;
  if (entry.is_archive) return `<span class="fm-icon arch">ARC</span>`;
  if (entry.is_text) return `<span class="fm-icon code">TXT</span>`;
  return `<span class="fm-icon file">BIN</span>`;
}

function uploadFileWithProgress(url, formData, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url, true);
    xhr.withCredentials = true;
    if (state.csrf) xhr.setRequestHeader("X-CSRF-Token", state.csrf);
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && onProgress) {
        onProgress(Math.round((ev.loaded / ev.total) * 100), ev.loaded, ev.total);
      }
    };
    xhr.onload = () => {
      let body = {};
      try { body = JSON.parse(xhr.responseText || "{}"); } catch {}
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(body);
      } else {
        reject(new Error(body.detail || `上传失败 (${xhr.status})`));
      }
    };
    xhr.onerror = () => reject(new Error("网络异常，上传中断"));
    xhr.send(formData);
  });
}

async function openFileEditorModal({ apiBase, path, onSaved }) {
  let info;
  try {
    info = await api(`${apiBase}/read?path=${encodeURIComponent(path)}`);
  } catch (err) {
    toast(err.message, "err");
    return;
  }
  if (info.is_binary) {
    toast("该文件为二进制文件，请直接下载查看", "err");
    return;
  }
  let dirty = false;
  let onKeyDown = null;

  openModal(
    `编辑文件 · ${info.name}`,
    `
      <div class="row-between" style="margin-bottom:8px;gap:8px;flex-wrap:wrap">
        <span class="mono small muted truncate" style="max-width:500px" title="${esc(info.path)}">${esc(info.path)}</span>
        <div class="row" style="gap:8px">
          <span class="badge" id="fe-dirty-badge">已同步</span>
          <span class="small muted mono">${esc(fmtBytes(info.size))} · ${esc(info.mode_octal || "")}</span>
        </div>
      </div>
      <textarea id="fe-content" class="fm-editor-area" spellcheck="false">${esc(info.content || "")}</textarea>
      <div id="fe-err" class="small" style="color:var(--danger);min-height:18px;margin-top:6px"></div>
      <div class="row-between" style="margin-top:6px">
        <span class="small muted">快捷键：Ctrl / Cmd + S 立即保存</span>
        <div class="row" style="gap:8px">
          <button class="btn" id="fe-close">关闭</button>
          <button class="btn btn-primary" id="fe-save">保存文件</button>
        </div>
      </div>
    `,
    {
      size: "modal-lg",
      backdropClose: false,
      onClose: () => {
        if (onKeyDown) window.removeEventListener("keydown", onKeyDown);
      },
      onMount: () => {
        const ta = document.getElementById("fe-content");
        const badge = document.getElementById("fe-dirty-badge");
        const errEl = document.getElementById("fe-err");
        const saveBtn = document.getElementById("fe-save");

        const doSave = async () => {
          errEl.textContent = "";
          saveBtn.disabled = true;
          saveBtn.textContent = "保存中…";
          try {
            await api(`${apiBase}/write`, {
              method: "PUT",
              body: { path: info.path, content: ta.value },
            });
            dirty = false;
            badge.className = "badge badge-success";
            badge.textContent = "已保存";
            toast(`已保存 ${info.name}`);
            if (onSaved) await onSaved();
          } catch (err) {
            errEl.textContent = err.message;
          } finally {
            saveBtn.disabled = false;
            saveBtn.textContent = "保存文件";
          }
        };

        ta.oninput = () => {
          if (!dirty) {
            dirty = true;
            badge.className = "badge badge-warning";
            badge.textContent = "未保存";
          }
        };
        ta.onkeydown = (e) => {
          if (e.key === "Tab") {
            e.preventDefault();
            const s = ta.selectionStart;
            const end = ta.selectionEnd;
            ta.value = ta.value.slice(0, s) + "  " + ta.value.slice(end);
            ta.selectionStart = ta.selectionEnd = s + 2;
            ta.dispatchEvent(new Event("input"));
          }
        };
        onKeyDown = (e) => {
          if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
            e.preventDefault();
            doSave();
          }
        };
        window.addEventListener("keydown", onKeyDown);
        saveBtn.onclick = doSave;
        document.getElementById("fe-close").onclick = async () => {
          if (dirty) {
            const ok = await confirmModal({
              title: "放弃未保存更改",
              message: `文件 ${info.name} 还有未保存的修改，确认关闭？`,
              confirmText: "放弃修改",
              danger: true,
            });
            if (!ok) return;
          }
          closeModal();
        };
      },
    }
  );
}

function openImagePreviewModal({ apiBase, entry }) {
  const url = `${apiBase}/preview?path=${encodeURIComponent(entry.path)}&_t=${Date.now()}`;
  const dlUrl = `${apiBase}/download?path=${encodeURIComponent(entry.path)}`;
  openModal(
    `图片预览 · ${entry.name}`,
    `
      <div style="text-align:center;background:var(--surface-2);border:1px solid var(--border);border-radius:12px;padding:16px;max-height:66vh;overflow:auto">
        <img src="${esc(url)}" alt="${esc(entry.name)}" style="max-width:100%;max-height:60vh;border-radius:8px;object-fit:contain" />
      </div>
      <div class="row-between" style="margin-top:12px">
        <span class="small muted mono">${esc(fmtBytes(entry.size))} · ${esc(entry.path)}</span>
        <div class="row" style="gap:8px">
          <a class="btn btn-sm" href="${esc(dlUrl)}" download>下载原图</a>
          <button class="btn btn-sm btn-primary" id="img-prev-close">关闭</button>
        </div>
      </div>
    `,
    {
      size: "modal-lg",
      onMount: () => {
        document.getElementById("img-prev-close").onclick = closeModal;
      },
    }
  );
}

function openChmodModal({ apiBase, entry, onDone }) {
  openModal(
    `修改权限 · ${entry.name}`,
    `
      <div class="field">
        <label>目标路径</label>
        <div class="code-box mono">${esc(entry.path)}</div>
      </div>
      <div class="field">
        <label>八进制权限（当前 ${esc(entry.mode_octal)} / ${esc(entry.mode_rwx)}）</label>
        <input id="chm-mode" class="mono" value="${esc(entry.mode_octal)}" placeholder="例如 0644 或 0755" />
      </div>
      <div class="row" style="gap:6px;margin-bottom:10px">
        <span class="small muted">快捷预设：</span>
        <button class="btn btn-sm" data-m="0644">0644 (普通文件)</button>
        <button class="btn btn-sm" data-m="0755">0755 (可执行/目录)</button>
        <button class="btn btn-sm" data-m="0600">0600 (私密密钥)</button>
        <button class="btn btn-sm" data-m="0700">0700 (私密目录)</button>
      </div>
      ${
        entry.kind === "dir"
          ? `<label style="display:inline-flex;align-items:center;gap:6px;margin-bottom:8px;cursor:pointer">
               <input type="checkbox" id="chm-rec" style="width:auto" /> 递归应用到所有子目录与文件
             </label>`
          : ""
      }
      <div id="chm-err" class="small" style="color:var(--danger);min-height:18px"></div>
      <div class="row-end" style="margin-top:8px">
        <button class="btn" id="chm-cancel">取消</button>
        <button class="btn btn-primary" id="chm-save">应用权限</button>
      </div>
    `,
    {
      size: "modal-sm",
      onMount: () => {
        const modeEl = document.getElementById("chm-mode");
        document.querySelectorAll("[data-m]").forEach((b) => {
          b.onclick = () => { modeEl.value = b.dataset.m; };
        });
        document.getElementById("chm-cancel").onclick = closeModal;
        document.getElementById("chm-save").onclick = async () => {
          const errEl = document.getElementById("chm-err");
          errEl.textContent = "";
          try {
            await api(`${apiBase}/chmod`, {
              method: "POST",
              body: {
                path: entry.path,
                mode: modeEl.value.trim(),
                recursive: Boolean(document.getElementById("chm-rec")?.checked),
              },
            });
            closeModal();
            toast(`权限已更新为 ${modeEl.value.trim()}`);
            if (onDone) await onDone();
          } catch (err) {
            errEl.textContent = err.message;
          }
        };
      },
    }
  );
}

function openRenameOrCopyModal({ apiBase, entry, mode = "rename", onDone }) {
  const isCopy = mode === "copy";
  const suggested = isCopy ? `${entry.path}.copy` : entry.path;
  openModal(
    isCopy ? `复制 · ${entry.name}` : `重命名 / 移动 · ${entry.name}`,
    `
      <div class="field">
        <label>源路径</label>
        <div class="code-box mono">${esc(entry.path)}</div>
      </div>
      <div class="field">
        <label>目标路径 <span class="muted small">（可改名或修改目录路径）</span></label>
        <input id="rc-dst" class="mono" value="${esc(suggested)}" />
      </div>
      <div id="rc-err" class="small" style="color:var(--danger);min-height:18px"></div>
      <div class="row-end" style="margin-top:8px">
        <button class="btn" id="rc-cancel">取消</button>
        <button class="btn btn-primary" id="rc-ok">${isCopy ? "确认复制" : "确认移动"}</button>
      </div>
    `,
    {
      onMount: () => {
        const dstEl = document.getElementById("rc-dst");
        dstEl.focus();
        document.getElementById("rc-cancel").onclick = closeModal;
        document.getElementById("rc-ok").onclick = async () => {
          const errEl = document.getElementById("rc-err");
          errEl.textContent = "";
          try {
            await api(`${apiBase}/${isCopy ? "copy" : "rename"}`, {
              method: "POST",
              body: { src_path: entry.path, dst_path: dstEl.value.trim() },
            });
            closeModal();
            toast(isCopy ? "已复制完成" : "已重命名/移动完成");
            if (onDone) await onDone();
          } catch (err) {
            errEl.textContent = err.message;
          }
        };
      },
    }
  );
}

function openCompressModal({ apiBase, paths, destDir, onDone }) {
  const defaultName =
    paths.length === 1
      ? `${paths[0].split("/").filter(Boolean).pop() || "archive"}.zip`
      : `archive-${Math.random().toString(36).slice(2, 6)}.zip`;
  openModal(
    `打包压缩 (${paths.length} 项)`,
    `
      <div class="field">
        <label>压缩包文件名</label>
        <input id="cmp-name" class="mono" value="${esc(defaultName)}" />
      </div>
      <div class="field">
        <label>归档格式</label>
        <select id="cmp-fmt">
          <option value="zip" selected>ZIP (.zip)</option>
          <option value="tar.gz">TAR.GZ (.tar.gz)</option>
        </select>
      </div>
      <div id="cmp-err" class="small" style="color:var(--danger);min-height:18px"></div>
      <div class="row-end" style="margin-top:8px">
        <button class="btn" id="cmp-cancel">取消</button>
        <button class="btn btn-primary" id="cmp-ok">开始压缩</button>
      </div>
    `,
    {
      size: "modal-sm",
      onMount: () => {
        const nameEl = document.getElementById("cmp-name");
        const fmtEl = document.getElementById("cmp-fmt");
        fmtEl.onchange = () => {
          const base = nameEl.value.replace(/\.(zip|tar\.gz|tgz)$/i, "");
          nameEl.value = fmtEl.value === "zip" ? `${base}.zip` : `${base}.tar.gz`;
        };
        document.getElementById("cmp-cancel").onclick = closeModal;
        document.getElementById("cmp-ok").onclick = async () => {
          const errEl = document.getElementById("cmp-err");
          const btn = document.getElementById("cmp-ok");
          errEl.textContent = "";
          btn.disabled = true;
          btn.textContent = "压缩中…";
          try {
            const res = await api(`${apiBase}/compress`, {
              method: "POST",
              body: {
                paths,
                dest_dir: destDir,
                archive_name: nameEl.value.trim(),
                format: fmtEl.value,
              },
            });
            closeModal();
            toast(`已生成压缩包（含 ${res.files} 个文件）`);
            if (onDone) await onDone();
          } catch (err) {
            errEl.textContent = err.message;
            btn.disabled = false;
            btn.textContent = "开始压缩";
          }
        };
      },
    }
  );
}

async function viewFiles(main) {
  const canSystem = isAdmin() && !state.impersonate;
  if (!canSystem && state.filesScope === "system") {
    state.filesScope = "user";
    state.filesPath = "";
  }
  const isSys = state.filesScope === "system";
  const apiBase = isSys ? "/api/admin/files" : `/api/users/${targetSlug()}/files`;
  const activeUser = state.targetProfile || state.me;

  const isSearching = Boolean(state.filesSearchQuery.trim());
  let data;
  let searchData = null;
  if (isSearching) {
    const baseQuery = new URLSearchParams({
      path: state.filesPath || (isSys ? "/" : ""),
      show_hidden: state.filesShowHidden ? "true" : "false",
    });
    const sq = new URLSearchParams({
      path: state.filesPath || (isSys ? "/" : ""),
      query: state.filesSearchQuery.trim(),
    });
    [data, searchData] = await Promise.all([
      api(`${apiBase}/list?${baseQuery.toString()}`),
      api(`${apiBase}/search?${sq.toString()}`),
    ]);
  } else {
    const qs = new URLSearchParams({
      path: state.filesPath || (isSys ? "/" : ""),
      show_hidden: state.filesShowHidden ? "true" : "false",
    });
    data = await api(`${apiBase}/list?${qs.toString()}`);
  }
  state.filesPath = data.path;
  const entries = searchData ? searchData.entries || [] : data.entries || [];
  const selected = new Set();

  const diskBadge = data.disk
    ? `<span class="badge">磁盘可用 ${esc(fmtBytes(data.disk.free))} / ${esc(fmtBytes(data.disk.total))}</span>`
    : "";

  main.innerHTML = `
    <div class="page-head">
      <div>
        <div class="row" style="gap:10px;flex-wrap:wrap">
          <h1>文件管理</h1>
          <span class="badge ${isSys ? "badge-warning" : "badge-info"}">
            ${isSys ? "宿主机全机 (/)" : `家目录 · ${esc(activeUser.username)}`}
          </span>
          ${diskBadge}
        </div>
        <div class="page-sub">支持拖拽多文件上传（单文件最大 100 MiB）、在线代码编辑、权限修改与 ZIP / TAR.GZ 压缩解压</div>
      </div>
      <div class="row" style="gap:8px;flex-wrap:wrap">
        ${
          canSystem
            ? `<div class="fm-scope-switch">
                 <button class="fm-scope-btn ${!isSys ? "active" : ""}" id="fm-sc-user">家目录</button>
                 <button class="fm-scope-btn ${isSys ? "active" : ""}" id="fm-sc-sys">全机文件系统</button>
               </div>`
            : ""
        }
        <input type="file" id="fm-upload-input" multiple class="hidden" />
        <button class="btn btn-primary" id="fm-btn-upload">上传文件</button>
        <button class="btn" id="fm-btn-newfile">+ 文件</button>
        <button class="btn" id="fm-btn-newdir">+ 目录</button>
        <button class="btn" id="fm-btn-refresh">刷新</button>
      </div>
    </div>

    <div class="card fm-dropzone" id="fm-dropzone">
      <div class="fm-path-bar">
        <div class="row" style="gap:6px;flex:1;min-width:220px">
          <button class="btn btn-sm" id="fm-btn-up" ${data.parent_path ? "" : "disabled"} title="返回上级目录">↑ 上级</button>
          <div class="fm-breadcrumbs" id="fm-breadcrumbs">
            ${(data.breadcrumbs || [])
              .map((c, idx, arr) => {
                const isLast = idx === arr.length - 1;
                return `${idx > 0 ? `<span class="fm-crumb-sep">/</span>` : ""}<button class="fm-crumb mono ${isLast ? "current" : ""}" data-cpath="${esc(c.path)}">${esc(c.label)}</button>`;
              })
              .join("")}
          </div>
          <button class="btn btn-sm" id="fm-btn-goto" title="手动输入路径跳转">跳转路径</button>
        </div>
        <div class="row" style="gap:8px;flex-wrap:wrap">
          ${
            !isSys
              ? `<button class="btn btn-sm" id="fm-open-term" title="在当前目录启动 Screen 持久终端">在此打开终端</button>
                 <button class="btn btn-sm ${data.has_package_json ? "btn-primary" : ""}" id="fm-host-node" title="将当前目录托管为 Node.js 服务">
                   ${data.has_package_json ? "检测到 package.json · 托管为 Node 应用" : "托管为 Node 应用"}
                 </button>`
              : ""
          }
          <label class="small muted" style="display:inline-flex;align-items:center;gap:5px;cursor:pointer;margin:0">
            <input type="checkbox" id="fm-show-hidden" ${state.filesShowHidden ? "checked" : ""} style="width:auto" /> 隐藏文件
          </label>
          <input id="fm-search-input" placeholder="递归搜索文件名 (回车)…" value="${esc(state.filesSearchQuery)}" style="width:200px" />
          ${isSearching ? `<button class="btn btn-sm" id="fm-clear-search">退出搜索</button>` : ""}
        </div>
      </div>

      <div class="fm-upload-progress hidden" id="fm-upload-progress">
        <div class="row-between" style="margin-bottom:6px">
          <span class="small mono" id="fm-up-label">正在上传…</span>
          <span class="small mono" id="fm-up-pct">0%</span>
        </div>
        <div class="thick-track"><div class="thick-fill" id="fm-up-bar" style="width:0%"></div></div>
      </div>

      <div class="fm-batch-bar hidden" id="fm-batch-bar">
        <span class="small" style="font-weight:700" id="fm-batch-count">已选择 0 项</span>
        <div class="row" style="gap:6px">
          <button class="btn btn-sm" id="fm-batch-compress">打包压缩</button>
          <button class="btn btn-sm btn-danger" id="fm-batch-delete">批量删除</button>
          <button class="btn btn-sm" id="fm-batch-clear">取消选择</button>
        </div>
      </div>

      ${
        isSearching
          ? `<div class="small muted" style="margin-bottom:10px">在 <span class="mono">${esc(data.path)}</span> 下搜索 "<strong class="mono">${esc(state.filesSearchQuery)}</strong>" 共找到 ${entries.length} 项${searchData?.truncated ? "（仅展示前 120 项）" : ""}</div>`
          : ""
      }

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:32px"><input type="checkbox" id="fm-check-all" style="width:auto" /></th>
              <th>名称</th>
              <th>大小</th>
              <th>权限</th>
              <th>所有者</th>
              <th>修改时间</th>
              <th style="text-align:right">操作</th>
            </tr>
          </thead>
          <tbody id="fm-tbody">
            ${
              entries.length === 0
                ? `<tr><td colspan="7" class="muted small" style="text-align:center;padding:30px">当前目录为空（可将本地文件直接拖拽到此处上传）</td></tr>`
                : entries
                    .map((e, i) => {
                      const dlUrl = `${apiBase}/download?path=${encodeURIComponent(e.path)}`;
                      const subPath = isSearching ? `<div class="small muted mono truncate" style="max-width:340px">${esc(e.rel_path)}</div>` : "";
                      const symNote = e.is_symlink ? `<span class="small muted mono">→ ${esc(e.link_target)}</span>` : "";
                      return `
                        <tr data-idx="${i}">
                          <td><input type="checkbox" class="fm-row-chk" data-path="${esc(e.path)}" style="width:auto" /></td>
                          <td>
                            <div class="fm-name-cell">
                              ${fileIconTag(e)}
                              <div style="min-width:0">
                                <div class="row" style="gap:6px;flex-wrap:nowrap">
                                  <button class="fm-entry-link mono" data-open="${i}" title="${esc(e.path)}">${esc(e.name)}</button>
                                  ${symNote}
                                </div>
                                ${subPath}
                              </div>
                            </div>
                          </td>
                          <td class="mono small tabular">${e.kind === "dir" ? "-" : esc(fmtBytes(e.size))}</td>
                          <td><button class="fm-mode-btn" data-chmod="${i}" title="${esc(e.mode_rwx)}">${esc(e.mode_octal)}</button></td>
                          <td class="mono small muted">${esc(e.owner)}:${esc(e.group)}</td>
                          <td class="small muted tabular" style="white-space:nowrap">${esc(fmtTime(e.mtime))}</td>
                          <td style="text-align:right;white-space:nowrap">
                            <div class="row-end" style="gap:4px">
                              ${e.kind === "file" && e.is_text ? `<button class="btn btn-sm" data-edit="${i}">编辑</button>` : ""}
                              ${e.kind === "file" && e.is_image ? `<button class="btn btn-sm" data-preview="${i}">预览</button>` : ""}
                              ${e.kind === "file" && e.is_archive ? `<button class="btn btn-sm" data-extract="${i}">解压</button>` : ""}
                              ${e.kind === "file" ? `<a class="btn btn-sm" href="${esc(dlUrl)}" download>下载</a>` : ""}
                              <button class="btn btn-sm" data-rename="${i}">移动</button>
                              <button class="btn btn-sm" data-copy="${i}">复制</button>
                              <button class="btn btn-sm btn-danger" data-del="${i}">删除</button>
                            </div>
                          </td>
                        </tr>
                      `;
                    })
                    .join("")
            }
          </tbody>
        </table>
      </div>
    </div>
  `;

  const syncBatchBar = () => {
    const bar = document.getElementById("fm-batch-bar");
    const cnt = document.getElementById("fm-batch-count");
    if (selected.size > 0) {
      bar.classList.remove("hidden");
      cnt.textContent = `已选择 ${selected.size} 项`;
    } else {
      bar.classList.add("hidden");
    }
  };

  const navigateDir = async (nextPath) => {
    state.filesPath = nextPath;
    state.filesSearchQuery = "";
    await viewFiles(main);
  };

  const scUser = document.getElementById("fm-sc-user");
  const scSys = document.getElementById("fm-sc-sys");
  if (scUser) {
    scUser.onclick = async () => {
      state.filesScope = "user";
      state.filesPath = "";
      state.filesSearchQuery = "";
      await viewFiles(main);
    };
  }
  if (scSys) {
    scSys.onclick = async () => {
      state.filesScope = "system";
      state.filesPath = "/";
      state.filesSearchQuery = "";
      await viewFiles(main);
    };
  }

  document.getElementById("fm-btn-refresh").onclick = () => viewFiles(main);
  document.getElementById("fm-btn-up").onclick = () => {
    if (data.parent_path) navigateDir(data.parent_path);
  };
  main.querySelectorAll("[data-cpath]").forEach((btn) => {
    btn.onclick = () => navigateDir(btn.dataset.cpath);
  });

  document.getElementById("fm-btn-goto").onclick = () => {
    openModal(
      "跳转到指定路径",
      `
        <div class="field">
          <label>目录路径</label>
          <input id="goto-path-inp" class="mono" value="${esc(data.path)}" />
        </div>
        <div class="row-end">
          <button class="btn" id="goto-cancel">取消</button>
          <button class="btn btn-primary" id="goto-ok">跳转</button>
        </div>
      `,
      {
        size: "modal-sm",
        onMount: () => {
          const inp = document.getElementById("goto-path-inp");
          inp.focus();
          inp.select();
          document.getElementById("goto-cancel").onclick = closeModal;
          const go = async () => {
            const p = inp.value.trim();
            closeModal();
            if (p) await navigateDir(p);
          };
          document.getElementById("goto-ok").onclick = go;
          inp.onkeydown = (e) => { if (e.key === "Enter") go(); };
        },
      }
    );
  };

  document.getElementById("fm-show-hidden").onchange = async (e) => {
    state.filesShowHidden = e.target.checked;
    await viewFiles(main);
  };

  const searchInput = document.getElementById("fm-search-input");
  searchInput.onkeydown = async (e) => {
    if (e.key === "Enter") {
      state.filesSearchQuery = searchInput.value.trim();
      await viewFiles(main);
    } else if (e.key === "Escape" && state.filesSearchQuery) {
      state.filesSearchQuery = "";
      await viewFiles(main);
    }
  };
  const clearSearchBtn = document.getElementById("fm-clear-search");
  if (clearSearchBtn) {
    clearSearchBtn.onclick = async () => {
      state.filesSearchQuery = "";
      await viewFiles(main);
    };
  }

  // Cross-module actions: Open Terminal here & Host as Node App
  const openTermBtn = document.getElementById("fm-open-term");
  if (openTermBtn) {
    openTermBtn.onclick = async () => {
      const slug = (data.path.split("/").filter(Boolean).pop() || "dir")
        .replace(/[^A-Za-z0-9_-]/g, "")
        .slice(0, 18) || "dir";
      const sname = `${slug}-${Math.random().toString(36).slice(2, 6)}`;
      try {
        const res = await api(`/api/users/${targetSlug()}/terminal/sessions`, {
          method: "POST",
          body: { name: sname, cwd: data.path, command: "", keep_open: true },
        });
        state.terminalActiveSession = res.session?.id || sname;
        toast(`已在 ${data.path} 启动持久终端 ${sname}`);
        await navigateTo("terminal");
      } catch (err) {
        toast(err.message, "err");
      }
    };
  }
  const hostNodeBtn = document.getElementById("fm-host-node");
  if (hostNodeBtn) {
    hostNodeBtn.onclick = async () => {
      state.nodeTab = "apps";
      state.nodePrefillCwd = data.path;
      await navigateTo("node");
    };
  }

  // Create file / dir
  const openCreateEntry = (kind) => {
    openModal(
      kind === "dir" ? "新建目录" : "新建文件",
      `
        <div class="field">
          <label>${kind === "dir" ? "目录名称" : "文件名称"}</label>
          <input id="ce-name" class="mono" placeholder="${kind === "dir" ? "例如 src 或 my-app" : "例如 server.js 或 .env"}" />
        </div>
        <div id="ce-err" class="small" style="color:var(--danger);min-height:18px"></div>
        <div class="row-end">
          <button class="btn" id="ce-cancel">取消</button>
          <button class="btn btn-primary" id="ce-ok">创建</button>
        </div>
      `,
      {
        size: "modal-sm",
        onMount: () => {
          const inp = document.getElementById("ce-name");
          inp.focus();
          document.getElementById("ce-cancel").onclick = closeModal;
          const submit = async () => {
            const errEl = document.getElementById("ce-err");
            errEl.textContent = "";
            try {
              const res = await api(`${apiBase}/${kind === "dir" ? "mkdir" : "touch"}`, {
                method: "POST",
                body: { parent_path: data.path, name: inp.value.trim() },
              });
              closeModal();
              toast(`已创建 ${inp.value.trim()}`);
              await viewFiles(main);
              if (kind === "file" && res.path) {
                openFileEditorModal({ apiBase, path: res.path, onSaved: () => viewFiles(main) });
              }
            } catch (err) {
              errEl.textContent = err.message;
            }
          };
          document.getElementById("ce-ok").onclick = submit;
          inp.onkeydown = (e) => { if (e.key === "Enter") submit(); };
        },
      }
    );
  };
  document.getElementById("fm-btn-newdir").onclick = () => openCreateEntry("dir");
  document.getElementById("fm-btn-newfile").onclick = () => openCreateEntry("file");

  // Multi-file upload (button + drag-and-drop)
  const doUploadFiles = async (fileList) => {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    const progWrap = document.getElementById("fm-upload-progress");
    const progLbl = document.getElementById("fm-up-label");
    const progPct = document.getElementById("fm-up-pct");
    const progBar = document.getElementById("fm-up-bar");
    progWrap.classList.remove("hidden");
    let okCount = 0;
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      progLbl.textContent = `正在上传 (${i + 1}/${files.length})：${f.name}`;
      progPct.textContent = "0%";
      progBar.style.width = "0%";
      const fd = new FormData();
      fd.append("dir_path", data.path);
      fd.append("overwrite", "true");
      fd.append("file", f);
      try {
        await uploadFileWithProgress(`${apiBase}/upload`, fd, (pct) => {
          progPct.textContent = `${pct}%`;
          progBar.style.width = `${pct}%`;
        });
        okCount++;
      } catch (err) {
        toast(`${f.name} 上传失败：${err.message}`, "err");
      }
    }
    progWrap.classList.add("hidden");
    if (okCount > 0) {
      toast(`已上传 ${okCount} 个文件`);
      await viewFiles(main);
    }
  };

  const uploadInput = document.getElementById("fm-upload-input");
  document.getElementById("fm-btn-upload").onclick = () => uploadInput.click();
  uploadInput.onchange = () => {
    const files = uploadInput.files;
    doUploadFiles(files);
    uploadInput.value = "";
  };

  const dropzone = document.getElementById("fm-dropzone");
  dropzone.ondragover = (e) => {
    e.preventDefault();
    dropzone.classList.add("drag-over");
  };
  dropzone.ondragleave = (e) => {
    if (!dropzone.contains(e.relatedTarget)) dropzone.classList.remove("drag-over");
  };
  dropzone.ondrop = (e) => {
    e.preventDefault();
    dropzone.classList.remove("drag-over");
    if (e.dataTransfer?.files?.length) doUploadFiles(e.dataTransfer.files);
  };

  // Row selection & batch operations
  const checkAll = document.getElementById("fm-check-all");
  const rowChecks = Array.from(main.querySelectorAll(".fm-row-chk"));
  checkAll.onchange = () => {
    selected.clear();
    rowChecks.forEach((c) => {
      c.checked = checkAll.checked;
      if (checkAll.checked) selected.add(c.dataset.path);
    });
    syncBatchBar();
  };
  rowChecks.forEach((c) => {
    c.onchange = () => {
      if (c.checked) selected.add(c.dataset.path);
      else selected.delete(c.dataset.path);
      checkAll.checked = rowChecks.length > 0 && selected.size === rowChecks.length;
      syncBatchBar();
    };
  });
  document.getElementById("fm-batch-clear").onclick = () => {
    selected.clear();
    checkAll.checked = false;
    rowChecks.forEach((c) => { c.checked = false; });
    syncBatchBar();
  };
  document.getElementById("fm-batch-compress").onclick = () => {
    if (!selected.size) return;
    openCompressModal({
      apiBase,
      paths: Array.from(selected),
      destDir: data.path,
      onDone: () => viewFiles(main),
    });
  };
  document.getElementById("fm-batch-delete").onclick = async () => {
    const list = Array.from(selected);
    if (!list.length) return;
    const ok = await confirmModal({
      title: "批量删除确认",
      message: `确认永久删除已选中的 ${list.length} 个文件或目录？此操作不可恢复。`,
      confirmText: "确认删除",
      danger: true,
    });
    if (!ok) return;
    try {
      await api(`${apiBase}/delete`, { method: "POST", body: { paths: list } });
      toast(`已删除 ${list.length} 项`);
      await viewFiles(main);
    } catch (err) {
      toast(err.message, "err");
    }
  };

  // Per-row actions
  main.querySelectorAll("[data-open]").forEach((btn) => {
    btn.onclick = () => {
      const e = entries[Number(btn.dataset.open)];
      if (!e) return;
      if (e.kind === "dir") navigateDir(e.path);
      else if (e.is_image) openImagePreviewModal({ apiBase, entry: e });
      else if (e.is_text) openFileEditorModal({ apiBase, path: e.path, onSaved: () => viewFiles(main) });
      else window.open(`${apiBase}/download?path=${encodeURIComponent(e.path)}`, "_blank");
    };
  });
  main.querySelectorAll("[data-edit]").forEach((btn) => {
    btn.onclick = () =>
      openFileEditorModal({
        apiBase,
        path: entries[Number(btn.dataset.edit)].path,
        onSaved: () => viewFiles(main),
      });
  });
  main.querySelectorAll("[data-preview]").forEach((btn) => {
    btn.onclick = () =>
      openImagePreviewModal({ apiBase, entry: entries[Number(btn.dataset.preview)] });
  });
  main.querySelectorAll("[data-extract]").forEach((btn) => {
    btn.onclick = async () => {
      const e = entries[Number(btn.dataset.extract)];
      const ok = await confirmModal({
        title: "解压归档文件",
        message: `确认将 ${e.name} 解压到当前目录 (${data.path})？`,
        confirmText: "开始解压",
      });
      if (!ok) return;
      try {
        const res = await api(`${apiBase}/extract`, {
          method: "POST",
          body: { archive_path: e.path, dest_dir: data.path },
        });
        toast(`解压完成（共 ${res.files} 个条目）`);
        await viewFiles(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });
  main.querySelectorAll("[data-chmod]").forEach((btn) => {
    btn.onclick = () =>
      openChmodModal({
        apiBase,
        entry: entries[Number(btn.dataset.chmod)],
        onDone: () => viewFiles(main),
      });
  });
  main.querySelectorAll("[data-rename]").forEach((btn) => {
    btn.onclick = () =>
      openRenameOrCopyModal({
        apiBase,
        entry: entries[Number(btn.dataset.rename)],
        mode: "rename",
        onDone: () => viewFiles(main),
      });
  });
  main.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.onclick = () =>
      openRenameOrCopyModal({
        apiBase,
        entry: entries[Number(btn.dataset.copy)],
        mode: "copy",
        onDone: () => viewFiles(main),
      });
  });
  main.querySelectorAll("[data-del]").forEach((btn) => {
    btn.onclick = async () => {
      const e = entries[Number(btn.dataset.del)];
      const ok = await confirmModal({
        title: "删除确认",
        message: `确认永久删除 ${e.kind === "dir" ? "目录" : "文件"} "${e.name}"？此操作不可恢复。`,
        confirmText: "确认删除",
        danger: true,
      });
      if (!ok) return;
      try {
        await api(`${apiBase}/delete`, { method: "POST", body: { paths: [e.path] } });
        toast(`已删除 ${e.name}`);
        await viewFiles(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });
}

/* =========================================================================
   Node.js Hosting (Multi-Version Runtime + Systemd App Hosting)
   ========================================================================= */
function parseEnvTextToObject(text) {
  const obj = {};
  for (const raw of (text || "").split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    const v = line.slice(eq + 1);
    if (k) obj[k] = v;
  }
  return obj;
}

function envObjectToText(obj) {
  return Object.entries(obj || {})
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

function openNodeAppModal({
  existingApp = null,
  runtime,
  suggestedPort,
  portStart,
  portEnd,
  prefillCwd = "",
  onSaved,
}) {
  const isEdit = Boolean(existingApp);
  const installedVers = runtime?.installed_versions || [];
  const sysVer = runtime?.system_node?.version || "";
  const curVer = existingApp ? existingApp.node_version : runtime?.default_version || "system";
  const curCwd = existingApp ? existingApp.cwd : prefillCwd || runtime?.home_dir || "~";
  const curPort = existingApp
    ? existingApp.port ?? ""
    : suggestedPort ?? "";

  const versionOpts = [
    `<option value="system" ${curVer === "system" ? "selected" : ""}>系统默认 Node${sysVer ? ` (v${esc(sysVer)})` : ""}</option>`,
    ...installedVers.map(
      (v) =>
        `<option value="${esc(v.version)}" ${curVer === v.version ? "selected" : ""}>缓存版本 v${esc(v.version)}</option>`
    ),
  ].join("");

  openModal(
    isEdit ? `编辑 Node 应用 · ${existingApp.name}` : "新建 Node.js 托管应用",
    `
      <div class="field">
        <label>项目目录 <span class="muted small">（用户家目录内）</span></label>
        <div class="row" style="gap:6px">
          <input id="na-cwd" class="mono" value="${esc(curCwd)}" style="flex:1" placeholder="~/my-node-app" />
          <button class="btn btn-sm" id="na-inspect-btn" type="button">自动识别 package.json</button>
        </div>
        <div id="na-inspect-hint" class="small muted" style="margin-top:4px"></div>
      </div>

      <div class="grid-2">
        <div class="field">
          <label>应用名称 <span class="muted small">（小写字母/数字/-/_）</span></label>
          <input id="na-name" class="mono" value="${esc(existingApp?.name || "")}" ${isEdit ? "disabled" : ""} placeholder="例如 my-web-api" />
        </div>
        <div class="field">
          <label>Node.js 运行版本</label>
          <select id="na-ver">${versionOpts}</select>
        </div>
      </div>

      <div class="grid-2">
        <div class="field">
          <label>监听端口 <span class="muted small">（自动注入 PORT${portStart ? `，范围 ${portStart}–${portEnd}` : ""}）</span></label>
          <input id="na-port" type="number" class="mono" value="${esc(curPort)}" placeholder="留空表示不指定端口" />
        </div>
        <div class="field">
          <label>包管理器</label>
          <select id="na-pm">
            ${["npm", "pnpm", "yarn", "none"]
              .map(
                (pm) =>
                  `<option value="${pm}" ${(existingApp?.package_manager || "npm") === pm ? "selected" : ""}>${pm}</option>`
              )
              .join("")}
          </select>
        </div>
      </div>

      <div class="field hidden" id="na-scripts-wrap">
        <label>检测到的 package.json scripts <span class="muted small">（点击快速填入启动命令）</span></label>
        <div class="row" id="na-scripts-chips" style="gap:6px;flex-wrap:wrap"></div>
      </div>

      <div class="field">
        <label>启动命令 (Start Command)</label>
        <input id="na-start" class="mono" value="${esc(existingApp?.start_cmd || "")}" placeholder="例如 npm run start 或 node server.js" />
      </div>

      <div class="field">
        <label>构建命令 (Build Command，可选)</label>
        <input id="na-build" class="mono" value="${esc(existingApp?.build_cmd || "")}" placeholder="例如 npm run build" />
      </div>

      <div class="field">
        <label>环境变量 <span class="muted small">（每行一个 KEY=VALUE，默认已注入 NODE_ENV=production 与 PORT）</span></label>
        <textarea id="na-env" class="mono" rows="3" placeholder="API_SECRET=xxx&#10;HOST=127.0.0.1">${esc(envObjectToText(existingApp?.env))}</textarea>
      </div>

      <div class="row" style="gap:16px;margin:8px 0">
        <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer">
          <input type="checkbox" id="na-autostart" ${existingApp ? (existingApp.auto_start ? "checked" : "") : "checked"} style="width:auto" />
          开机自启 (systemd enable)
        </label>
        <label style="display:inline-flex;align-items:center;gap:6px;margin:0;cursor:pointer">
          <input type="checkbox" id="na-runnow" checked style="width:auto" />
          ${isEdit ? "保存后立即重启生效" : "创建后立即启动"}
        </label>
      </div>

      <div id="na-err" class="small" style="color:var(--danger);min-height:18px"></div>
      <div class="row-end" style="margin-top:8px">
        <button class="btn" id="na-cancel">取消</button>
        <button class="btn btn-primary" id="na-submit">${isEdit ? "保存配置" : "创建并托管"}</button>
      </div>
    `,
    {
      size: "modal-lg",
      onMount: () => {
        const cwdEl = document.getElementById("na-cwd");
        const nameEl = document.getElementById("na-name");
        const pmEl = document.getElementById("na-pm");
        const startEl = document.getElementById("na-start");
        const buildEl = document.getElementById("na-build");
        const hintEl = document.getElementById("na-inspect-hint");
        const scriptsWrap = document.getElementById("na-scripts-wrap");
        const scriptsChips = document.getElementById("na-scripts-chips");
        const errEl = document.getElementById("na-err");

        const runInspect = async ({ autoFillEmpty = true } = {}) => {
          const dir = cwdEl.value.trim();
          if (!dir) return;
          hintEl.textContent = "正在扫描项目目录…";
          try {
            const info = await api(
              `/api/users/${targetSlug()}/node/inspect-dir?cwd=${encodeURIComponent(dir)}`
            );
            if (!info.exists) {
              hintEl.innerHTML = `<span style="color:var(--danger)">目录不存在：${esc(info.cwd)}</span>`;
              scriptsWrap.classList.add("hidden");
              return;
            }
            cwdEl.value = info.cwd;
            const parts = [];
            if (info.has_package_json) {
              parts.push(`检测到 package.json (${esc(info.package_name || "未命名")})`);
              parts.push(`包管理器：${esc(info.detected_pm)}`);
              if (!info.has_node_modules) parts.push(`<span style="color:var(--warning)">未发现 node_modules（创建后可点击「安装依赖」）</span>`);
            } else {
              parts.push("未发现 package.json，可直接填写 node 启动命令");
            }
            hintEl.innerHTML = parts.join(" · ");

            if (autoFillEmpty) {
              if (!isEdit && !nameEl.value.trim() && info.suggested_name) {
                nameEl.value = info.suggested_name;
              }
              if (!isEdit && info.detected_pm) pmEl.value = info.detected_pm;
              if (!startEl.value.trim() && info.suggested_start_cmd) {
                startEl.value = info.suggested_start_cmd;
              }
              if (!buildEl.value.trim() && info.suggested_build_cmd) {
                buildEl.value = info.suggested_build_cmd;
              }
            }

            const entries = Object.entries(info.scripts || {});
            if (entries.length) {
              scriptsWrap.classList.remove("hidden");
              scriptsChips.innerHTML = entries
                .map(
                  ([k, v]) =>
                    `<button type="button" class="btn btn-sm" data-script="${esc(k)}" title="${esc(v)}">${esc(k)}</button>`
                )
                .join("");
              scriptsChips.querySelectorAll("[data-script]").forEach((b) => {
                b.onclick = () => {
                  const pm = pmEl.value === "none" ? "npm" : pmEl.value;
                  startEl.value = `${pm} run ${b.dataset.script}`;
                };
              });
            } else {
              scriptsWrap.classList.add("hidden");
            }
          } catch (err) {
            hintEl.innerHTML = `<span style="color:var(--danger)">${esc(err.message)}</span>`;
          }
        };

        document.getElementById("na-inspect-btn").onclick = () => runInspect({ autoFillEmpty: true });
        if (!isEdit && prefillCwd) {
          runInspect({ autoFillEmpty: true });
        }

        document.getElementById("na-cancel").onclick = closeModal;
        document.getElementById("na-submit").onclick = async () => {
          errEl.textContent = "";
          const btn = document.getElementById("na-submit");
          const rawPort = document.getElementById("na-port").value.trim();
          const portVal = rawPort ? Number(rawPort) : null;
          const envObj = parseEnvTextToObject(document.getElementById("na-env").value);
          btn.disabled = true;
          btn.textContent = isEdit ? "保存中…" : "创建中…";
          try {
            if (isEdit) {
              await api(`/api/users/${targetSlug()}/node/apps/${existingApp.id}`, {
                method: "PUT",
                body: {
                  cwd: cwdEl.value.trim(),
                  node_version: document.getElementById("na-ver").value,
                  package_manager: pmEl.value,
                  start_cmd: startEl.value.trim(),
                  build_cmd: buildEl.value.trim(),
                  port: portVal,
                  clear_port: portVal === null,
                  env: envObj,
                  auto_start: document.getElementById("na-autostart").checked,
                  restart: document.getElementById("na-runnow").checked,
                },
              });
              toast(`已更新应用 ${existingApp.name}`);
            } else {
              await api(`/api/users/${targetSlug()}/node/apps`, {
                method: "POST",
                body: {
                  name: nameEl.value.trim(),
                  cwd: cwdEl.value.trim(),
                  node_version: document.getElementById("na-ver").value,
                  package_manager: pmEl.value,
                  start_cmd: startEl.value.trim(),
                  build_cmd: buildEl.value.trim(),
                  port: portVal,
                  env: envObj,
                  auto_start: document.getElementById("na-autostart").checked,
                  start_now: document.getElementById("na-runnow").checked,
                },
              });
              toast(`已创建并托管应用 ${nameEl.value.trim()}`);
            }
            closeModal();
            if (onSaved) await onSaved();
          } catch (err) {
            errEl.textContent = err.message;
            btn.disabled = false;
            btn.textContent = isEdit ? "保存配置" : "创建并托管";
          }
        };
      },
    }
  );
}

async function viewNode(main, { checkUpstream = false, forceUpstream = false } = {}) {
  const overview = await api(`/api/users/${targetSlug()}/node`);
  const runtime = overview.runtime || {};
  const apps = overview.apps || [];
  const installedVers = runtime.installed_versions || [];
  const sysNode = runtime.system_node || {};

  let adminVersions = null;
  if (isAdmin() && state.nodeTab === "versions") {
    try {
      const qs = new URLSearchParams({
        check_upstream: checkUpstream ? "true" : "false",
        force: forceUpstream ? "true" : "false",
      });
      adminVersions = await api(`/api/admin/node/versions?${qs.toString()}`);
    } catch {}
  }

  const runningCount = apps.filter((a) => a.active_state === "active").length;

  main.innerHTML = `
    <div class="page-head">
      <div>
        <div class="row" style="gap:10px;flex-wrap:wrap">
          <h1>Node.js 托管</h1>
          <span class="badge badge-info">默认 Node ${runtime.effective_version ? `v${esc(runtime.effective_version)}` : "未安装"}</span>
          <span class="badge badge-success badge-dot">运行中 ${runningCount} / ${apps.length}</span>
        </div>
        <div class="page-sub">管理多版本 Node.js 运行时，将项目一键托管为持久化用户级 Systemd 服务并关联反向代理</div>
      </div>
      <div class="row" style="gap:8px;flex-wrap:wrap">
        <button class="btn btn-primary" id="nd-new-app">+ 新建 Node 应用</button>
        <button class="btn" id="nd-refresh">刷新</button>
      </div>
    </div>

    <div class="tabs">
      <button class="tab-btn ${state.nodeTab === "apps" ? "active" : ""}" data-ntab="apps">托管应用 (${apps.length})</button>
      <button class="tab-btn ${state.nodeTab === "versions" ? "active" : ""}" data-ntab="versions">Node 版本管理 (${installedVers.length + (sysNode.installed ? 1 : 0)})</button>
    </div>

    <div id="nd-body"></div>
  `;

  const bodyEl = document.getElementById("nd-body");

  if (state.nodeTab === "apps") {
    const defaultSelectOpts = [
      `<option value="system" ${runtime.default_version === "system" ? "selected" : ""}>系统默认${sysNode.version ? ` (v${esc(sysNode.version)})` : ""}</option>`,
      ...installedVers.map(
        (v) =>
          `<option value="${esc(v.version)}" ${runtime.default_version === v.version ? "selected" : ""}>v${esc(v.version)}</option>`
      ),
    ].join("");

    bodyEl.innerHTML = `
      <div class="card" style="margin-bottom:16px">
        <div class="version-bar">
          <div>
            <div style="font-weight:700">当前用户终端默认 Node 版本</div>
            <div class="small muted">写入 <code class="mono">~/.bashrc</code> 的 PATH，不影响已单独锁定版本的托管应用</div>
          </div>
          <div class="row" style="gap:8px">
            <select id="nd-default-ver" style="width:auto;min-width:190px">${defaultSelectOpts}</select>
            <button class="btn btn-sm btn-primary" id="nd-save-default">切换默认版本</button>
          </div>
        </div>
      </div>

      ${
        apps.length === 0
          ? `<div class="card" style="text-align:center;padding:36px 20px">
               <div style="font-size:16px;font-weight:700;margin-bottom:6px">尚未托管任何 Node.js 应用</div>
               <div class="small muted" style="margin-bottom:16px">可选择已有项目目录自动读取 package.json，自动生成用户级 Systemd 守护服务、分配端口并绑定 HTTPS 域名</div>
               <button class="btn btn-primary" id="nd-empty-new">+ 新建第一个 Node 应用</button>
             </div>`
          : `<div class="node-app-grid">
               ${apps
                 .map((a) => {
                   const isRun = a.active_state === "active";
                   const routeBadges = (a.routes || [])
                     .map((r) => {
                       const proto = r.tls_enabled ? "https" : "http";
                       return `<a class="badge badge-info" href="${proto}://${esc(r.fqdn)}" target="_blank" rel="noopener">${r.sso_enabled ? "SSO · " : ""}${esc(r.fqdn)} ↗</a>`;
                     })
                     .join(" ");
                   return `
                     <div class="card node-app-card">
                       <div class="row-between" style="gap:8px">
                         <div class="row" style="gap:8px">
                           <h3 style="margin:0;font-size:16px" class="mono">${esc(a.name)}</h3>
                           ${systemdStateBadge(a)}
                         </div>
                         <div class="row" style="gap:6px">
                           <span class="badge">${a.node_version === "system" ? "系统 Node" : `Node v${esc(a.node_version)}`}</span>
                           ${a.auto_start ? `<span class="badge badge-info">自启</span>` : ""}
                         </div>
                       </div>

                       <div class="node-app-meta mono">
                         <div style="grid-column:1 / -1">
                           <span class="muted">目录：</span><span title="${esc(a.cwd)}">${esc(a.cwd)}</span>
                         </div>
                         <div style="grid-column:1 / -1">
                           <span class="muted">启动：</span><span>${esc(a.start_cmd)}</span>
                         </div>
                         <div><span class="muted">端口：</span>${a.port ? `<strong>${a.port}</strong>` : "-"}</div>
                         <div><span class="muted">进程：</span>${a.main_pid ? `PID ${a.main_pid}` : "-"}${a.memory_bytes ? ` · ${esc(fmtBytes(a.memory_bytes))}` : ""}</div>
                       </div>

                       <div class="row-between" style="gap:8px;flex-wrap:wrap">
                         <div class="row" style="gap:6px;flex-wrap:wrap">
                           ${routeBadges || `<span class="small muted">未绑定反代域名</span>`}
                         </div>
                         ${
                           a.port
                             ? `<button class="btn btn-sm" data-na-route="${a.port}">+ 绑定反代</button>`
                             : ""
                         }
                       </div>

                       <div class="row" style="gap:6px;flex-wrap:wrap;padding-top:4px;border-top:1px solid var(--border)">
                         ${
                           isRun
                             ? `<button class="btn btn-sm" data-na-op="restart" data-id="${a.id}">重启</button>
                                <button class="btn btn-sm btn-danger" data-na-op="stop" data-id="${a.id}">停止</button>`
                             : `<button class="btn btn-sm btn-primary" data-na-op="start" data-id="${a.id}">启动</button>`
                         }
                         <button class="btn btn-sm" data-na-install="${a.id}">安装依赖</button>
                         ${a.build_cmd ? `<button class="btn btn-sm" data-na-build="${a.id}">构建</button>` : ""}
                         <button class="btn btn-sm" data-na-logs="${a.id}">日志</button>
                         <button class="btn btn-sm" data-na-files="${a.id}">文件</button>
                         <button class="btn btn-sm" data-na-term="${a.id}">终端</button>
                         <button class="btn btn-sm" data-na-edit="${a.id}">编辑</button>
                         <button class="btn btn-sm btn-danger" data-na-del="${a.id}">移除</button>
                       </div>
                     </div>
                   `;
                 })
                 .join("")}
             </div>`
      }
    `;

    document.getElementById("nd-save-default").onclick = async () => {
      const ver = document.getElementById("nd-default-ver").value;
      try {
        await api(`/api/users/${targetSlug()}/node/default-version`, {
          method: "POST",
          body: { version: ver },
        });
        toast(ver === "system" ? "已切换回系统默认 Node" : `已将默认 Node 切换为 v${ver}（新终端生效）`);
        await viewNode(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };

    const emptyNew = document.getElementById("nd-empty-new");
    if (emptyNew) {
      emptyNew.onclick = () =>
        openNodeAppModal({
          runtime,
          suggestedPort: overview.suggested_port,
          portStart: overview.port_start,
          portEnd: overview.port_end,
          onSaved: () => viewNode(main),
        });
    }

    bodyEl.querySelectorAll("[data-na-op]").forEach((btn) => {
      btn.onclick = async () => {
        const id = Number(btn.dataset.id);
        const op = btn.dataset.naOp;
        btn.disabled = true;
        try {
          await api(`/api/users/${targetSlug()}/node/apps/${id}/action`, {
            method: "POST",
            body: { op },
          });
          toast(`操作 ${op} 已完成`);
          await viewNode(main);
        } catch (err) {
          toast(err.message, "err");
          btn.disabled = false;
        }
      };
    });

    bodyEl.querySelectorAll("[data-na-install]").forEach((btn) => {
      btn.onclick = async () => {
        const appObj = apps.find((x) => x.id === Number(btn.dataset.naInstall));
        try {
          const res = await api(`/api/users/${targetSlug()}/node/apps/${appObj.id}/install`, {
            method: "POST",
          });
          openJobModal(res.job_id, `安装依赖 · ${appObj.name} (${res.command})`, () => viewNode(main));
        } catch (err) {
          toast(err.message, "err");
        }
      };
    });

    bodyEl.querySelectorAll("[data-na-build]").forEach((btn) => {
      btn.onclick = async () => {
        const appObj = apps.find((x) => x.id === Number(btn.dataset.naBuild));
        try {
          const res = await api(`/api/users/${targetSlug()}/node/apps/${appObj.id}/build`, {
            method: "POST",
            body: { command: appObj.build_cmd },
          });
          openJobModal(res.job_id, `执行构建 · ${appObj.name}`, () => viewNode(main));
        } catch (err) {
          toast(err.message, "err");
        }
      };
    });

    bodyEl.querySelectorAll("[data-na-logs]").forEach((btn) => {
      btn.onclick = () => {
        const appObj = apps.find((x) => x.id === Number(btn.dataset.naLogs));
        openSystemdLogsModal({
          apiBase: "",
          unit: appObj.unit_name,
          scope: "user",
          logsUrl: `/api/users/${targetSlug()}/node/apps/${appObj.id}/logs`,
        });
      };
    });

    bodyEl.querySelectorAll("[data-na-files]").forEach((btn) => {
      btn.onclick = async () => {
        const appObj = apps.find((x) => x.id === Number(btn.dataset.naFiles));
        state.filesScope = "user";
        state.filesPath = appObj.cwd;
        state.filesSearchQuery = "";
        await navigateTo("files");
      };
    });

    bodyEl.querySelectorAll("[data-na-term]").forEach((btn) => {
      btn.onclick = async () => {
        const appObj = apps.find((x) => x.id === Number(btn.dataset.naTerm));
        const sname = `node-${appObj.name.slice(0, 20)}-${Math.random().toString(36).slice(2, 5)}`;
        try {
          const res = await api(`/api/users/${targetSlug()}/terminal/sessions`, {
            method: "POST",
            body: { name: sname, cwd: appObj.cwd, command: "", keep_open: true },
          });
          state.terminalActiveSession = res.session?.id || sname;
          await navigateTo("terminal");
        } catch (err) {
          toast(err.message, "err");
        }
      };
    });

    bodyEl.querySelectorAll("[data-na-route]").forEach((btn) => {
      btn.onclick = () =>
        openCreateRouteModal({
          prefillPort: Number(btn.dataset.naRoute),
          onCreated: () => viewNode(main),
        });
    });

    bodyEl.querySelectorAll("[data-na-edit]").forEach((btn) => {
      btn.onclick = () => {
        const appObj = apps.find((x) => x.id === Number(btn.dataset.naEdit));
        openNodeAppModal({
          existingApp: appObj,
          runtime,
          suggestedPort: overview.suggested_port,
          portStart: overview.port_start,
          portEnd: overview.port_end,
          onSaved: () => viewNode(main),
        });
      };
    });

    bodyEl.querySelectorAll("[data-na-del]").forEach((btn) => {
      btn.onclick = async () => {
        const appObj = apps.find((x) => x.id === Number(btn.dataset.naDel));
        const ok = await confirmModal({
          title: "移除 Node 应用托管",
          message: `确认停止并移除应用 "${appObj.name}" 的托管服务？项目目录 ${appObj.cwd} 下的源代码不会被删除。`,
          confirmText: "确认移除",
          danger: true,
        });
        if (!ok) return;
        try {
          await api(`/api/users/${targetSlug()}/node/apps/${appObj.id}`, { method: "DELETE" });
          toast(`已移除托管应用 ${appObj.name}`);
          await viewNode(main);
        } catch (err) {
          toast(err.message, "err");
        }
      };
    });
  } else {
    // Node.js Version Manager tab
    const cachedList = adminVersions ? adminVersions.installed || [] : installedVers;
    const upstream = adminVersions?.upstream || { ok: false, releases: [] };

    bodyEl.innerHTML = `
      <div class="card" style="margin-bottom:16px">
        <div class="row-between" style="margin-bottom:12px;gap:8px;flex-wrap:wrap">
          <div>
            <h3 style="margin:0">宿主机已安装 Node.js 运行时</h3>
            <div class="small muted">共享缓存目录：<span class="mono">${esc(adminVersions?.versions_dir || "数据盘共享缓存")}</span>（所有用户零重复拷贝复用）</div>
          </div>
          ${
            isAdmin()
              ? `<div class="row" style="gap:6px">
                   <input id="nv-custom-ver" class="mono" placeholder="输入版本号如 22.14.0" style="width:185px" />
                   <button class="btn btn-primary btn-sm" id="nv-install-custom">下载安装</button>
                 </div>`
              : ""
          }
        </div>

        <div class="node-ver-grid">
          <div class="node-ver-card ${runtime.default_version === "system" ? "active" : ""}">
            <div class="row-between">
              <strong class="mono">系统 Node${sysNode.version ? ` v${esc(sysNode.version)}` : ""}</strong>
              ${runtime.default_version === "system" ? `<span class="badge badge-info">当前默认</span>` : `<span class="badge">系统内置</span>`}
            </div>
            <div class="small muted mono">npm ${esc(sysNode.npm_version || "-")} · ${esc(sysNode.path || "未安装")}</div>
            <div class="row" style="margin-top:4px">
              ${
                runtime.default_version !== "system"
                  ? `<button class="btn btn-sm" data-nv-use="system">设为我的默认</button>`
                  : ""
              }
            </div>
          </div>
          ${cachedList
            .map(
              (v) => `
                <div class="node-ver-card ${runtime.default_version === v.version ? "active" : ""}">
                  <div class="row-between">
                    <strong class="mono">v${esc(v.version)}</strong>
                    ${runtime.default_version === v.version ? `<span class="badge badge-info">当前默认</span>` : `<span class="badge badge-success">已缓存</span>`}
                  </div>
                  <div class="small muted mono">${v.apps_using != null ? `${v.apps_using} 个托管应用使用` : v.bin_dir}</div>
                  <div class="row" style="margin-top:4px;gap:6px">
                    ${
                      runtime.default_version !== v.version
                        ? `<button class="btn btn-sm" data-nv-use="${esc(v.version)}">设为我的默认</button>`
                        : ""
                    }
                    ${
                      isAdmin()
                        ? `<button class="btn btn-sm btn-danger" data-nv-rm="${esc(v.version)}">删除缓存</button>`
                        : ""
                    }
                  </div>
                </div>
              `
            )
            .join("")}
        </div>
      </div>

      ${
        isAdmin()
          ? `<div class="card">
               <div class="row-between" style="margin-bottom:12px;gap:8px;flex-wrap:wrap">
                 <div>
                   <h3 style="margin:0">官方 Node.js 发行目录 (nodejs.org)</h3>
                   <div class="small muted">当前主机架构：<span class="mono">linux-${esc(adminVersions?.arch || "arm64")}</span> · 下载自动执行 SHA-256 完整性校验</div>
                 </div>
                 <button class="btn btn-sm" id="nv-fetch-upstream">${upstream.releases?.length ? "刷新官方清单" : "获取官方 LTS / 最新版本"}</button>
               </div>
               ${
                 upstream.releases?.length
                   ? `<div class="node-ver-grid">
                        ${upstream.releases
                          .map(
                            (r) => `
                              <div class="node-ver-card">
                                <div class="row-between">
                                  <strong class="mono">v${esc(r.version)}</strong>
                                  ${r.lts ? `<span class="badge badge-success">LTS · ${esc(r.lts)}</span>` : `<span class="badge">Current</span>`}
                                </div>
                                <div class="small muted mono">npm ${esc(r.npm || "-")} · ${esc(r.date || "")}</div>
                                <div class="row" style="margin-top:4px">
                                  ${
                                    r.installed
                                      ? `<span class="badge badge-info">已安装</span>`
                                      : `<button class="btn btn-sm btn-primary" data-nv-dl="${esc(r.version)}">下载并安装</button>`
                                  }
                                </div>
                              </div>
                            `
                          )
                          .join("")}
                      </div>`
                   : `<div class="small muted">${upstream.error ? `获取失败：${esc(upstream.error)}` : "点击右上角「获取官方 LTS / 最新版本」浏览可一键安装的 Node.js 发行版，或在上方直接输入任意版本号安装。"}</div>`
               }
             </div>`
          : ""
      }
    `;

    bodyEl.querySelectorAll("[data-nv-use]").forEach((btn) => {
      btn.onclick = async () => {
        const ver = btn.dataset.nvUse;
        try {
          await api(`/api/users/${targetSlug()}/node/default-version`, {
            method: "POST",
            body: { version: ver },
          });
          toast(ver === "system" ? "已切换为系统默认 Node" : `已切换默认 Node 为 v${ver}`);
          await viewNode(main);
        } catch (err) {
          toast(err.message, "err");
        }
      };
    });

    const installVersion = async (ver) => {
      try {
        const res = await api("/api/admin/node/versions/install", {
          method: "POST",
          body: { version: ver },
        });
        openJobModal(res.job_id, `安装 Node.js v${res.version}`, () =>
          viewNode(main, { checkUpstream: true })
        );
      } catch (err) {
        toast(err.message, "err");
      }
    };

    const customBtn = document.getElementById("nv-install-custom");
    if (customBtn) {
      customBtn.onclick = () => {
        const v = document.getElementById("nv-custom-ver").value.trim();
        if (!v) return toast("请输入版本号，如 22.14.0", "err");
        installVersion(v);
      };
    }
    bodyEl.querySelectorAll("[data-nv-dl]").forEach((btn) => {
      btn.onclick = () => installVersion(btn.dataset.nvDl);
    });
    const fetchBtn = document.getElementById("nv-fetch-upstream");
    if (fetchBtn) {
      fetchBtn.onclick = () => viewNode(main, { checkUpstream: true, forceUpstream: true });
    }
    bodyEl.querySelectorAll("[data-nv-rm]").forEach((btn) => {
      btn.onclick = async () => {
        const ver = btn.dataset.nvRm;
        const ok = await confirmModal({
          title: "删除 Node 版本缓存",
          message: `确认从共享缓存删除 Node.js v${ver}？`,
          confirmText: "确认删除",
          danger: true,
        });
        if (!ok) return;
        try {
          await api(`/api/admin/node/versions/${encodeURIComponent(ver)}`, { method: "DELETE" });
          toast(`已删除 Node.js v${ver}`);
          await viewNode(main, { checkUpstream: Boolean(upstream.releases?.length) });
        } catch (err) {
          toast(err.message, "err");
        }
      };
    });
  }

  main.querySelectorAll("[data-ntab]").forEach((btn) => {
    btn.onclick = async () => {
      state.nodeTab = btn.dataset.ntab;
      await viewNode(main, { checkUpstream: state.nodeTab === "versions" });
    };
  });
  document.getElementById("nd-refresh").onclick = () => viewNode(main);
  document.getElementById("nd-new-app").onclick = () =>
    openNodeAppModal({
      runtime,
      suggestedPort: overview.suggested_port,
      portStart: overview.port_start,
      portEnd: overview.port_end,
      onSaved: () => viewNode(main),
    });

  if (state.nodePrefillCwd) {
    const prefill = state.nodePrefillCwd;
    state.nodePrefillCwd = "";
    openNodeAppModal({
      runtime,
      suggestedPort: overview.suggested_port,
      portStart: overview.port_start,
      portEnd: overview.port_end,
      prefillCwd: prefill,
      onSaved: () => viewNode(main),
    });
  }
}

/* Boot */
async function boot() {
  const savedTheme = localStorage.getItem("upanel_theme");
  if (savedTheme === "dark" || savedTheme === "light") {
    document.documentElement.setAttribute("data-theme", savedTheme);
  }
  const { path, params } = parseHash();
  if (path === "/activate") {
    const token = params.get("token") || "";
    await renderActivate(token);
    return;
  }
  try {
    const data = await api("/api/auth/me");
    applySession(data);
    if (path === "/login") location.hash = "/";
    await renderShell();
  } catch {
    renderLogin();
  }
}

window.addEventListener("hashchange", boot);
boot();
