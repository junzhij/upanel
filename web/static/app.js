const state = {
  me: null,
  csrf: "",
  portalFqdn: "",
  sshHost: "",
  baseDomain: "",
  section: "overview", // overview | ssh | routes | docker | agy | admin-users | admin-domains | admin-settings
  dockerTab: "containers", // containers | images | networks
  dockerQuery: "",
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
  overview: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>`,
  ssh: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="4.5"/></svg>`,
  routes: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8"/><path d="M3.6 15h16.8"/><path d="M12 3a14.5 14.5 0 0 0 0 18"/><path d="M12 3a14.5 14.5 0 0 1 0 18"/></svg>`,
  docker: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.3 7 12 12 20.7 7"/><line x1="12" y1="22" x2="12" y2="12"/></svg>`,
  agy: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
  "admin-users": `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
  "admin-domains": `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  "admin-settings": `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>`,
};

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
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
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
    succeeded: ["badge-success", "已完成"],
    issued: ["badge-success", "已签发"],
    inherited: ["badge-success", "泛域 TLS"],
    cf_origin: ["badge-success", "CF 源站证书"],
    pending: ["badge-warning badge-dot", "待激活"],
    initializing: ["badge-info badge-dot", "初始化中"],
    installing: ["badge-info badge-dot", "安装中"],
    restarting: ["badge-info badge-dot", "重启中"],
    queued: ["badge-info", "排队中"],
    paused: ["badge-warning badge-dot", "已暂停"],
    unmanaged: ["badge-warning", "待纳管"],
    http_only: ["badge-warning", "HTTP"],
    stopped: ["badge-warning badge-dot", "已停止"],
    exited: ["", "已退出"],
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
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  toastRoot.appendChild(el);
  setTimeout(() => el.remove(), 4000);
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
      <div class="row-between" style="margin-bottom:14px">
        <h3>${esc(title)}</h3>
        <button class="btn btn-sm btn-ghost" id="modal-close-x" aria-label="关闭">✕</button>
      </div>
      <div id="modal-body">${bodyHtml}</div>
    </div>
  `;
  modalRoot.classList.remove("hidden");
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
  modalRoot.classList.add("hidden");
  modalRoot.innerHTML = "";
  if (cb) cb();
}

window.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !modalRoot.classList.contains("hidden") && state.modalBackdropClose) {
    closeModal();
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
function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme");
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const isDark = cur ? cur === "dark" : prefersDark;
  const next = isDark ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("upanel_theme", next);
}

function parseHash() {
  const raw = location.hash.replace(/^#/, "") || "/";
  const [path, query] = raw.split("?");
  const params = new URLSearchParams(query || "");
  return { path, params };
}

function renderLogin() {
  appEl.innerHTML = `
    <div class="auth-wrap">
      <form class="auth-card" id="login-form">
        <div class="brand" style="margin-bottom:18px">
          <span class="brand-mark">U</span>
          <span>upanel</span>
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
      </form>
    </div>
  `;
  document.getElementById("login-form").onsubmit = async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-err");
    errEl.textContent = "";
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
      <form class="auth-card" id="act-form">
        <div class="brand" style="margin-bottom:18px">
          <span class="brand-mark">U</span>
          <span>upanel</span>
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

async function renderShell() {
  if (!state.me) {
    renderLogin();
    return;
  }
  const userNav = [
    ["overview", "概览"],
    ["ssh", "SSH 密钥"],
    ["routes", "反向代理"],
    ["docker", "Docker 容器"],
    ["agy", "Antigravity CLI"],
  ];
  const adminNav = [
    ["admin-users", "用户管理"],
    ["admin-domains", "域名与证书"],
    ["admin-settings", "系统与审计"],
  ];

  const banner = state.impersonate
    ? `
      <div class="impersonate-banner">
        <span>当前视角：代管用户 <strong class="mono">${esc(state.impersonate)}</strong></span>
        <button class="btn btn-sm" id="exit-impersonate">退出代管</button>
      </div>`
    : "";

  appEl.innerHTML = `
    <header class="topbar">
      <div class="brand">
        <span class="brand-mark">U</span>
        <span>upanel</span>
        ${state.portalFqdn ? `<span class="domain-pill">${esc(state.portalFqdn)}</span>` : ""}
      </div>
      <div class="topbar-actions">
        <span class="user-pill">
          <span class="mono">${esc(state.me.username)}</span>
          ${roleBadge(state.me.role)}
        </span>
        <button class="btn btn-sm" id="btn-theme" title="切换明暗主题">主题</button>
        <button class="btn btn-sm" id="btn-chpw">密码</button>
        <button class="btn btn-sm" id="btn-logout">退出</button>
      </div>
    </header>
    ${banner}
    <div class="layout">
      <nav class="sidebar">
        <div class="nav-group-label">${state.impersonate ? `用户 · ${esc(state.impersonate)}` : "工作台"}</div>
        ${userNav
          .map(
            ([id, label]) =>
              `<button class="nav-btn ${state.section === id ? "active" : ""}" data-nav="${id}">${ICONS[id] || ""}<span>${label}</span></button>`
          )
          .join("")}
        ${
          isAdmin()
            ? `
          <div class="nav-group-label">管理</div>
          ${adminNav
            .map(
              ([id, label]) =>
                `<button class="nav-btn ${state.section === id ? "active" : ""}" data-nav="${id}">${ICONS[id] || ""}<span>${label}</span></button>`
            )
            .join("")}`
            : ""
        }
      </nav>
      <main class="main-col" id="main-col">
        <div class="card muted"><div class="row"><div class="spinner"></div><span>加载中…</span></div></div>
      </main>
    </div>
  `;

  document.getElementById("btn-theme").onclick = toggleTheme;
  document.getElementById("btn-logout").onclick = async () => {
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch {}
    state.me = null;
    state.csrf = "";
    state.impersonate = null;
    location.hash = "/login";
    renderLogin();
  };
  document.getElementById("btn-chpw").onclick = openChangePasswordModal;

  const exitBtn = document.getElementById("exit-impersonate");
  if (exitBtn) {
    exitBtn.onclick = async () => {
      state.impersonate = null;
      state.section = "admin-users";
      await renderShell();
    };
  }

  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.onclick = async () => {
      const next = btn.getAttribute("data-nav");
      if (next.startsWith("admin-")) {
        state.impersonate = null;
      }
      state.section = next;
      await renderShell();
    };
  });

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
  const main = document.getElementById("main-col");
  if (!main) return;
  try {
    if (!state.section.startsWith("admin-")) {
      const prof = await api(`/api/users/${targetSlug()}/profile`);
      state.targetProfile = prof.user;
    }
    switch (state.section) {
      case "overview":
        await viewOverview(main);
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
      case "agy":
        await viewAgy(main);
        break;
      case "admin-users":
        await viewAdminUsers(main);
        break;
      case "admin-domains":
        await viewAdminDomains(main);
        break;
      case "admin-settings":
        await viewAdminSettings(main);
        break;
    }
  } catch (err) {
    main.innerHTML = `<div class="card"><h3 style="color:var(--danger)">加载失败</h3><p class="muted" style="margin:0">${esc(err.message)}</p></div>`;
  }
}

/* 1. Overview */
async function viewOverview(main) {
  const u = state.targetProfile;
  const sshCmd = `ssh ${u.username}@${state.sshHost}`;
  const portText = u.port_start ? `${u.port_start} – ${u.port_end}` : "未分配";
  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>概览 ${statusBadge(u.status)}</h2>
        <p class="page-sub">家目录 <span class="mono">${esc(u.home_dir)}</span></p>
      </div>
    </div>
    <div class="grid-4">
      <div class="stat-card"><div class="stat-label">账号</div><div class="stat-value mono">${esc(u.username)}</div></div>
      <div class="stat-card"><div class="stat-label">可用端口段</div><div class="stat-value mono">${esc(portText)}</div></div>
      <div class="stat-card"><div class="stat-label">Docker</div><div class="stat-value">${statusBadge(u.docker_status)}</div></div>
      <div class="stat-card"><div class="stat-label">Antigravity CLI</div><div class="stat-value">${statusBadge(u.agy_status)}</div></div>
    </div>
    <div class="card">
      <h3>SSH 连接</h3>
      <div class="row-between">
        <div class="code-box" style="flex:1">${esc(sshCmd)}</div>
        <div class="row">
          <button class="btn" id="copy-ssh">复制命令</button>
          <button class="btn" id="ov-ssh-cfg">生成客户端配置</button>
        </div>
      </div>
    </div>
    <div class="grid-3">
      <div class="card">
        <h3>SSH 密钥</h3>
        <p class="muted small" style="margin:0 0 12px">管理公钥或一键生成密钥对与客户端配置。</p>
        <button class="btn btn-sm" data-goto="ssh">前往管理 →</button>
      </div>
      <div class="card">
        <h3>Docker 容器</h3>
        <p class="muted small" style="margin:0 0 12px">管理独立守护进程下的容器、镜像与虚拟网络。</p>
        <button class="btn btn-sm" data-goto="docker">前往管理 →</button>
      </div>
      <div class="card">
        <h3>反向代理</h3>
        <p class="muted small" style="margin:0 0 12px">将本地容器或服务端口绑定至子域名或自定义域名。</p>
        <button class="btn btn-sm" data-goto="routes">前往管理 →</button>
      </div>
    </div>
  `;
  document.getElementById("copy-ssh").onclick = () => copyText(sshCmd);
  document.getElementById("ov-ssh-cfg").onclick = () => openSshConfigModal({ username: u.username });
  main.querySelectorAll("[data-goto]").forEach((b) => {
    b.onclick = async () => {
      state.section = b.dataset.goto;
      await renderShell();
    };
  });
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
        document.getElementById("rf-cancel").onclick = closeModal;
        document.getElementById("route-form").onsubmit = async (e) => {
          e.preventDefault();
          try {
            const payload = {
              kind,
              target_port: Number(document.getElementById("rf-port").value),
              client_max_body: document.getElementById("rf-body").value.trim(),
              websocket: document.getElementById("rf-ws").checked,
            };
            if (kind === "subdomain") {
              payload.base_domain_id = Number(document.getElementById("rf-bd").value);
              payload.subdomain_label = document.getElementById("rf-label").value.trim();
            } else {
              payload.custom_domain = document.getElementById("rf-custom").value.trim();
            }
            const res = await api(`/api/users/${targetSlug()}/routes`, { method: "POST", body: payload });
            toast(`路由 ${res.route.fqdn} 已生效`);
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
  main.innerHTML = `
    <div class="page-head">
      <div class="page-title-group">
        <h2>反向代理</h2>
        <p class="page-sub">可用本地端口 <span class="mono">${esc(u.port_start)} – ${esc(u.port_end)}</span></p>
      </div>
      <button class="btn btn-primary" id="btn-add-route">+ 新建路由</button>
    </div>
    <div class="card card-tight">
      ${
        routes.length === 0
          ? `<div class="empty-state">
               <div class="empty-state-title">暂无反向代理路由</div>
               <div class="small">将运行在本地端口上的 Web 服务或容器绑定到 HTTPS 域名。</div>
             </div>`
          : `<div class="table-wrap">
               <table>
                 <thead><tr><th>域名</th><th>类型</th><th>上游地址</th><th>证书</th><th>状态</th><th>操作</th></tr></thead>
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
                       <td>${r.enabled ? statusBadge("active") : statusBadge("stopped")}</td>
                       <td>
                         <div class="row">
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

    panel.querySelectorAll("[data-c-logs]").forEach((btn) => {
      btn.onclick = () => openContainerLogsModal(btn.dataset.cLogs, btn.dataset.cname);
    });

    panel.querySelectorAll("[data-c-insp]").forEach((btn) => {
      btn.onclick = () => openContainerInspectModal(btn.dataset.cInsp, btn.dataset.cname);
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

function openCreateContainerModal({ u, containers, images, networks, prefillImage = "", onDone }) {
  const suggestedPort = nextSuggestedUserPort(u, containers);
  const netOptions = networks.filter((n) => n.driver !== "null" || n.name === "none");

  openModal(
    "创建并启动容器",
    `
      <form id="dc-create-form">
        <div class="grid-2">
          <div class="field">
            <label>镜像 *</label>
            <input id="dcc-image" list="dcc-img-list" type="text" required placeholder="nginx:1.27-alpine" value="${esc(prefillImage)}" />
            <datalist id="dcc-img-list">
              ${images
                .filter((i) => !i.dangling)
                .map((i) => `<option value="${esc(i.ref)}"></option>`)
                .join("")}
            </datalist>
          </div>
          <div class="field">
            <label>容器名称（可选）</label>
            <input id="dcc-name" type="text" pattern="[A-Za-z0-9][A-Za-z0-9_.-]{0,62}" placeholder="my-service" />
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label>网络</label>
            <select id="dcc-net">
              ${netOptions
                .map((n) => `<option value="${esc(n.name)}" ${n.name === "bridge" ? "selected" : ""}>${esc(n.name)} (${esc(n.driver)})</option>`)
                .join("")}
            </select>
          </div>
          <div class="field">
            <label>重启策略</label>
            <select id="dcc-restart">
              <option value="unless-stopped" selected>unless-stopped（推荐）</option>
              <option value="always">always</option>
              <option value="on-failure">on-failure</option>
              <option value="no">no</option>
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
            <textarea id="dcc-env" class="code-input" style="min-height:84px" placeholder="TZ=Asia/Shanghai&#10;NODE_ENV=production"></textarea>
          </div>
          <div class="field">
            <label>启动命令覆盖（可选）</label>
            <textarea id="dcc-cmd" class="code-input" style="min-height:84px" placeholder="留空使用镜像默认 ENTRYPOINT / CMD"></textarea>
          </div>
        </div>

        <div class="row" style="justify-content:flex-end">
          <button type="button" class="btn" id="dcc-cancel">取消</button>
          <button type="submit" class="btn btn-primary" id="dcc-submit">创建并启动</button>
        </div>
      </form>
    `,
    {
      size: "lg",
      onMount: () => {
        const portsBox = document.getElementById("dcc-ports");
        const volsBox = document.getElementById("dcc-vols");
        let portSeed = suggestedPort;

        const addPortRow = (hp = portSeed++, cp = 80) => {
          const row = document.createElement("div");
          row.className = "dynamic-row";
          row.style.gridTemplateColumns = "115px 1fr 1fr 84px 32px";
          row.innerHTML = `
            <select class="p-bind"><option value="127.0.0.1" selected>127.0.0.1</option><option value="0.0.0.0">0.0.0.0</option></select>
            <input class="p-host" type="number" min="${esc(u.port_start)}" max="${esc(u.port_end)}" value="${esc(hp)}" placeholder="主机端口" required />
            <input class="p-cont" type="number" min="1" max="65535" value="${esc(cp)}" placeholder="容器端口" required />
            <select class="p-proto"><option value="tcp" selected>tcp</option><option value="udp">udp</option></select>
            <button type="button" class="btn btn-sm btn-ghost p-rm" aria-label="移除">✕</button>
          `;
          row.querySelector(".p-rm").onclick = () => row.remove();
          portsBox.appendChild(row);
        };

        const addVolRow = () => {
          const row = document.createElement("div");
          row.className = "dynamic-row";
          row.style.gridTemplateColumns = "1fr 1fr 72px 32px";
          row.innerHTML = `
            <input class="v-src" type="text" placeholder="~/app-data 或 volume_name" required />
            <input class="v-dst" type="text" placeholder="/data" required />
            <label class="inline-check small"><input type="checkbox" class="v-ro" /> 只读</label>
            <button type="button" class="btn btn-sm btn-ghost v-rm" aria-label="移除">✕</button>
          `;
          row.querySelector(".v-rm").onclick = () => row.remove();
          volsBox.appendChild(row);
        };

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
            const res = await api(`/api/users/${targetSlug()}/docker/containers`, {
              method: "POST",
              body: {
                image: document.getElementById("dcc-image").value.trim(),
                name: document.getElementById("dcc-name").value.trim(),
                network: document.getElementById("dcc-net").value,
                restart_policy: document.getElementById("dcc-restart").value,
                ports,
                volumes,
                env,
                command: document.getElementById("dcc-cmd").value.trim(),
              },
            });
            closeModal();
            openJobModal(res.job_id, "创建并启动容器", onDone);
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

async function openContainerInspectModal(containerId, containerName) {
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
            <div class="stat-card"><div class="stat-label">重启策略</div><div class="stat-value mono">${esc(d.restart_policy)}</div></div>
            <div class="stat-card"><div class="stat-label">退出码</div><div class="stat-value mono">${esc(d.state?.exit_code ?? 0)}</div></div>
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
                : `<div class="table-wrap"><table><thead><tr><th>网络</th><th>IPv4</th><th>网关</th><th>MAC</th></tr></thead><tbody>
                    ${d.networks
                      .map(
                        (n) =>
                          `<tr><td class="mono">${esc(n.name)}</td><td class="mono">${esc(n.ipv4 || "-")}</td><td class="mono muted">${esc(n.gateway || "-")}</td><td class="mono small muted">${esc(n.mac || "-")}</td></tr>`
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
                           `<tr><td>${esc(m.type)}</td><td class="mono small">${esc(m.source)}</td><td class="mono small">${esc(m.destination)}</td><td>${m.rw ? "读写" : "只读"}</td></tr>`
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
        `;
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
