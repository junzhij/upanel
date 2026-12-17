const state = {
  me: null,
  csrf: "",
  portalFqdn: "",
  sshHost: "",
  baseDomain: "",
  section: "overview", // overview | ssh | routes | docker | agy | admin-users | admin-domains | admin-settings
  impersonate: null, // username or null
  targetProfile: null,
  activeJobPoller: null,
  modalOnClose: null,
};

const appEl = document.getElementById("app");
const modalRoot = document.getElementById("modal-root");
const toastRoot = document.getElementById("toast-root");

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
    active: ["badge-success", "正常"],
    ready: ["badge-success", "运行中"],
    succeeded: ["badge-success", "成功"],
    issued: ["badge-success", "已签发"],
    inherited: ["badge-success", "泛域 TLS"],
    cf_origin: ["badge-success", "CF 源站证书"],
    pending: ["badge-warning", "待激活"],
    initializing: ["badge-info", "初始化中"],
    installing: ["badge-info", "安装中"],
    running: ["badge-info", "执行中"],
    queued: ["badge-info", "排队中"],
    unmanaged: ["badge-warning", "未纳管"],
    http_only: ["badge-warning", "仅 HTTP"],
    stopped: ["badge-warning", "已停止"],
    suspended: ["badge-danger", "已冻结"],
    failed: ["badge-danger", "失败"],
    error: ["badge-danger", "异常"],
    not_initialized: ["", "未初始化"],
    not_installed: ["", "未安装"],
    none: ["", "无证书"],
  };
  const [cls, label] = map[st] || ["", st || "-"];
  return `<span class="badge ${cls}">${esc(label)}</span>`;
}

function roleBadge(role) {
  if (role === "superadmin") return `<span class="badge badge-info">超级管理员</span>`;
  if (role === "admin") return `<span class="badge badge-info">管理员</span>`;
  return `<span class="badge">普通用户</span>`;
}

function toast(msg, kind = "ok") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  toastRoot.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("已复制到剪贴板");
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
    "生成 ~/.ssh/config 配置",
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
        <label for="sc-priv">私钥内容（可选；仅在浏览器本地拼入下方一键命令，不会上传服务器）</label>
        <textarea id="sc-priv" class="code-input" style="min-height:90px" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;...&#10;-----END OPENSSH PRIVATE KEY-----">${esc(defaultPrivateKey)}</textarea>
      </div>
      <div class="field">
        <div class="row-between"><label style="margin:0">~/.ssh/config 片段</label>
          <div class="row">
            <button type="button" class="btn btn-sm" id="sc-copy">复制 config</button>
            <button type="button" class="btn btn-sm" id="sc-dl">下载文件</button>
          </div>
        </div>
        <div id="sc-preview" class="code-box"></div>
      </div>
      <div class="field">
        <div class="tabs" style="margin-bottom:8px">
          <button type="button" class="tab-btn active" data-sc-os="sh">macOS / Linux 一键命令</button>
          <button type="button" class="tab-btn" data-sc-os="ps">Windows PowerShell</button>
        </div>
        <div id="sc-cmd" class="code-box small" style="max-height:190px"></div>
        <div class="row" style="margin-top:6px">
          <button type="button" class="btn btn-sm btn-primary" id="sc-copy-cmd">复制一键命令</button>
          <span id="sc-hint" class="muted small"></span>
        </div>
      </div>
      <div class="row" style="justify-content:flex-end">
        <button type="button" class="btn" id="sc-close">完成</button>
      </div>
    `,
    {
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
            ? "已内嵌私钥（umask 077 写入并 chmod 600）；注意粘贴含私钥命令可能留存在本地 shell 历史中。"
            : "未填写私钥，命令仅追加 ~/.ssh/config。";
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
        document.getElementById("sc-close").onclick = closeModal;
      },
    }
  );
}

function openGeneratedKeyResultModal(res, username) {
  openModal(
    "SSH 密钥对已生成（仅展示一次）",
    `
      <p class="small" style="color:var(--warning);margin-top:0">
        私钥<strong>不会</strong>保存在服务器或数据库中，关闭此窗口后将无法再次查看。请立即下载私钥或复制下方一键命令。
      </p>
      <div class="row-between" style="margin-bottom:10px">
        <span class="mono small muted">${esc(res.key.fingerprint)}</span>
        <div class="row">
          <button type="button" class="btn btn-sm btn-primary" id="gk-dl-priv">下载私钥 (${esc(res.filename)})</button>
          <button type="button" class="btn btn-sm" id="gk-copy-priv">复制私钥</button>
        </div>
      </div>
      <div class="field">
        <label>私钥内容 (OpenSSH PEM，已预填至下方一键命令)</label>
        <textarea class="code-input" style="min-height:100px" readonly>${esc(res.private_key)}</textarea>
      </div>
      <div class="grid-2">
        <div class="field"><label>Host 别名</label><input id="gk-alias" type="text" value="${esc(res.host_alias)}" /></div>
        <div class="field"><label>私钥路径 (IdentityFile)</label><input id="gk-idf" type="text" value="~/.ssh/${esc(res.filename)}" /></div>
      </div>
      <div class="field">
        <div class="row-between"><label style="margin:0">~/.ssh/config 片段</label>
          <div class="row">
            <button type="button" class="btn btn-sm" id="gk-copy-cfg">复制 config</button>
            <button type="button" class="btn btn-sm" id="gk-dl-cfg">下载 config</button>
          </div>
        </div>
        <div id="gk-cfg" class="code-box"></div>
      </div>
      <div class="field">
        <div class="row-between" style="margin-bottom:6px">
          <label class="inline-check"><input type="checkbox" id="gk-embed" checked /> 一键命令直接写入私钥（无需先下载文件）</label>
        </div>
        <div class="tabs" style="margin-bottom:8px">
          <button type="button" class="tab-btn active" data-gk-os="sh">macOS / Linux 一键配置</button>
          <button type="button" class="tab-btn" data-gk-os="ps">Windows PowerShell</button>
        </div>
        <div id="gk-setup" class="code-box small" style="max-height:190px"></div>
        <div class="row" style="margin-top:6px">
          <button type="button" class="btn btn-sm btn-primary" id="gk-copy-setup">复制一键命令</button>
          <span id="gk-hint" class="muted small"></span>
        </div>
      </div>
      <div class="row" style="justify-content:flex-end">
        <button type="button" class="btn" id="gk-done">我已保存私钥，关闭</button>
      </div>
    `,
    {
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
            ? "直接粘贴到本地终端即可写入私钥（0600）、追加 config 并连接；注意可能记入本地 shell 历史。"
            : "请先点击上方「下载私钥」保存到 Downloads，再在本地终端运行此命令。";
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

function openModal(title, bodyHtml, { onMount, onClose = null, backdropClose = true } = {}) {
  state.modalOnClose = null;
  modalRoot.innerHTML = `
    <div class="modal-card">
      <div class="row-between" style="margin-bottom:10px">
        <h3 style="margin:0">${esc(title)}</h3>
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

function openJobModal(jobId, title, onDone) {
  openModal(
    title,
    `
      <div class="row-between" style="margin-bottom:8px">
        <span class="mono muted">Job: ${esc(jobId.slice(0, 12))}</span>
        <span id="job-modal-status">${statusBadge("queued")}</span>
      </div>
      <div id="job-modal-log" class="code-box" style="min-height:140px;max-height:380px">等待 worker 执行…</div>
      <div class="row" style="justify-content:flex-end;margin-top:12px">
        <button class="btn btn-primary" id="job-modal-ok" disabled>完成</button>
      </div>
    `,
    {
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
              toast(
                job.status === "succeeded" ? `${title} 完成` : `${title} 失败：${job.error_message}`,
                job.status === "succeeded" ? "ok" : "err"
              );
            }
          } catch (err) {
            clearInterval(state.activeJobPoller);
            state.activeJobPoller = null;
            okBtn.disabled = false;
            toast(err.message, "err");
          }
        };
        poll();
        state.activeJobPoller = setInterval(poll, 1500);
      },
    }
  );
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme");
  const next = cur === "dark" ? "light" : "dark";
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
        <div class="brand" style="margin-bottom:14px"><span class="brand-dot"></span> upanel</div>
        <h1>登录门户</h1>
        <p class="sub">使用独立门户账号登录管理 SSH 密钥、反向代理、Docker 与 agy-cli。</p>
        <div class="field">
          <label for="l-user">用户名</label>
          <input id="l-user" type="text" autocomplete="username" required />
        </div>
        <div class="field">
          <label for="l-pass">密码</label>
          <input id="l-pass" type="password" autocomplete="current-password" required />
        </div>
        <div id="login-err" class="small" style="color:var(--danger);margin-bottom:10px"></div>
        <button class="btn btn-primary" style="width:100%;justify-content:center" type="submit">登录</button>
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
  appEl.innerHTML = `<div class="center-loading">正在校验一次性激活链接…</div>`;
  let info;
  try {
    info = await api(`/api/auth/activate/${encodeURIComponent(token)}`);
  } catch (err) {
    appEl.innerHTML = `
      <div class="auth-wrap">
        <div class="auth-card">
          <h1>链接无效或已过期</h1>
          <p class="sub">${esc(err.message)}</p>
          <button class="btn btn-primary" onclick="location.hash='#/login'">返回登录</button>
        </div>
      </div>
    `;
    return;
  }

  const isReset = info.purpose === "reset_password";
  appEl.innerHTML = `
    <div class="auth-wrap">
      <form class="auth-card" id="act-form">
        <div class="brand" style="margin-bottom:14px"><span class="brand-dot"></span> upanel</div>
        <h1>${isReset ? "重置门户密码" : "激活你的账号"}</h1>
        <p class="sub">
          账号：<span class="mono">${esc(info.username)}</span>
          （Linux 系统账号保持无密码纯 SSH 密钥登录）
        </p>
        <div class="field">
          <label for="a-pass">设置门户密码（至少 10 位）</label>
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
          <label for="a-key">SSH 公钥（可选，激活后即可 SSH 登录）</label>
          <textarea id="a-key" rows="3" placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... user@laptop"></textarea>
        </div>
        <div class="field">
          <label for="a-title">密钥备注名（可选）</label>
          <input id="a-title" type="text" placeholder="MacBook / Laptop" />
        </div>`
        }
        <div id="act-err" class="small" style="color:var(--danger);margin-bottom:10px"></div>
        <button class="btn btn-primary" style="width:100%;justify-content:center" type="submit">
          ${isReset ? "保存新密码并登录" : "完成激活并登录"}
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
      toast(isReset ? "密码已更新" : "账号激活成功");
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
    ["docker", "Docker (Rootless)"],
    ["agy", "agy-cli 托管"],
  ];
  const adminNav = [
    ["admin-users", "用户出入站"],
    ["admin-domains", "域名与证书"],
    ["admin-settings", "全局配置与审计"],
  ];

  const banner = state.impersonate
    ? `
      <div class="impersonate-banner">
        <span>正在以管理员身份代管用户：<span class="mono">${esc(state.impersonate)}</span></span>
        <button class="btn btn-sm" id="exit-impersonate">返回管理员控制台</button>
      </div>`
    : "";

  appEl.innerHTML = `
    <header class="topbar">
      <div class="brand">
        <span class="brand-dot"></span>
        <span>upanel</span>
        <span class="muted small mono">${esc(state.portalFqdn)}</span>
      </div>
      <div class="topbar-actions">
        <span class="small">${esc(state.me.username)}</span>
        ${roleBadge(state.me.role)}
        <button class="btn btn-sm" id="btn-theme">明暗</button>
        <button class="btn btn-sm" id="btn-chpw">改密</button>
        <button class="btn btn-sm" id="btn-logout">退出</button>
      </div>
    </header>
    ${banner}
    <div class="layout">
      <nav class="sidebar">
        <div class="nav-group-label">${state.impersonate ? `代管: ${esc(state.impersonate)}` : "我的工作台"}</div>
        ${userNav
          .map(
            ([id, label]) =>
              `<button class="nav-btn ${state.section === id ? "active" : ""}" data-nav="${id}">${label}</button>`
          )
          .join("")}
        ${
          isAdmin()
            ? `
          <div class="nav-group-label">管理员控制台</div>
          ${adminNav
            .map(
              ([id, label]) =>
                `<button class="nav-btn ${state.section === id ? "active" : ""}" data-nav="${id}">${label}</button>`
            )
            .join("")}`
            : ""
        }
      </nav>
      <main class="main-col" id="main-col">
        <div class="card muted">加载中…</div>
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
    "修改门户密码",
    `
      <form id="chpw-form">
        <div class="field"><label>当前密码</label><input type="password" id="cp-old" required /></div>
        <div class="field"><label>新密码（至少 10 位）</label><input type="password" id="cp-new" minlength="10" required /></div>
        <div class="row" style="justify-content:flex-end">
          <button type="button" class="btn" id="cp-cancel">取消</button>
          <button type="submit" class="btn btn-primary">更新密码</button>
        </div>
      </form>
    `,
    {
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
    main.innerHTML = `<div class="card"><h3 style="color:var(--danger)">加载失败</h3><p>${esc(err.message)}</p></div>`;
  }
}

async function viewOverview(main) {
  const u = state.targetProfile;
  const sshCmd = `ssh ${u.username}@${state.sshHost}`;
  const portText = u.port_start ? `${u.port_start} – ${u.port_end}` : "未分配";
  main.innerHTML = `
    <div class="page-head">
      <h2>账号概览</h2>
      ${statusBadge(u.status)}
    </div>
    <div class="grid-4">
      <div class="stat-card"><div class="stat-label">用户名</div><div class="stat-value mono">${esc(u.username)}</div></div>
      <div class="stat-card"><div class="stat-label">专属端口段</div><div class="stat-value mono">${esc(portText)}</div></div>
      <div class="stat-card"><div class="stat-label">Rootless Docker</div><div class="stat-value">${statusBadge(u.docker_status)}</div></div>
      <div class="stat-card"><div class="stat-label">agy-cli</div><div class="stat-value">${statusBadge(u.agy_status)}</div></div>
    </div>
    <div class="card">
      <h3>快速连接</h3>
      <div class="row-between" style="margin-bottom:10px">
        <div class="code-box" style="flex:1">${esc(sshCmd)}</div>
        <button class="btn" id="copy-ssh">复制命令</button>
        <button class="btn" id="ov-ssh-cfg">生成 ~/.ssh/config</button>
      </div>
      <p class="muted small" style="margin:0">
        家目录：<span class="mono">${esc(u.home_dir)}</span> · 本机 SSH 仅允许公钥登录，请在「SSH 密钥」页面托管公钥。
      </p>
    </div>
  `;
  document.getElementById("copy-ssh").onclick = () => copyText(sshCmd);
  document.getElementById("ov-ssh-cfg").onclick = () =>
    openSshConfigModal({ username: u.username });
}

async function viewSshKeys(main) {
  const { keys } = await api(`/api/users/${targetSlug()}/ssh-keys`);
  const admin = isAdmin();
  main.innerHTML = `
    <div class="page-head">
      <h2>SSH 公钥托管</h2>
      <div class="row">
        <button class="btn" id="btn-ssh-cfg">生成 ~/.ssh/config</button>
        <button class="btn" id="btn-gen-key">+ 生成密钥对 (keygen)</button>
        <button class="btn btn-primary" id="btn-add-key">+ 添加公钥</button>
      </div>
    </div>
    <div class="card">
      <p class="muted small" style="margin-top:0">
        所有公钥集中写入系统只读目录 <span class="mono">/etc/ssh/authorized_keys.d/%u</span>，带锁图标的密钥由管理员锁定。
      </p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>备注名</th><th>类型</th><th>指纹</th><th>添加时间</th><th>操作</th></tr></thead>
          <tbody>
            ${
              keys.length === 0
                ? `<tr><td colspan="5" class="muted">暂无托管公钥</td></tr>`
                : keys
                    .map(
                      (k) => `
              <tr>
                <td>
                  ${esc(k.title)}
                  ${k.locked_by_admin ? `<span class="badge badge-warning" title="管理员锁定">已锁定</span>` : ""}
                </td>
                <td class="mono small">${esc(k.key_type)}</td>
                <td class="mono small">${esc(k.fingerprint)}</td>
                <td class="small muted">${esc(fmtTime(k.created_at))}</td>
                <td>
                  <div class="row">
                    ${
                      admin
                        ? `<button class="btn btn-sm" data-lock-key="${k.id}" data-locked="${k.locked_by_admin ? 1 : 0}">${k.locked_by_admin ? "解锁" : "锁定"}</button>`
                        : ""
                    }
                    <button class="btn btn-sm btn-danger" data-del-key="${k.id}" ${k.locked_by_admin && !admin ? "disabled" : ""}>删除</button>
                  </div>
                </td>
              </tr>`
                    )
                    .join("")
            }
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById("btn-ssh-cfg").onclick = () =>
    openSshConfigModal({ username: state.targetProfile.username });

  document.getElementById("btn-gen-key").onclick = () => {
    const uname = state.targetProfile.username;
    openModal(
      "使用 ssh-keygen 生成密钥对",
      `
        <form id="gen-key-form">
          <p class="small muted" style="margin-top:0">
            由宿主机 <span class="mono">ssh-keygen</span> 在隔离临时目录生成：公钥自动托管并同步生效，私钥仅通过本次 HTTPS 响应返回一次，<strong>绝不落盘保存</strong>。
          </p>
          <div class="grid-2">
            <div class="field"><label>备注名（可选）</label><input id="gkf-title" type="text" placeholder="MacBook / Laptop" /></div>
            <div class="field">
              <label>密钥算法</label>
              <select id="gkf-type">
                <option value="ed25519" selected>Ed25519（推荐）</option>
                <option value="rsa">RSA 4096</option>
                <option value="ecdsa">ECDSA (P-256)</option>
              </select>
            </div>
          </div>
          <div class="grid-2">
            <div class="field"><label>SSH Config Host 别名</label><input id="gkf-alias" type="text" value="upanel-${esc(uname)}" pattern="[A-Za-z0-9._-]{1,64}" required /></div>
            <div class="field"><label>私钥保护口令（可选，留空无口令）</label><input id="gkf-pass" type="password" autocomplete="new-password" /></div>
          </div>
          ${
            admin
              ? `<div class="field"><label class="inline-check"><input type="checkbox" id="gkf-lock" /> 管理员锁定（普通用户不可删除）</label></div>`
              : ""
          }
          <div class="row" style="justify-content:flex-end">
            <button type="button" class="btn" id="gkf-cancel">取消</button>
            <button type="submit" class="btn btn-primary" id="gkf-submit">立即生成并托管公钥</button>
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
            btn.textContent = "正在生成…";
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
              toast("密钥对已生成并同步公钥");
              await viewSshKeys(main);
              openGeneratedKeyResultModal(res, uname);
            } catch (err) {
              btn.disabled = false;
              btn.textContent = "立即生成并托管公钥";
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
          <div class="field"><label>备注名</label><input id="ak-title" type="text" placeholder="My Laptop" /></div>
          <div class="field">
            <label>公钥内容（单行，不含 command= 等选项）</label>
            <textarea id="ak-pub" rows="4" class="mono" required placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA..."></textarea>
          </div>
          ${
            admin
              ? `<div class="field"><label class="inline-check"><input type="checkbox" id="ak-lock" /> 管理员锁定（普通用户不可删除）</label></div>`
              : ""
          }
          <div class="row" style="justify-content:flex-end">
            <button type="button" class="btn" id="ak-cancel">取消</button>
            <button type="submit" class="btn btn-primary">添加并同步</button>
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
              toast("公钥已添加并同步");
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
      if (!confirm("确认删除此 SSH 公钥？删除后对应私钥将立即无法登录。")) return;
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

async function viewRoutes(main) {
  const u = state.targetProfile;
  const [{ routes }, { domains }] = await Promise.all([
    api(`/api/users/${targetSlug()}/routes`),
    api("/api/domains"),
  ]);
  main.innerHTML = `
    <div class="page-head">
      <h2>Nginx 反向代理</h2>
      <button class="btn btn-primary" id="btn-add-route">+ 新建路由</button>
    </div>
    <div class="card">
      <p class="muted small" style="margin-top:0">
        仅允许反代至你专属端口段内的 <span class="mono">127.0.0.1:${esc(u.port_start)}–${esc(u.port_end)}</span>。
        预配置子域名仅支持单层标签（如 <span class="mono">app.${esc(state.baseDomain || "example.com")}</span>），先到先得。
      </p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>域名</th><th>类型</th><th>上游端口</th><th>TLS</th><th>状态</th><th>操作</th></tr></thead>
          <tbody>
            ${
              routes.length === 0
                ? `<tr><td colspan="6" class="muted">暂无反向代理路由</td></tr>`
                : routes
                    .map(
                      (r) => `
              <tr>
                <td class="mono"><a href="${r.cert_status === "inherited" || r.cert_status === "issued" ? "https" : "http"}://${esc(r.fqdn)}" target="_blank" rel="noopener">${esc(r.fqdn)}</a></td>
                <td class="small">${r.kind === "subdomain" ? "子域名" : "自定义"}</td>
                <td class="mono">127.0.0.1:${esc(r.target_port)} ${r.websocket ? '<span class="badge">WS</span>' : ""}</td>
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
                    <button class="btn btn-sm btn-danger" data-del-route="${r.id}">删除</button>
                  </div>
                </td>
              </tr>`
                    )
                    .join("")
            }
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById("btn-add-route").onclick = () => {
    let kind = domains.length > 0 ? "subdomain" : "custom";
    openModal(
      "新建反向代理路由",
      `
        <div class="tabs">
          <button type="button" class="tab-btn ${kind === "subdomain" ? "active" : ""}" data-rk="subdomain">预配置子域名</button>
          <button type="button" class="tab-btn ${kind === "custom" ? "active" : ""}" data-rk="custom">自定义域名</button>
        </div>
        <form id="route-form">
          <div id="rk-sub-fields" class="${kind === "subdomain" ? "" : "hidden"}">
            <div class="grid-2">
              <div class="field"><label>一级子域名前缀</label><input id="rf-label" type="text" placeholder="blog" /></div>
              <div class="field">
                <label>基础域名</label>
                <select id="rf-bd">
                  ${domains.map((d) => `<option value="${d.id}">.${esc(d.domain)} (${d.tls_mode})</option>`).join("")}
                </select>
              </div>
            </div>
          </div>
          <div id="rk-custom-fields" class="${kind === "custom" ? "" : "hidden"}">
            <div class="field">
              <label>自定义完整域名（请先将 A 记录解析到本机）</label>
              <input id="rf-custom" type="text" placeholder="app.yourdomain.com" />
            </div>
          </div>
          <div class="grid-2">
            <div class="field">
              <label>本地监听端口 (${esc(u.port_start)}–${esc(u.port_end)})</label>
              <input id="rf-port" type="number" min="${esc(u.port_start)}" max="${esc(u.port_end)}" value="${esc(u.port_start)}" required />
            </div>
            <div class="field">
              <label>最大请求体 (client_max_body_size)</label>
              <input id="rf-body" type="text" value="100m" required />
            </div>
          </div>
          <div class="field"><label class="inline-check"><input type="checkbox" id="rf-ws" checked /> 启用 WebSocket 支持</label></div>
          <div class="row" style="justify-content:flex-end">
            <button type="button" class="btn" id="rf-cancel">取消</button>
            <button type="submit" class="btn btn-primary">创建并重载 Nginx</button>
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
              await api(`/api/users/${targetSlug()}/routes`, { method: "POST", body: payload });
              toast("路由已生效");
              closeModal();
              await viewRoutes(main);
            } catch (err) {
              toast(err.message, "err");
            }
          };
        },
      }
    );
  };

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
      if (!confirm("确认删除此反向代理路由？")) return;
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
        openJobModal(res.job_id, "申请 Certbot HTTPS 证书", () => viewRoutes(main));
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });
}

async function viewDocker(main) {
  const u = state.targetProfile;
  const info = await api(`/api/users/${targetSlug()}/docker`);
  const samplePort = u.port_start ? u.port_start + 1 : 20001;
  const snippet = `export DOCKER_HOST=unix:///run/user/$(id -u)/docker.sock\ndocker run -d --name demo -p 127.0.0.1:${samplePort}:80 nginx:alpine`;
  main.innerHTML = `
    <div class="page-head">
      <h2>Rootless Docker</h2>
      ${statusBadge(info.status)}
    </div>
    <div class="card">
      <div class="grid-3" style="margin-bottom:14px">
        <div class="stat-card"><div class="stat-label">systemd linger</div><div class="stat-value">${info.linger ? "已开启" : "未开启"}</div></div>
        <div class="stat-card"><div class="stat-label">docker.sock</div><div class="stat-value">${info.socket_exists ? "就绪" : "不存在"}</div></div>
        <div class="stat-card"><div class="stat-label">服务状态</div><div class="stat-value mono">${esc(info.active_state || "-")}</div></div>
      </div>
      <div class="row">
        <button class="btn btn-primary" id="dk-init">${info.installed ? "重新初始化" : "一键初始化 Rootless Docker"}</button>
        <button class="btn" id="dk-start" ${info.installed ? "" : "disabled"}>启动</button>
        <button class="btn" id="dk-stop" ${info.installed ? "" : "disabled"}>停止</button>
        <button class="btn" id="dk-restart" ${info.installed ? "" : "disabled"}>重启</button>
      </div>
      ${info.error ? `<p class="small" style="color:var(--danger);margin-top:10px">${esc(info.error)}</p>` : ""}
    </div>
    <div class="card">
      <h3>使用示例</h3>
      <div class="code-box">${esc(snippet)}</div>
      <div class="row" style="margin-top:8px">
        <button class="btn btn-sm" id="dk-copy">复制示例</button>
        <span class="muted small">已默认启用 DISABLE_HOST_LOOPBACK=true，禁止容器访问宿主机 127.0.0.1。</span>
      </div>
    </div>
  `;
  document.getElementById("dk-copy").onclick = () => copyText(snippet);
  document.getElementById("dk-init").onclick = async () => {
    try {
      const res = await api(`/api/users/${targetSlug()}/docker/init`, { method: "POST" });
      openJobModal(res.job_id, "初始化 Rootless Docker", () => viewDocker(main));
    } catch (err) {
      toast(err.message, "err");
    }
  };
  for (const op of ["start", "stop", "restart"]) {
    document.getElementById(`dk-${op}`).onclick = async () => {
      try {
        await api(`/api/users/${targetSlug()}/docker/${op}`, { method: "POST" });
        toast(`已执行 docker ${op}`);
        await viewDocker(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  }
}

async function viewAgy(main) {
  const [info, cfg] = await Promise.all([
    api(`/api/users/${targetSlug()}/agy`),
    api(`/api/users/${targetSlug()}/agy/settings`),
  ]);
  const rc = info.remote_control || { status: "inactive", active: false, instance_name: "", url: "https://antigravity.google.com" };
  const uname = state.targetProfile.username;

  main.innerHTML = `
    <div class="page-head">
      <h2>agy-cli 托管</h2>
      ${statusBadge(info.status)}
    </div>
    <div class="card">
      <div class="grid-3" style="margin-bottom:14px">
        <div class="stat-card"><div class="stat-label">安装版本</div><div class="stat-value mono">${esc(info.version || "未安装")}</div></div>
        <div class="stat-card">
          <div class="stat-label">认证状态 (Auth)</div>
          <div class="stat-value">${info.logged_in ? '<span class="badge badge-success">已登录</span>' : '<span class="badge">未登录</span>'}</div>
          ${info.account_info ? `<div class="small muted truncate" style="margin-top:4px" title="${esc(info.account_info)}">${esc(info.account_info)}</div>` : ""}
        </div>
        <div class="stat-card">
          <div class="stat-label">远程控制 (Remote Control)</div>
          <div class="stat-value">${rc.active ? '<span class="badge badge-success">运行中</span>' : '<span class="badge">未开启</span>'}</div>
          ${rc.instance_name ? `<div class="small muted mono truncate" style="margin-top:4px" title="${esc(rc.instance_name)}">${esc(rc.instance_name)}</div>` : ""}
        </div>
      </div>
      <div class="row">
        <button class="btn ${info.installed ? "" : "btn-primary"}" id="agy-install">${info.installed ? "修复 PATH" : "安装独立副本 (~331 MB)"}</button>
        ${info.installed ? `<button class="btn" id="agy-reinstall">覆盖重装</button>` : ""}
        ${
          info.installed
            ? `<button class="btn ${info.logged_in ? "" : "btn-primary"}" id="agy-login">${info.logged_in ? "重新认证 (Auth)" : "发起登录认证 (Auth)"}</button>`
            : ""
        }
        ${info.installed && info.logged_in ? `<button class="btn btn-danger" id="agy-logout">退出登录</button>` : ""}
      </div>
      <p class="muted small" style="margin:10px 0 0">
        路径：<span class="mono">${esc(info.binary_path || "~/.local/bin/agy")}</span> · 每用户独立副本，可自行 <span class="mono">agy update</span>（面板绝不读取 OAuth Token 文件）。
      </p>
    </div>

    ${
      info.installed
        ? `
    <div class="card">
      <div class="row-between" style="margin-bottom:10px">
        <h3 style="margin:0">远程控制 (Remote Control)</h3>
        ${rc.active ? '<span class="badge badge-success">antigravity-cli-daemon 运行中</span>' : '<span class="badge">未运行</span>'}
      </div>
      ${
        !info.logged_in
          ? `<p class="muted small" style="margin:0">请先点击上方 <strong>发起登录认证 (Auth)</strong> 完成 Google 授权，认证完成后即可一键开启远程控制。</p>`
          : `
        <div class="row" style="align-items:flex-end">
          <div class="field" style="flex:1;min-width:220px;margin-bottom:0">
            <label for="agy-rc-name">实例名称（可选，留空保持默认）</label>
            <input id="agy-rc-name" type="text" value="${esc(rc.instance_name || "")}" placeholder="${esc(uname)}-server" pattern="[A-Za-z0-9._-]{0,64}" ${rc.active ? "disabled" : ""} />
          </div>
          ${
            rc.active
              ? `<a class="btn btn-primary" href="${esc(rc.url || "https://antigravity.google.com")}" target="_blank" rel="noopener noreferrer">打开远程控制台 ↗</a>
                 <button class="btn btn-danger" id="agy-rc-stop">停止远程控制</button>`
              : `<button class="btn btn-primary" id="agy-rc-start">一键开启远程控制</button>`
          }
        </div>
        ${rc.raw ? `<div class="code-box small" style="margin-top:10px">${esc(rc.raw)}</div>` : ""}
      `
      }
    </div>`
        : ""
    }

    <div class="card">
      <div class="row-between" style="margin-bottom:10px">
        <h3 style="margin:0">settings.json</h3>
        <div class="row">
          <button class="btn btn-sm" id="agy-fmt">格式化</button>
          <button class="btn btn-sm" id="agy-merge">合并管理员模板</button>
          <button class="btn btn-sm" id="agy-replace">重置为管理员模板</button>
          <button class="btn btn-sm btn-primary" id="agy-save">保存配置</button>
        </div>
      </div>
      <textarea id="agy-editor" class="code-input">${esc(cfg.raw || "{}\n")}</textarea>
    </div>
  `;

  const triggerInstall = async (overwrite) => {
    try {
      const res = await api(`/api/users/${targetSlug()}/agy/install`, {
        method: "POST",
        body: { overwrite },
      });
      openJobModal(res.job_id, "安装 agy-cli 独立副本", () => viewAgy(main));
    } catch (err) {
      toast(err.message, "err");
    }
  };
  document.getElementById("agy-install").onclick = () => triggerInstall(false);
  const reBtn = document.getElementById("agy-reinstall");
  if (reBtn) reBtn.onclick = () => triggerInstall(true);

  const startRemoteControl = async (name = "") => {
    const startBtn = document.getElementById("agy-rc-start");
    if (startBtn) {
      startBtn.disabled = true;
      startBtn.textContent = "正在开启…";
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
        startBtn.textContent = "一键开启远程控制";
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
      loginBtn.textContent = "正在获取授权链接…";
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
        "agy-cli 登录认证 (Google OAuth)",
        `
          <form id="agy-auth-form">
            <p class="small muted" style="margin-top:0">
              <strong>步骤 1：</strong>点击下方按钮在浏览器打开 Google 授权页并完成登录（会话 10 分钟内有效）。
            </p>
            <div class="row" style="margin-bottom:10px">
              <a class="btn btn-primary" href="${esc(session.auth_url)}" target="_blank" rel="noopener noreferrer">打开授权页面 ↗</a>
              <button type="button" class="btn" id="al-copy-url">复制授权链接</button>
            </div>
            <div class="code-box small" style="margin-bottom:14px;max-height:90px">${esc(session.auth_url)}</div>
            <p class="small muted" style="margin-top:0">
              <strong>步骤 2：</strong>授权成功后，将页面显示的 <strong>授权码</strong> 或 <strong>完整回调 URL</strong> 粘贴到下方：
            </p>
            <div class="field">
              <label for="al-code">授权码 / 回调 URL</label>
              <input id="al-code" type="text" required autocomplete="off" placeholder="4/0A... 或 https://antigravity.google/oauth-callback?code=..." />
            </div>
            <div class="field">
              <label class="inline-check"><input type="checkbox" id="al-auto-rc" checked /> 认证完成后立即一键开启远程控制</label>
            </div>
            <div id="al-err" class="small" style="color:var(--danger);margin-bottom:10px"></div>
            <div class="row" style="justify-content:flex-end">
              <button type="button" class="btn" id="al-cancel">取消</button>
              <button type="submit" class="btn btn-primary" id="al-submit">提交完成认证</button>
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
              subBtn.textContent = "正在验证授权…";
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
                toast("agy-cli 登录认证成功");
                if (autoRc && !res.status?.remote_control?.active) {
                  await viewAgy(main);
                  await startRemoteControl(res.status?.remote_control?.instance_name || "");
                } else {
                  await viewAgy(main);
                }
              } catch (err) {
                errEl.textContent = `${err.message}（若授权码有误或超时，请关闭弹窗后重新发起认证）`;
                subBtn.disabled = false;
                subBtn.textContent = "提交完成认证";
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
      if (!confirm("确认退出该用户的 agy-cli 登录并清除本地凭据？")) return;
      logoutBtn.disabled = true;
      try {
        await api(`/api/users/${targetSlug()}/agy/logout`, { method: "POST" });
        toast("已退出 agy-cli 登录");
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
      toast("settings.json 已保存");
    } catch (err) {
      toast(err.message, "err");
    }
  };
  const applyTpl = async (mode) => {
    if (mode === "replace" && !confirm("确认用管理员全局模板覆盖当前用户的 settings.json？")) return;
    try {
      const res = await api(`/api/users/${targetSlug()}/agy/settings/apply-template`, {
        method: "POST",
        body: { mode },
      });
      editor.value = res.raw;
      toast(mode === "replace" ? "已重置为管理员模板" : "已合并管理员模板");
    } catch (err) {
      toast(err.message, "err");
    }
  };
  document.getElementById("agy-merge").onclick = () => applyTpl("merge");
  document.getElementById("agy-replace").onclick = () => applyTpl("replace");
}

function showLinkModal(title, url, expiresAt) {
  openModal(
    title,
    `
      <p class="small muted">此一次性链接仅展示一次，过期时间：${esc(fmtTime(expiresAt))}</p>
      <div class="code-box" style="margin-bottom:12px">${esc(url)}</div>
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
      <h2>用户出入站管理</h2>
      <div class="row">
        <button class="btn" id="au-import">扫描已有系统用户</button>
        <button class="btn btn-primary" id="au-create">+ 创建新用户</button>
      </div>
    </div>
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead><tr><th>用户</th><th>角色</th><th>状态</th><th>端口段</th><th>密钥/路由</th><th>操作</th></tr></thead>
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
                <td class="mono small">${u.port_start ? `${u.port_start}–${u.port_end}` : "-"}</td>
                <td class="small">${u.ssh_key_count} / ${u.route_count}</td>
                <td>
                  <div class="row">
                    <button class="btn btn-sm" data-manage="${esc(u.username)}">代管</button>
                    <button class="btn btn-sm" data-edit="${esc(u.username)}">编辑</button>
                    ${
                      u.status === "unmanaged"
                        ? `<button class="btn btn-sm btn-primary" data-adopt="${esc(u.username)}">纳管</button>`
                        : ""
                    }
                    ${
                      u.status === "active" || u.status === "pending"
                        ? `<button class="btn btn-sm" data-reset="${esc(u.username)}">${u.status === "pending" ? "激活链接" : "重置链接"}</button>`
                        : ""
                    }
                    ${
                      u.role !== "superadmin" && u.username !== state.me.username
                        ? u.status === "suspended"
                          ? `<button class="btn btn-sm" data-resume="${esc(u.username)}">恢复</button>
                             <button class="btn btn-sm btn-danger" data-delete="${esc(u.username)}">删除</button>`
                          : `<button class="btn btn-sm btn-danger" data-suspend="${esc(u.username)}">冻结</button>`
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
      toast(`扫描完成，新增 ${res.imported.length} 个已有系统用户`);
      await viewAdminUsers(main);
    } catch (err) {
      toast(err.message, "err");
    }
  };

  document.getElementById("au-create").onclick = () => {
    openModal(
      "创建新用户（入站）",
      `
        <form id="cu-form">
          <div class="grid-2">
            <div class="field"><label>Linux 用户名</label><input id="cu-user" type="text" pattern="[a-z][a-z0-9_-]{1,31}" required placeholder="alice" /></div>
            <div class="field">
              <label>角色</label>
              <select id="cu-role">
                <option value="user">普通用户</option>
                ${state.me.role === "superadmin" ? '<option value="admin">管理员</option>' : ""}
              </select>
            </div>
          </div>
          <div class="grid-2">
            <div class="field"><label>显示名</label><input id="cu-name" type="text" placeholder="Alice" /></div>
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
        `编辑用户 ${u.username}`,
        `
          <form id="eu-form">
            <div class="grid-2">
              <div class="field"><label>显示名</label><input id="eu-name" type="text" value="${esc(u.display_name)}" /></div>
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
        `纳管已有系统用户 ${uname}`,
        `
          <form id="ad-form">
            <div class="field">
              <label>赋予角色</label>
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
        showLinkModal(`${uname} 一次性链接`, res.activation_url, res.expires_at);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  main.querySelectorAll("[data-suspend]").forEach((btn) => {
    btn.onclick = async () => {
      const uname = btn.dataset.suspend;
      if (!confirm(`确认冻结用户 ${uname}？将清空 SSH 公钥、锁定账号、停止 Rootless Docker 与 Nginx 路由并终止在线会话（保留家目录数据）。`)) return;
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
        toast(`已恢复 ${uname}（已重同步 SSH 公钥与路由）`);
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
        `彻底删除用户 ${uname}（二阶段出站）`,
        `
          <p class="small" style="color:var(--danger)">此操作将删除 Linux 系统账号、SSH 密钥、反向代理路由并释放端口段，不可撤销。</p>
          <form id="du-form">
            <div class="field"><label class="inline-check"><input type="checkbox" id="du-arch" checked /> 删除前先归档家目录至 /mnt/data/upanel-archives</label></div>
            <div class="field"><label>请输入用户名 <span class="mono">${esc(uname)}</span> 确认</label><input id="du-confirm" type="text" required /></div>
            <div class="row" style="justify-content:flex-end">
              <button type="button" class="btn" id="du-cancel">取消</button>
              <button type="submit" class="btn btn-danger">确认彻底删除</button>
            </div>
          </form>
        `,
        {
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
                toast(res.archive_path ? `已删除并归档至 ${res.archive_path}` : `已彻底删除 ${uname}`);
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

async function viewAdminDomains(main) {
  const [{ domains }, { labels }] = await Promise.all([
    api("/api/domains"),
    api("/api/admin/reserved-labels"),
  ]);
  main.innerHTML = `
    <div class="page-head">
      <h2>域名与证书</h2>
      <button class="btn btn-primary" id="ad-add-dom">+ 添加基础域名</button>
    </div>
    <div class="card">
      <h3>预配置基础域名</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>域名</th><th>TLS 模式</th><th>证书到期</th><th>状态</th><th>操作</th></tr></thead>
          <tbody>
            ${
              domains.length === 0
                ? `<tr><td colspan="5" class="muted">暂无基础域名</td></tr>`
                : domains
                    .map(
                      (d) => `
              <tr>
                <td class="mono">${esc(d.domain)}</td>
                <td>${statusBadge(d.tls_mode)}</td>
                <td class="small muted">${esc(fmtTime(d.cert_expires_at))}</td>
                <td>${d.enabled ? statusBadge("active") : statusBadge("stopped")}</td>
                <td>
                  <div class="row">
                    <button class="btn btn-sm btn-primary" data-up-cert="${d.id}" data-dom="${esc(d.domain)}">上传 CF 源站证书</button>
                    <button class="btn btn-sm" data-tog-dom="${d.id}" data-en="${d.enabled ? 1 : 0}">${d.enabled ? "禁用" : "启用"}</button>
                    <button class="btn btn-sm btn-danger" data-del-dom="${d.id}">删除</button>
                  </div>
                </td>
              </tr>`
                    )
                    .join("")
            }
          </tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <div class="row-between" style="margin-bottom:10px">
        <h3 style="margin:0">子域名保留词表</h3>
        <form id="rl-form" class="row">
          <input id="rl-input" type="text" placeholder="新保留词" style="width:160px" required />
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
      "添加预配置基础域名",
      `
        <form id="dom-form">
          <div class="field"><label>基础域名（如 example.com）</label><input id="df-dom" type="text" required placeholder="example.com" /></div>
          <div class="row" style="justify-content:flex-end">
            <button type="button" class="btn" id="df-cancel">取消</button>
            <button type="submit" class="btn btn-primary">添加</button>
          </div>
        </form>
      `,
      {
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
        `上传 ${dom} 的 Cloudflare Origin Certificate`,
        `
          <form id="cert-form">
            <p class="small muted">上传后将校验证书与私钥匹配性，并自动重载所有关联子域名与门户的 443 配置。</p>
            <div class="field"><label>Origin Certificate (PEM)</label><textarea id="cf-cert" class="code-input" style="min-height:110px" required></textarea></div>
            <div class="field"><label>Private Key (PEM)</label><textarea id="cf-key" class="code-input" style="min-height:110px" required></textarea></div>
            <div class="row" style="justify-content:flex-end">
              <button type="button" class="btn" id="cf-cancel">取消</button>
              <button type="submit" class="btn btn-primary">验证并应用</button>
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
                toast("源站证书已应用并重载 Nginx");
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
        toast("已更新域名状态");
        await viewAdminDomains(main);
      } catch (err) {
        toast(err.message, "err");
      }
    };
  });

  main.querySelectorAll("[data-del-dom]").forEach((btn) => {
    btn.onclick = async () => {
      if (!confirm("确认删除此基础域名？")) return;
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

async function viewAdminSettings(main) {
  const [sys, cfg, jobsRes, auditRes] = await Promise.all([
    api("/api/admin/system"),
    api("/api/admin/settings"),
    api("/api/jobs?limit=25"),
    api("/api/admin/audit?limit=50"),
  ]);
  const w = sys.worker || {};
  main.innerHTML = `
    <div class="page-head"><h2>全局配置与审计</h2></div>
    <div class="grid-4">
      <div class="stat-card"><div class="stat-label">Worker</div><div class="stat-value">${sys.worker_ok ? statusBadge("ready") : statusBadge("error")}</div></div>
      <div class="stat-card"><div class="stat-label">Nginx</div><div class="stat-value">${w.nginx_running ? statusBadge("ready") : statusBadge("stopped")}</div></div>
      <div class="stat-card"><div class="stat-label">数据盘可用</div><div class="stat-value mono">${w.disk_data ? fmtBytes(w.disk_data.free) : "-"}</div></div>
      <div class="stat-card"><div class="stat-label">活跃用户 / 路由</div><div class="stat-value mono">${sys.counts?.users_active ?? 0} / ${sys.counts?.routes_enabled ?? 0}</div></div>
    </div>
    <div class="card">
      <h3>全局设置</h3>
      <div class="field" style="max-width:240px">
        <label>新用户默认端口段大小</label>
        <input id="gs-pblock" type="number" min="5" max="2000" value="${esc(cfg.default_port_block_size)}" />
      </div>
      <div class="field">
        <label>agy-cli 全局默认 settings.json 模板</label>
        <textarea id="gs-tpl" class="code-input">${esc(cfg.agy_default_settings_json)}</textarea>
      </div>
      <button class="btn btn-primary" id="gs-save">保存全局设置</button>
    </div>
    <div class="card">
      <h3>最近后台任务</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>动作</th><th>目标用户</th><th>执行者</th><th>状态</th><th>时间</th></tr></thead>
          <tbody>
            ${
              jobsRes.jobs.length === 0
                ? `<tr><td colspan="5" class="muted">暂无任务记录</td></tr>`
                : jobsRes.jobs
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
                    .join("")
            }
          </tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h3>审计日志</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>目标</th><th>IP</th></tr></thead>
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
      toast("全局设置已保存");
    } catch (err) {
      toast(err.message, "err");
    }
  };
}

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
