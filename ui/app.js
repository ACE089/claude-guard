const CG_TOKEN = document.querySelector('meta[name="cg-token"]')?.getAttribute("content") || "";

let appState = null;
let proxySourcesCache = null;
let pendingProxySource = null;
let proxySelectionBusy = false;
let activeTab = "launch";
let activeFilter = "all";
let searchQuery = "";
let toastTimer = null;
let lastAuditKey = "";
let lastDiagnoseKey = "";
let lastChainDomainsKey = "";

function L(key, values) {
  return globalThis.GuardLocale.t(key, values);
}

function readStoredChoice(key, allowed, fallback) {
  try {
    const val = localStorage.getItem(key);
    if (val && allowed.includes(val)) return val;
  } catch {}
  return fallback;
}

function writeStoredChoice(key, val) {
  try {
    localStorage.setItem(key, val);
  } catch {}
}

let selectedLaunchTarget = readStoredChoice("cg_launch_target", ["cli", "browser", "desktop"], "cli");
let selectedLaunchBrowser = readStoredChoice("cg_launch_browser", ["edge", "chrome"], "edge");

const TAB_TITLE_MAP = {
  launch: "启动",
  route: "路由",
  diagnose: "诊断",
  rules: "规则",
  logs: "日志",
  settings: "配置"
};

const NODE_KIND_LABEL = {
  residential: { text: "住宅", cls: "chip-ok" },
  chained: { text: "链式", cls: "chip-info" },
  datacenter: { text: "机房", cls: "chip-warn" },
  other: { text: "节点", cls: "chip-neutral" }
};

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString();
}

function showToast(msg, kind = "default") {
  const el = $("toast");
  if (!el) return;
  el.textContent = msg;
  el.className = `toast ${kind === "ok" ? "is-ok" : kind === "error" ? "is-error" : ""}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.classList.add("hidden");
  }, 2800);
}

function showInlineFeedback(id, kind, msg) {
  const el = $(id);
  if (!el) return;
  if (!msg) {
    el.classList.add("hidden");
    return;
  }
  el.className = `inline-feedback ${kind === "ok" ? "is-ok" : kind === "error" ? "is-error" : "is-info"}`;
  el.textContent = msg;
}

function showLaunchFeedback(kind, msg) {
  const el = $("quickLaunchFeedback");
  if (!el) return;
  if (!msg) {
    el.classList.add("hidden");
    return;
  }
  el.className = `launch-feedback ${kind === "ok" ? "is-ok" : kind === "error" ? "is-error" : "is-info"}`;
  el.textContent = msg;
}

async function copyText(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {}
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

function confirmAction({ title, message, okText = "确认" }) {
  const dialog = $("confirmDialog");
  if (dialog.open) return Promise.resolve(false);
  $("confirmTitle").textContent = title;
  $("confirmMessage").textContent = message;
  $("btnConfirmOk").textContent = okText;
  dialog.returnValue = "";
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "ok"), { once: true });
    dialog.showModal();
  });
}

$("btnConfirmOk").addEventListener("click", () => $("confirmDialog").close("ok"));
$("btnConfirmCancel").addEventListener("click", () => $("confirmDialog").close("cancel"));

async function apiGet(url) {
  try {
    const r = await fetch(url, {
      headers: { "X-ClaudeGuard-Token": CG_TOKEN }
    });
    const text = await r.text();
    try {
      return JSON.parse(text);
    } catch {
      return { ok: false, error: `HTTP ${r.status}` };
    }
  } catch (e) {
    return { ok: false, error: e?.message || "网络请求失败" };
  }
}

async function apiPost(url, data = {}) {
  try {
    const r = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-ClaudeGuard-Token": CG_TOKEN
      },
      body: JSON.stringify(data)
    });
    const text = await r.text();
    try {
      return JSON.parse(text);
    } catch {
      return { ok: false, error: `HTTP ${r.status}` };
    }
  } catch (e) {
    return { ok: false, error: e?.message || "网络请求失败" };
  }
}

async function withBusyButton(btn, busyText, fn) {
  if (!btn || btn.disabled) return;
  const prevText = btn.textContent;
  btn.disabled = true;
  if (busyText) btn.textContent = busyText;
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.textContent = prevText;
  }
}

function switchTab(tab) {
  if (!TAB_TITLE_MAP[tab]) return;
  activeTab = tab;
  $("appShell").classList.toggle("is-launch", tab === "launch");
  document.querySelectorAll(".nav-tab").forEach((el) => {
    el.classList.toggle("active", el.dataset.tab === tab);
  });
  document.querySelectorAll(".tab-panel").forEach((el) => {
    el.classList.toggle("active", el.id === `tab-${tab}`);
  });
  $("pageTitle").textContent = TAB_TITLE_MAP[tab];
  if (tab === "settings" && !proxySourcesCache) {
    loadProxySources();
  }
}

/* ==================== TAB 1: Minimalist Launchpad ==================== */
function renderLaunchpad(state) {
  const s = state || appState || {};
  const config = s.config || {};
  const gate = s.gate || {};
  const exitLease = s.exitLease || {};
  const claudeInstalled = s.claudeInstalled || {};
  const health = s.systemHealth || {};
  const gwPort = s.gatewayPort ?? "-";

  // Live clickable status pill
  const pill = $("launchStatusPill");
  const dot = $("launchStatusDot");
  const text = $("launchStatusText");
  if (config.manualPaused) {
    pill.className = "launch-status-pill is-blocked";
    dot.className = "dot dot-red";
    text.textContent = "已紧急暂停 · 点击查看路由";
  } else if (gate.open) {
    const ip = exitLease.obs?.ip || "-";
    const country = exitLease.obs?.country || "-";
    const lease = exitLease.leaseRemainingSec ?? 0;
    pill.className = "launch-status-pill is-open";
    dot.className = "dot dot-green";
    text.textContent = `保护中 · ${country} ${ip} · 租约 ${lease}s`;
  } else if (exitLease.probing || !state) {
    pill.className = "launch-status-pill is-pending";
    dot.className = "dot dot-amber";
    text.textContent = "正在校验出口与安全租约...";
  } else {
    const configBlocked = String(gate.code || "").startsWith("config_");
    const shortReason = configBlocked ? String(gate.reason || "配置异常") : String(gate.reason || "等待验证").split("：")[0];
    pill.className = "launch-status-pill is-blocked";
    dot.className = "dot dot-red";
    text.textContent = `Fail-Closed 阻断 · ${shortReason}`;
  }
  pill.title = gate.reason || exitLease.verdict?.reason || "点击查看路由拓扑";

  // Target selector segmented state
  $("launchTargetSeg").querySelectorAll(".launch-seg-btn").forEach((btn) => {
    const active = btn.dataset.target === selectedLaunchTarget;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-checked", active ? "true" : "false");
  });

  // Browser mini-segmented state
  $("launchBrowserSeg").querySelectorAll(".mini-seg-btn").forEach((btn) => {
    const active = btn.dataset.browser === selectedLaunchBrowser;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-checked", active ? "true" : "false");
  });

  // Swap icon & inline control
  $("launchIconCli").classList.toggle("hidden", selectedLaunchTarget !== "cli");
  $("launchIconBrowser").classList.toggle("hidden", selectedLaunchTarget !== "browser");
  $("launchIconDesktop").classList.toggle("hidden", selectedLaunchTarget !== "desktop");
  $("launchCtrlCli").classList.toggle("hidden", selectedLaunchTarget !== "cli");
  $("launchCtrlBrowser").classList.toggle("hidden", selectedLaunchTarget !== "browser");
  $("launchCtrlDesktop").classList.toggle("hidden", selectedLaunchTarget !== "desktop");

  // Card title & status pill
  const cliOk = Boolean(claudeInstalled.claudeCode);
  const deskInstalled = Boolean(claudeInstalled.claudeDesktop || health.desktop?.installed);
  const deskRunning = Boolean(health.desktop?.running);

  const nameEl = $("launchCardName");
  const targetPill = $("launchTargetPill");
  if (selectedLaunchTarget === "cli") {
    nameEl.textContent = "Claude Code CLI";
    targetPill.textContent = state ? (!cliOk ? "未安装" : gate.open ? "已就绪" : "已阻断") : "检测中";
    targetPill.className = `status-pill ${state ? (cliOk && gate.open ? "ok" : "warn") : ""}`;
  } else if (selectedLaunchTarget === "browser") {
    nameEl.textContent = "隔离浏览器";
    targetPill.textContent = "推荐";
    targetPill.className = "status-pill ok";
  } else {
    nameEl.textContent = "Claude Desktop";
    targetPill.textContent = state ? (deskRunning ? "运行中" : deskInstalled ? "已安装" : "未安装") : "检测中";
    targetPill.className = `status-pill ${state ? (deskRunning ? "info" : deskInstalled ? "ok" : "") : ""}`;
    $("launchDesktopStatusText").textContent = !state
      ? "检测中"
      : deskRunning
        ? `运行中 · 强制 ${gwPort} 网关`
        : deskInstalled
          ? `已安装 · 强制 ${gwPort} 网关`
          : "未安装 Claude.app";
  }

  // Workdir sync without clobbering active typing
  const workDirInput = $("claudeWorkDirInput");
  if (workDirInput && document.activeElement !== workDirInput && !workDirInput.value && config.claudeWorkDir) {
    workDirInput.value = config.claudeWorkDir;
  }

  // Primary CTA button (Fail-Closed aware)
  const btn = $("btnLaunchPrimary");
  if (btn.dataset.busy === "1") return;

  if (config.manualPaused) {
    btn.dataset.action = "resume";
    btn.textContent = "恢复放行";
    btn.className = "launch-primary-btn is-resume";
    btn.disabled = false;
  } else if (!gate.open && (exitLease.probing || !state)) {
    btn.dataset.action = "probing";
    btn.textContent = "校验中...";
    btn.className = "launch-primary-btn";
    btn.disabled = true;
  } else if (!gate.open) {
    const needsExit = gate.code === "exit_not_selected";
    btn.dataset.action = needsExit ? "select-exit" : "route";
    btn.textContent = needsExit ? "选择出口节点" : "查看路由";
    btn.className = "launch-primary-btn is-guarded";
    btn.disabled = false;
  } else if (selectedLaunchTarget === "cli") {
    btn.dataset.action = "cli";
    btn.textContent = "启动 Claude Code";
    btn.className = "launch-primary-btn";
    btn.disabled = false;
  } else if (selectedLaunchTarget === "browser") {
    btn.dataset.action = "browser";
    btn.textContent = "启动隔离浏览器";
    btn.className = "launch-primary-btn";
    btn.disabled = false;
  } else {
    btn.dataset.action = "desktop";
    btn.textContent = deskInstalled ? "启动 Desktop" : "未安装";
    btn.className = "launch-primary-btn";
    btn.disabled = !deskInstalled;
  }
}

document.querySelectorAll(".nav-tab").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

document.querySelectorAll("[data-jump]").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.jump));
});

/* ==================== Passive Health Snapshot (Tab 2) ==================== */
function renderPassiveHealth(state) {
  const health = state.systemHealth || {};
  const core = state.isolatedCore || {};

  // 1. TUN
  const tunEl = $("healthTunVal");
  const tun = health.tun;
  if (tun?.active || core.tunActive) {
    const bypassed = Boolean(core.ifaceBindActive && core.physicalInterface);
    tunEl.textContent = bypassed
      ? `已绕过 (${core.physicalInterface})`
      : `运行中 (${tun?.iface || "utun"})`;
    tunEl.className = `health-v ${bypassed ? "is-ok" : "is-warn"}`;
    tunEl.title = tun?.reason || core.ifaceBindReason || "";
  } else if (tun?.partial || core.tunPartial) {
    tunEl.textContent = `VPN 兼容 (${tun?.iface || "utun"})`;
    tunEl.className = "health-v is-ok";
    tunEl.title = tun?.reason || "";
  } else if (tun) {
    tunEl.textContent = "未开启";
    tunEl.className = "health-v is-ok";
    tunEl.title = tun.reason || "";
  } else {
    tunEl.textContent = "待检测";
    tunEl.className = "health-v";
  }

  // 2. UDP / STUN
  const udpEl = $("healthUdpVal");
  const udp = health.udpLeaks;
  if (!udp) {
    udpEl.textContent = "待检测";
    udpEl.className = "health-v";
  } else if (udp.stunDetected) {
    udpEl.textContent = "检测到 STUN UDP";
    udpEl.className = "health-v is-fail";
  } else if (udp.udpDetected) {
    udpEl.textContent = "有常规 UDP · 无 STUN";
    udpEl.className = "health-v is-warn";
  } else {
    udpEl.textContent = "无 STUN 泄露";
    udpEl.className = "health-v is-ok";
  }

  // 3. Claude Desktop
  const deskEl = $("healthDesktopVal");
  const desk = health.desktop;
  if (!desk) {
    const inst = state.claudeInstalled?.claudeDesktop;
    deskEl.textContent = inst ? "已安装" : "未安装";
    deskEl.className = "health-v";
  } else if (!desk.installed) {
    deskEl.textContent = "未安装";
    deskEl.className = "health-v is-ok";
  } else if (desk.running) {
    deskEl.textContent = desk.hasSafeStorage ? "运行中 · 已登录" : "运行中";
    deskEl.className = "health-v is-warn";
  } else {
    deskEl.textContent = desk.hasSafeStorage ? "未运行 · 有本机存储" : "已安装 · 未运行";
    deskEl.className = "health-v";
  }

  // 4. Mihomo Kernel
  const kerEl = $("healthKernelVal");
  const ker = health.kernel;
  if (ker?.ready) {
    const srcMap = {
      bundled: "内置",
      "clash-verge": "Clash Verge",
      "clash-verge-alpha": "Clash Verge",
      env: "自定义",
      homebrew: "Homebrew",
      system: "系统"
    };
    const srcLabel = srcMap[ker.source] || ker.source || "就绪";
    const verShort = (ker.version || "").replace(/^Mihomo\s+Meta\s+/i, "").split(/\s+/)[0] || "";
    kerEl.textContent = verShort ? `${verShort} · ${srcLabel}` : `已就绪 · ${srcLabel}`;
    kerEl.className = "health-v is-ok";
    kerEl.title = ker.path || "";
  } else if (core.online) {
    kerEl.textContent = `${core.version || "在线"} · ${core.kernelSource || "独立核心"}`;
    kerEl.className = "health-v is-ok";
  } else {
    kerEl.textContent = ker?.error ? "未就绪" : "待检测";
    kerEl.className = ker && !ker.ready ? "health-v is-fail" : "health-v";
  }
}

/* ==================== 3-Tier Audit Rendering (Tab 2) ==================== */
function normalizeAuditTiers(audit) {
  if (audit?.tiers && (Array.isArray(audit.tiers.actionable) || Array.isArray(audit.tiers.hardened) || Array.isArray(audit.tiers.boundary))) {
    return {
      actionable: audit.tiers.actionable || [],
      hardened: audit.tiers.hardened || [],
      boundary: audit.tiers.boundary || []
    };
  }
  const checks = Array.isArray(audit?.checks) ? audit.checks : [];
  return {
    actionable: checks.filter((c) => c.tier === "actionable" || (!c.tier && (c.status === "fail" || c.status === "warn"))),
    hardened: checks.filter((c) => c.tier === "hardened" || (!c.tier && c.status === "pass")),
    boundary: checks.filter((c) => c.tier === "boundary" || (!c.tier && c.status === "info"))
  };
}

function renderAuditResult(audit, force = false) {
  const container = $("auditTiersContainer");
  const badge = $("auditSummaryBadge");
  const navDot = $("navDiagnoseDot");

  if (!audit || (!Array.isArray(audit.checks) && !audit.tiers)) {
    badge.textContent = "待运行";
    badge.className = "status-pill";
    navDot.classList.add("hidden");
    return;
  }

  const key = `${audit.checkedAt || ""}|${audit.failedCount}|${audit.warnCount}|${audit.latencyMs}`;
  if (!force && key === lastAuditKey) return;
  lastAuditKey = key;

  const tiers = normalizeAuditTiers(audit);
  const failCount = Number(audit.failedCount || 0);
  const warnCount = Number(audit.warnCount || 0);
  const latency = audit.latencyMs ? ` · ${audit.latencyMs}ms` : "";

  if (failCount > 0) {
    badge.textContent = `${failCount} 项异常${warnCount ? ` · ${warnCount} 提醒` : ""}${latency}`;
    badge.className = "status-pill fail";
    navDot.classList.remove("hidden", "is-warn");
  } else if (tiers.actionable.length > 0) {
    badge.textContent = `${tiers.actionable.length} 项需处理${latency}`;
    badge.className = "status-pill warn";
    navDot.classList.remove("hidden");
    navDot.classList.add("is-warn");
  } else {
    badge.textContent = `全部通过${latency}`;
    badge.className = "status-pill ok";
    navDot.classList.add("hidden");
  }

  const markChar = (st) => (st === "pass" ? "✓" : st === "fail" ? "✗" : st === "warn" ? "!" : "i");
  const renderRow = (c) => {
    const st = ["pass", "warn", "fail", "info"].includes(c.status) ? c.status : "info";
    const actionBtn = c.action?.kind
      ? `<button type="button" class="btn-subtle btn-xs" data-audit-action="${escapeHtml(c.action.kind)}">${escapeHtml(c.action.kind === "lock-webrtc" ? "前往浏览器设置" : c.action.label || "一键修复")}</button>`
      : "";
    return `
      <li class="tier-row">
        <div class="tier-row-main">
          <span class="audit-mark ${st}">${markChar(st)}</span>
          <div class="tier-row-text">
            <span class="tier-row-name">${escapeHtml(c.name)}</span>
            <span class="tier-row-detail">${escapeHtml(c.detail)}</span>
          </div>
        </div>
        ${actionBtn}
      </li>
    `;
  };

  const parts = [];

  if (tiers.actionable.length > 0) {
    const warnOnly = tiers.actionable.every((c) => c.status !== "fail");
    parts.push(`
      <div class="tier-box tier-actionable ${warnOnly ? "is-warn-only" : ""}">
        <div class="tier-head">
          <span>需处理（${tiers.actionable.length}）</span>
          <span>支持一键修复</span>
        </div>
        <ul class="tier-list">${tiers.actionable.map(renderRow).join("")}</ul>
      </div>
    `);
  }

  if (tiers.hardened.length > 0) {
    parts.push(`
      <div class="tier-box tier-hardened">
        <div class="tier-head">
          <span>已加固（${tiers.hardened.length}）</span>
          <span>实测通过</span>
        </div>
        <ul class="tier-list">${tiers.hardened.map(renderRow).join("")}</ul>
      </div>
    `);
  }

  if (tiers.boundary.length > 0) {
    parts.push(`
      <div class="tier-box tier-boundary">
        <div class="tier-head">
          <span>能力边界（${tiers.boundary.length}）</span>
          <span>透明告知</span>
        </div>
        <ul class="tier-list">${tiers.boundary.map(renderRow).join("")}</ul>
      </div>
    `);
  }

  container.innerHTML = parts.length
    ? parts.join("")
    : `<div class="empty-compact">体检未返回检查项。</div>`;

  container.querySelectorAll("[data-audit-action]").forEach((btn) => {
    btn.addEventListener("click", () => runAuditFixAction(btn.dataset.auditAction, btn));
  });
}

async function runAuditFixAction(kind, btn) {
  if (kind === "lock-webrtc") {
    switchTab("rules");
    const target = $("btnEnableEdgeLock");
    target.scrollIntoView?.({ block: "center" });
    target.focus();
    return;
  }
  showInlineFeedback("auditActionFeedback", "info", "正在执行修复操作...");
  await withBusyButton(btn, "处理中...", async () => {
    let res = { ok: false, error: `未知操作：${kind}` };
    if (kind === "sync-core") {
      res = await apiPost("/api/core/sync");
    } else if (kind === "reanchor") {
      res = await apiPost("/api/exit/reanchor");
    } else if (kind === "install-kernel") {
      res = await apiPost("/api/core/kernel/install");
    }

    if (res.ok) {
      const okMsgMap = {
        "sync-core": res.status === "paused_pending"
          ? "快照已保存（当前处于手动暂停状态，恢复后将验证出口）。"
          : "已验证出口并同步节点快照。",
        reanchor: `已重新锚定出口：${res.ip || "-"} (${res.country || "-"})`,
        "install-kernel": "已安装内置 Mihomo 内核。"
      };
      const msg = okMsgMap[kind] || "修复完成。";
      showInlineFeedback("auditActionFeedback", "ok", msg);
      showToast(msg, "ok");
      await fetchState();
      const freshAudit = await apiPost("/api/test/audit");
      if (freshAudit && (Array.isArray(freshAudit.checks) || freshAudit.tiers)) {
        renderAuditResult(freshAudit, true);
      }
    } else {
      const err = res.error || "执行失败";
      showInlineFeedback("auditActionFeedback", "error", err);
      showToast(err, "error");
    }
  });
}

/* ==================== 403 Connectivity Diagnose (Tab 2) ==================== */
function renderDiagnoseResult(diag, force = false) {
  const container = $("diagnoseResultContainer");
  const badge = $("diagnoseMetaBadge");

  if (!diag || !Array.isArray(diag.layers)) {
    badge.textContent = "待诊断";
    badge.className = "status-pill";
    return;
  }

  const key = `${diag.checkedAt || ""}|${diag.blocker || ""}|${diag.latencyMs || ""}`;
  if (!force && key === lastDiagnoseKey) return;
  lastDiagnoseKey = key;

  const blockerLayer = diag.layers.find((l) => l.id === diag.blocker);
  const headlineCls = !diag.blocker
    ? "is-ok"
    : blockerLayer?.status === "fail"
      ? "is-fail"
      : "is-warn";

  const metaParts = [];
  if (diag.exitIp?.ip) metaParts.push(diag.exitIp.ip);
  if (diag.latencyMs) metaParts.push(`${diag.latencyMs}ms`);
  else if (diag.checkedAt) metaParts.push(formatTime(diag.checkedAt));
  badge.textContent = metaParts.join(" · ") || "已完成";
  badge.className = `status-pill ${!diag.blocker ? "ok" : blockerLayer?.status === "fail" ? "fail" : "warn"}`;

  // UA Control Experiment Strip
  const uv = diag.uaVerdict || {};
  const bStatus = uv.browserStatus ?? uv.browser;
  const cStatus = uv.cliStatus ?? uv.cli;
  const bLabel = bStatus != null ? `${bStatus}${uv.browserChallenged ? " 挑战" : ""}` : "未测";
  const cLabel = cStatus != null ? `${cStatus}${uv.cliChallenged ? " 挑战" : ""}` : "未测";
  const bPillCls = uv.browserChallenged ? "warn" : bStatus && bStatus < 400 ? "ok" : "";
  const cPillCls = uv.cliChallenged ? "warn" : cStatus && cStatus < 400 ? "ok" : "";

  const uaStripHtml = `
    <div class="ua-strip ${uv.uaDecidesResult ? "is-ua-blocker" : ""}">
      <div class="ua-compare">
        <strong>UA 对照实验</strong>
        <span class="ua-box">
          <span>浏览器 UA</span>
          <span class="status-pill ${bPillCls}">${escapeHtml(bLabel)}</span>
        </span>
        <span class="ua-vs">vs</span>
        <span class="ua-box">
          <span>CLI UA</span>
          <span class="status-pill ${cPillCls}">${escapeHtml(cLabel)}</span>
        </span>
      </div>
      <div class="ua-verdict-text">${escapeHtml(uv.summary || "已完成 UA 对照检测")}</div>
    </div>
  `;

  const layerStatusText = (st) => {
    if (st === "ok") return { label: "正常", cls: "ok" };
    if (st === "warn") return { label: "提醒", cls: "warn" };
    if (st === "fail") return { label: "阻断", cls: "fail" };
    return { label: "未知", cls: "" };
  };

  const layersHtml = `
    <div class="diag-layers-grid">
      ${diag.layers.map((l) => {
        const meta = layerStatusText(l.status);
        const cardCls = l.status === "fail" ? "is-fail" : l.status === "warn" ? "is-warn" : l.status === "ok" ? "is-ok" : "";
        return `
          <div class="diag-layer-card ${cardCls}">
            <div class="diag-layer-top">
              <span class="diag-layer-label">${escapeHtml(l.label || l.id)}</span>
              <span class="status-pill ${meta.cls}">${meta.label}</span>
            </div>
            <div class="diag-layer-detail">${escapeHtml(l.detail || "-")}</div>
            ${l.note ? `<div class="diag-layer-note">${escapeHtml(l.note)}</div>` : ""}
          </div>
        `;
      }).join("")}
    </div>
  `;

  const unverified = Array.isArray(diag.unverified) ? diag.unverified : [];
  const boundaryHtml = unverified.length
    ? `
      <details class="boundary-details">
        <summary>诊断边界说明（未实测项 · ${unverified.length} 条）</summary>
        <ul>${unverified.map((u) => `<li>${escapeHtml(u)}</li>`).join("")}</ul>
      </details>
    `
    : "";

  container.innerHTML = `
    <div class="diag-headline ${headlineCls}">
      <span>${escapeHtml(diag.headline || "诊断完成")}</span>
      ${diag.blocker ? `<span class="status-pill ${blockerLayer?.status === "fail" ? "fail" : "warn"}">归因：${escapeHtml(blockerLayer?.label || diag.blocker)}</span>` : `<span class="status-pill ok">四层畅通</span>`}
    </div>
    ${uaStripHtml}
    ${layersHtml}
    ${boundaryHtml}
  `;
}

/* ==================== Proxy Sources & Node Selector (Tab 5) ==================== */
function getActiveSourceNodes(selectedAppId) {
  const sources = proxySourcesCache?.sources || [];
  if (!sources.length) return [];
  if (selectedAppId && selectedAppId !== "auto") {
    const found = sources.find((s) => s.appId === selectedAppId);
    return found?.nodes || [];
  }
  const activeId = appState?.isolatedCore?.sourceApp;
  if (activeId) {
    const matched = sources.find((s) => s.appId === activeId);
    if (matched?.nodes?.length) return matched.nodes;
  }
  return sources[0]?.nodes || [];
}

function updateSelectedNodeKindBadge(nodeName, nodes) {
  const badge = $("selectedNodeKindBadge");
  if (!badge) return;
  const hit = (nodes || []).find((n) => n.name === nodeName);
  const info = NODE_KIND_LABEL[hit?.kind] || { text: hit ? "节点" : nodeName ? "自定义" : "未选择", cls: "chip-neutral" };
  badge.textContent = info.text;
  badge.className = `chip ${info.cls}`;
}

function populateProxySourceControls(force = false) {
  const appSelect = $("cfgProxySourceApp");
  const nodeSelect = $("cfgResidentialNodeSelect");
  const countChip = $("sourceCountChip");
  const customInput = $("cfgResidentialNodeCustom");
  const customBtn = $("btnApplyCustomNode");
  if (!appSelect || !nodeSelect) return;

  const sources = proxySourcesCache?.sources || [];
  const cfg = appState?.config || {};
  const isolated = cfg.useIsolatedCore !== false;
  const currentApp = isolated ? pendingProxySource || cfg.proxySourceApp || "auto" : "clash-verge";
  const currentNode = pendingProxySource ? "" : cfg.residentialNodeName || "";
  const imported = Object.hasOwn(SETUP_CUSTOM_SOURCES, currentApp);
  appSelect.disabled = proxySelectionBusy || !isolated;
  nodeSelect.disabled = proxySelectionBusy || imported;
  customBtn.disabled = proxySelectionBusy || imported;

  countChip.textContent = sources.length ? `已发现 ${sources.length} 个客户端` : "未检测到配置";
  countChip.className = `chip ${sources.length ? "chip-ok" : "chip-warn"}`;

  // Populate App Source dropdown (skip while focused)
  if (force || document.activeElement !== appSelect) {
    const opts = [
      { value: "auto", label: sources.length ? `自动识别 (${sources[0].appName})` : "自动识别 (auto)" }
    ];
    for (const s of sources) {
      opts.push({
        value: s.appId,
        label: `${s.appName} (${s.nodeCount} 节点)`
      });
    }
    if (!isolated) {
      opts.splice(0, opts.length, { value: "clash-verge", label: "Clash Verge（兼容模式）" });
    } else if (currentApp !== "auto" && !opts.some((o) => o.value === currentApp)) {
      opts.push({ value: currentApp, label: SETUP_CUSTOM_SOURCES[currentApp] ? `${SETUP_CUSTOM_SOURCES[currentApp]}（已导入）` : currentApp });
    }
    appSelect.innerHTML = opts
      .map((o) => `<option value="${escapeHtml(o.value)}">${escapeHtml(o.label)}</option>`)
      .join("");
    appSelect.value = currentApp;
  }

  // Populate Residential Node dropdown
  if (force || (document.activeElement !== nodeSelect && document.activeElement !== customInput)) {
    const rawNodes = getActiveSourceNodes(currentApp);
    const kindOrder = { residential: 0, chained: 1, other: 2, datacenter: 3 };
    const sorted = rawNodes.slice().sort((a, b) => {
      const ka = kindOrder[a.kind] ?? 9;
      const kb = kindOrder[b.kind] ?? 9;
      if (ka !== kb) return ka - kb;
      return String(a.name).localeCompare(String(b.name));
    });

    const placeholder = currentNode ? "清除已选出口" : "请选择出口节点";
    const nodeOpts = [`<option value="" ${currentNode ? "" : "disabled"}>${escapeHtml(placeholder)}</option>`];
    const hasCurrent = sorted.some((n) => n.name === currentNode);
    if (currentNode && !hasCurrent) {
      nodeOpts.push(`<option value="${escapeHtml(currentNode)}">[当前] ${escapeHtml(currentNode)}</option>`);
    }
    for (const n of sorted) {
      const kLabel = NODE_KIND_LABEL[n.kind]?.text || "节点";
      const suffix = n.serverMasked ? ` · ${n.serverMasked}` : "";
      nodeOpts.push(`<option value="${escapeHtml(n.name)}">[${kLabel}] ${escapeHtml(n.name)}${escapeHtml(suffix)}</option>`);
    }
    nodeOpts.push(`<option value="__custom__">手动输入节点名...</option>`);

    nodeSelect.innerHTML = nodeOpts.join("");
    nodeSelect.value = currentNode;
    customInput.classList.add("hidden");
    customBtn.classList.add("hidden");
    updateSelectedNodeKindBadge(currentNode, sorted);
  }
}

async function loadProxySources(silent = true) {
  const res = await apiGet("/api/proxy/sources");
  if (res && res.ok) {
    proxySourcesCache = res;
    populateProxySourceControls();
    if (!silent) {
      showToast(`已扫描到 ${res.sources?.length || 0} 个代理客户端`, "ok");
    }
  } else if (!silent) {
    showToast(res?.error || "扫描代理来源失败", "error");
  }
}

/* ==================== Segmented Control Helpers ==================== */
function setSegmentedValue(containerId, value) {
  const el = $(containerId);
  if (!el) return;
  el.querySelectorAll(".seg-btn").forEach((btn) => {
    const active = btn.dataset.value === value;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-checked", active ? "true" : "false");
  });
}

/* ==================== Logs Rendering (Tab 4) ==================== */
function renderLogs(events) {
  const listEl = $("logList");
  const filtered = (events || []).filter((ev) => {
    if (activeFilter === "blocked" && ev.action !== "blocked") return false;
    if (activeFilter === "allowed" && ev.action !== "allowed") return false;
    if (activeFilter === "webrtc" && ev.category !== "webrtc" && ev.category !== "quic") return false;
    if (activeFilter === "browser" && ev.clientId !== "browser") return false;
    if (activeFilter === "claude-code" && ev.clientId !== "claude-code" && ev.clientId !== "gateway") return false;
    if (activeFilter === "claude-desktop" && ev.clientId !== "claude-desktop") return false;
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const hay = `${ev.client || ""} ${ev.target || ""} ${ev.reason || ""} ${ev.protocol || ""} ${ev.rule || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    listEl.innerHTML = `<div class="empty-compact">当前筛选条件下暂无日志记录</div>`;
    return;
  }

  listEl.innerHTML = filtered.map((ev) => `
    <div class="log-row ${ev.action === "blocked" ? "is-blocked" : ""}">
      <div class="log-top">
        <div class="log-tags">
          <span class="badge ${ev.action === "blocked" ? "badge-blocked" : "badge-allowed"}">
            ${ev.action === "blocked" ? "已阻止" : "家宽放行"}
          </span>
          <span class="badge badge-neutral">${escapeHtml(ev.client || "系统")}</span>
          <span class="badge badge-neutral">${escapeHtml(ev.protocol || "-")}</span>
          <span class="log-target">${escapeHtml(ev.target || "-")}</span>
        </div>
        <span class="log-time">${formatTime(ev.timestamp)}</span>
      </div>
      <div class="log-reason">${escapeHtml(ev.reason)}</div>
      <div class="log-meta">
        <span>路径 ${escapeHtml(ev.attemptedRoute || "-")} → ${escapeHtml(ev.actualRoute || "-")} · ${escapeHtml(ev.rule || "-")}</span>
        ${ev.action === "blocked" && ev.hostOnly ? `<button type="button" class="btn-subtle btn-xs" data-allow-host="${escapeHtml(ev.hostOnly)}">加白名单</button>` : ""}
      </div>
    </div>
  `).join("");

  listEl.querySelectorAll("[data-allow-host]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const host = btn.dataset.allowHost;
      const res = await apiPost("/api/domains", { domain: host });
      if (res.ok) {
        showToast(`已将 ${host} 加入家宽白名单`, "ok");
        await fetchState();
      } else {
        showToast(res.error || "添加失败", "error");
      }
    });
  });
}

/* ==================== Main State Renderer ==================== */
let lastStateStart = null;
let lastStateRevision = 0;

function renderState(state) {
  if (!state) return;
  const started = state.stats?.startedAt ?? null;
  if (Number.isFinite(state.revision)) {
    if (started === lastStateStart && state.revision <= lastStateRevision) return;
    lastStateStart = started;
    lastStateRevision = state.revision;
  }
  if (appState) {
    state = {
      ...state,
      browserPolicy: state.browserPolicy ?? appState.browserPolicy,
      browserManaged: state.browserManaged ?? appState.browserManaged
    };
  }
  appState = state;
  const config = state.config || {};
  const gate = state.gate || {};
  const core = state.isolatedCore || {};
  const exitLease = state.exitLease || {};
  const clashMeta = state.clashMeta || {};
  const runtime = state.runtime || {};
  const stats = state.stats || {};
  const events = state.events || [];
  const browserPolicy = state.browserPolicy || null;
  const claudeInstalled = state.claudeInstalled || {};
  const health = state.systemHealth || {};

  const configStatus = state.configStatus;
  const showConfigStatus = configStatus && configStatus.code !== "ready";
  const configNotice = $("configStatusNotice");
  configNotice.className = showConfigStatus
    ? `inline-feedback mb-12 ${configStatus.code === "setup_required" ? "is-info" : "is-error"}`
    : "inline-feedback hidden mb-12";
  configNotice.textContent = showConfigStatus ? configStatus.reason : "";
  onSetupState(state);
  if (config.useIsolatedCore === false) pendingProxySource = null;

  // Brand tooltip
  $("brandMark").title = `ClaudeGuard v${state.version || "2.1"}`;

  // Topbar: Mask & Emergency Pause
  $("btnMaskToggle").classList.toggle("active", Boolean(config.maskSensitive));
  $("maskLabel").textContent = config.maskSensitive ? "已打码" : "打码";

  const pauseBtn = $("btnEmergencyPause");
  pauseBtn.classList.toggle("btn-danger-active", Boolean(config.manualPaused));
  $("pauseDot").className = `dot ${config.manualPaused ? "dot-red" : gate.open ? "dot-green" : "dot-amber"}`;
  $("pauseLabel").textContent = config.manualPaused ? "已熔断 · 恢复" : "紧急暂停";

  // Subheader
  $("coreModeChip").textContent = config.useIsolatedCore
    ? (core.physicalInterface
        ? `${core.physicalInterface}${core.tunActive && core.ifaceBindActive ? " · 绕过 TUN" : ""}`
        : "独立核心")
    : "Clash 兼容";
  $("modeBadge").textContent = config.strictMode ? "严格白名单" : "兼容模式";

  const liveDot = $("liveStatusDot");
  const liveText = $("liveStatusText");
  const gatePill = $("gatePill");

  if (configStatus && configStatus.code.startsWith("config_")) {
    liveDot.className = "dot dot-red";
    liveText.textContent = configStatus.reason;
    gatePill.textContent = "已阻断";
    gatePill.className = "gate-pill gate-closed";
  } else if (config.manualPaused) {
    liveDot.className = "dot dot-red";
    liveText.textContent = "已紧急暂停外网，所有活跃隧道已切断";
    gatePill.textContent = "已熔断";
    gatePill.className = "gate-pill gate-closed";
  } else if (gate.open) {
    liveDot.className = "dot dot-green";
    const ip = exitLease.obs?.ip || "-";
    const country = exitLease.obs?.country || "-";
    const tz = exitLease.obs?.timezone ? ` · ${exitLease.obs.timezone}` : "";
    liveText.textContent = `${ip} (${country}${tz}) · 租约 ${exitLease.leaseRemainingSec ?? 0}s`;
    gatePill.textContent = "已放行";
    gatePill.className = "gate-pill gate-open";
  } else if (exitLease.probing) {
    liveDot.className = "dot dot-amber";
    liveText.textContent = "正在执行出口 IP 与非大陆校验...";
    gatePill.textContent = "校验中";
    gatePill.className = "gate-pill gate-pending";
  } else {
    liveDot.className = "dot dot-red";
    const shortReason = String(gate.reason || "等待验证").split("：")[0];
    liveText.textContent = `Fail-Closed 阻断 · ${shortReason}`;
    gatePill.textContent = "已阻断";
    gatePill.className = "gate-pill gate-closed";
  }
  liveText.title = gate.reason || exitLease.verdict?.reason || liveText.textContent;

  // Conditional Notice Banners
  const hasDrift = Boolean(runtime.rulesDriftWarning);
  $("driftBanner").classList.toggle("hidden", !hasDrift);
  if (hasDrift) $("driftBannerText").textContent = runtime.rulesDriftWarning;
  $("pendingBanner").classList.toggle("hidden", !clashMeta.scriptPendingApply);

  // ========== TAB 1: Launchpad ==========
  renderLaunchpad(state);

  // ========== TAB 2: Route Topology ==========
  const gwPort = state.gatewayPort ?? "-";
  const corePort = state.corePort ?? "-";
  $("gatewayAddr").textContent = `127.0.0.1:${gwPort}`;
  $("btnToggleStrictCenter").textContent = `${config.strictMode ? "严格白名单" : "兼容模式"} ›`;

  // Hero chips
  const heroCoreChip = $("heroCoreChip");
  if (config.useIsolatedCore) {
    heroCoreChip.textContent = core.online
      ? `独立核心 ${core.version ? core.version.split(/\s+/)[0] : "在线"}`
      : "独立核心离线";
    heroCoreChip.className = `chip chip-mono ${core.online ? "chip-ok" : "chip-fail"}`;
  } else {
    heroCoreChip.textContent = "Clash 兼容模式";
    heroCoreChip.className = "chip chip-neutral";
  }

  const heroTunChip = $("heroTunChip");
  if (core.tunActive) {
    heroTunChip.classList.remove("hidden");
    heroTunChip.textContent = core.ifaceBindActive ? "TUN 已绕过" : "TUN 活跃";
    heroTunChip.className = `chip ${core.ifaceBindActive ? "chip-ok" : "chip-warn"}`;
  } else if (core.tunPartial) {
    heroTunChip.classList.remove("hidden");
    heroTunChip.textContent = "VPN 兼容";
    heroTunChip.className = "chip chip-info";
  } else {
    heroTunChip.classList.add("hidden");
  }

  // Node 1: Clients
  const activeClients = runtime.activeClients?.length
    ? runtime.activeClients.slice(0, 3).join(" · ")
    : "隔离浏览器 · CLI · Desktop";
  $("clientSubText").textContent = activeClients;
  $("clientSubText").title = activeClients;
  $("clientTunnelChip").textContent = `${state.activeTunnelsCount ?? 0} 活跃隧道`;

  // Node 3: Exit
  const healthy = Boolean(gate.open);
  $("exitDot").className = `dot ${healthy ? "dot-green" : exitLease.probing ? "dot-amber" : "dot-red"}`;
  $("exitEndDot").style.background = healthy
    ? "var(--green-bright)"
    : exitLease.probing
      ? "var(--amber-bright)"
      : "var(--red-bright)";

  const serverMask = config.useIsolatedCore
    ? core.residentialServerMasked || clashMeta.residentialServerMasked || ""
    : clashMeta.residentialServerMasked || "";
  const nodeName = config.residentialNodeName || (config.useIsolatedCore ? core.residentialNodeName : "");
  const nodeNameDisplay = nodeName ? `${nodeName}${serverMask ? ` (${serverMask})` : ""}` : "请选择出口节点";
  $("exitNodeName").textContent = nodeNameDisplay;
  $("exitNodeName").title = nodeNameDisplay;
  $("exitProtoChip").textContent = config.useIsolatedCore ? `:${corePort}` : "Clash";

  const physChip = $("physIfaceChip");
  if (config.useIsolatedCore) {
    if (core.ifaceBindActive && core.physicalInterface) {
      physChip.textContent = `${core.physicalInterface}${core.tunActive ? " · 绕过TUN" : ""}`;
      physChip.className = "mini-chip chip-ok";
    } else if (core.physicalInterface) {
      physChip.textContent = `${core.physicalInterface} · 未绑`;
      physChip.className = "mini-chip";
    } else {
      physChip.textContent = "默认路由";
      physChip.className = "mini-chip";
    }
    physChip.title = core.ifaceBindReason || core.hardwarePort || "";
  } else {
    physChip.textContent = "跟随 Clash";
    physChip.className = "mini-chip";
  }

  const singleProxy = config.useIsolatedCore && core.relayRequired === false;
  const relayName = config.useIsolatedCore ? core.relayGroupNow : runtime.dialerProxyNow;
  $("dialerGroupChip").textContent = singleProxy ? "普通代理 · 无中转" : `中转 ${relayName || "-"}`;
  $("dialerGroupChip").title = singleProxy ? "" : relayName || "";

  const obs = exitLease.obs;
  const anchorEl = $("exitAnchorText");
  if (obs?.ip) {
    const tzPart = obs.timezone ? ` · ${obs.timezone}` : "";
    const modeTag = config.exitPolicy?.mode === "static"
      ? (config.exitPolicy.expectedIp === obs.ip ? "锚定" : "漂移")
      : "动态";
    anchorEl.textContent = `${modeTag} · ${obs.ip} (${obs.country || "-"}${tzPart})`;
  } else if (config.exitPolicy?.expectedIp) {
    anchorEl.textContent = `锚点 ${config.exitPolicy.expectedIp} (${config.exitPolicy.expectedCountry || "-"}) · 待复检`;
  } else {
    anchorEl.textContent = exitLease.error || "出口待检测";
  }
  anchorEl.title = anchorEl.textContent;

  // KPI Row (4 tiles)
  const leaseEl = $("statLease");
  if (gate.open) {
    leaseEl.textContent = `${exitLease.leaseRemainingSec ?? 0}s`;
    leaseEl.className = "kpi-value kpi-ok";
  } else if (exitLease.probing) {
    leaseEl.textContent = "检测中";
    leaseEl.className = "kpi-value kpi-warn";
  } else {
    leaseEl.textContent = "关闭";
    leaseEl.className = "kpi-value kpi-danger";
  }
  $("statAllowed").textContent = stats.allowedResidential ?? 0;
  $("statBlocked").textContent = stats.blockedBypass ?? 0;
  $("statBlocked").className = `kpi-value ${(stats.blockedBypass || 0) > 0 ? "kpi-danger" : ""}`;
  $("statTunnels").textContent = state.activeTunnelsCount ?? 0;

  // Recent 4 events
  const traceList = $("latestTraceList");
  const recent = events.slice(0, 4);
  if (recent.length === 0) {
    traceList.innerHTML = `<li class="trace-empty">暂无最近动态</li>`;
  } else {
    traceList.innerHTML = recent.map((ev) => `
      <li class="trace-item">
        <span class="dot ${ev.action === "blocked" ? "dot-red" : "dot-green"}"></span>
        <span class="badge ${ev.action === "blocked" ? "badge-blocked" : "badge-allowed"}">${ev.action === "blocked" ? "拦截" : "放行"}</span>
        <span class="trace-msg" title="${escapeHtml(ev.reason)}">${escapeHtml(ev.reason)}</span>
        <span class="trace-time">${formatTime(ev.timestamp)}</span>
      </li>
    `).join("");
  }

  // ========== TAB 2: Diagnose ==========
  renderPassiveHealth(state);
  if (exitLease.lastAudit) {
    renderAuditResult(exitLease.lastAudit);
  }
  if (exitLease.lastDiagnose) {
    renderDiagnoseResult(exitLease.lastDiagnose);
  }

  // ========== TAB 3: Rules ==========
  const chainDomains = config.chainDomains || [];
  const devToolDomains = config.devToolDomains || [];
  $("whitelistCountBadge").textContent = `${chainDomains.length} 域名`;
  $("devToolCountBadge").textContent = `${devToolDomains.length} 域名`;
  $("cfgAllowDevToolsRules").checked = Boolean(config.allowDevToolDomains);

  const chipsEl = $("domainChips");
  const domainsKey = JSON.stringify(chainDomains);
  if (domainsKey !== lastChainDomainsKey) {
    lastChainDomainsKey = domainsKey;
    chipsEl.innerHTML = chainDomains.map((d) => `
      <span class="domain-chip">
        <span>${escapeHtml(d)}</span>
        <button type="button" title="移除" data-remove-domain="${escapeHtml(d)}">&times;</button>
      </span>
    `).join("");
    chipsEl.querySelectorAll("[data-remove-domain]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const dom = btn.dataset.removeDomain;
        const res = await apiPost("/api/domains", { domain: dom, remove: true });
        if (res.ok) {
          showToast(`已移除 ${dom}`, "ok");
          await fetchState();
        } else {
          showToast(res.error || "移除失败", "error");
        }
      });
    });
  }

  const devChipsEl = $("devToolDomainChips");
  devChipsEl.classList.toggle("is-dimmed", !config.allowDevToolDomains);
  devChipsEl.innerHTML = devToolDomains.map((d) => `
    <span class="domain-chip"><span>${escapeHtml(d)}</span></span>
  `).join("");

  $("btnSaveScript").disabled = !clashMeta.scriptJsExists;
  $("btnSaveScript").title = clashMeta.scriptJsExists ? "" : "未找到 Clash Verge 的 Script.js";
  $("btnResetEdgeLock").disabled = !state.browserManaged?.edge;
  $("btnResetChromeLock").disabled = !state.browserManaged?.chrome;
  const gf = clashMeta.guardFlags || {};
  $("flagBlockWebRtc").checked = Boolean(gf.blockWebRtcUdp);
  $("flagBlockQuic").checked = Boolean(gf.blockClaudeQuic);
  $("flagForceDesktop").checked = Boolean(gf.forceClaudeDesktopChain);
  $("flagPrependDirect").checked = Boolean(gf.prependDirectProcess);

  if (browserPolicy) {
    const edgeLocked = browserPolicy.edge === "disable_non_proxied_udp";
    const chromeLocked = browserPolicy.chrome === "disable_non_proxied_udp";
    $("edgePolicyPill").textContent = edgeLocked ? "Edge 已锁定" : "Edge 默认";
    $("edgePolicyPill").className = `status-pill ${edgeLocked ? "ok" : ""}`;
    $("chromePolicyPill").textContent = chromeLocked ? "Chrome 已锁定" : "Chrome 默认";
    $("chromePolicyPill").className = `status-pill ${chromeLocked ? "ok" : ""}`;
  }

  // ========== TAB 4: Logs ==========
  renderLogs(events);

  // ========== TAB 5: Settings ==========
  $("cfgUseIsolatedCore").checked = Boolean(config.useIsolatedCore);
  const importedSource = ["yaml", "manual", "local"].includes(config.proxySourceApp);
  $("btnSyncCoreSettings").disabled = !config.useIsolatedCore || importedSource;
  $("btnSyncCoreSettings").title = importedSource ? "导入的节点不会自动同步，请使用出口向导重新导入" : "";

  const coreChip = $("coreRuntimeChip");
  if (core.online) {
    const topology = core.relayRequired === false ? "普通代理" : `${core.relayCount ?? 0} 中转`;
    coreChip.textContent = `在线 · ${topology} · ${formatTime(core.snapshotImportedAt) || "已就绪"}`;
    coreChip.className = "status-pill ok";
  } else if (core.lockHeldByOther) {
    coreChip.textContent = "实例锁被占用";
    coreChip.className = "status-pill warn";
  } else {
    coreChip.textContent = core.error ? "异常" : "未启动";
    coreChip.className = "status-pill fail";
    coreChip.title = core.error || "";
  }

  // Kernel chip & button
  const ker = health.kernel || proxySourcesCache?.kernel;
  const kChip = $("kernelStatusChip");
  const kBtn = $("btnInstallKernel");
  if (ker?.ready) {
    const srcMap = {
      bundled: "内置",
      "clash-verge": "Clash Verge",
      "clash-verge-alpha": "Clash Verge",
      env: "环境变量",
      homebrew: "Homebrew",
      system: "系统"
    };
    const ver = (ker.version || "").replace(/^Mihomo\s+Meta\s+/i, "").split(/\s+/)[0] || "";
    kChip.textContent = `${ver ? ver + " · " : ""}${srcMap[ker.source] || ker.source || "就绪"}`;
    kChip.className = "status-pill ok";
    kChip.title = ker.path || "";
    if (!kBtn.disabled) {
      kBtn.textContent = ker.source === "bundled" ? "重装内置内核" : "下载内置内核";
    }
  } else if (core.online) {
    kChip.textContent = `${core.version || "已就绪"} · ${core.kernelSource || "独立"}`;
    kChip.className = "status-pill ok";
  } else {
    kChip.textContent = "未就绪";
    kChip.className = "status-pill fail";
    if (!kBtn.disabled) kBtn.textContent = "下载内置内核";
  }

  // Proxy sources dropdowns
  populateProxySourceControls();

  // Physical NIC bind segmented control
  setSegmentedValue("segBindIface", config.bindPhysicalIfaceMode || "auto");
  const nicChip = $("nicBindStatusChip");
  if (core.ifaceBindActive && core.physicalInterface) {
    nicChip.textContent = `${core.physicalInterface}${core.tunActive ? " · 绕过 TUN" : " · 已绑定"}`;
    nicChip.className = "chip chip-mono chip-ok";
  } else if (core.tunPartial) {
    nicChip.textContent = "VPN 兼容 · 不绑口";
    nicChip.className = "chip chip-info";
  } else if (config.bindPhysicalIfaceMode === "off") {
    nicChip.textContent = "已关闭";
    nicChip.className = "chip chip-neutral";
  } else {
    nicChip.textContent = core.physicalInterface || "默认路由";
    nicChip.className = "chip chip-mono";
  }
  nicChip.title = core.ifaceBindReason || "";

  // Exit anchoring
  setSegmentedValue("segExitMode", config.exitPolicy?.mode || "static");
  const expIp = config.exitPolicy?.expectedIp;
  const expCountry = config.exitPolicy?.expectedCountry;
  const anchorChip = $("anchorValueChip");
  if (expIp) {
    anchorChip.textContent = `${expIp} · ${expCountry || "-"}`;
    anchorChip.className = `chip chip-mono ${gate.open ? "chip-ok" : "chip-warn"}`;
  } else {
    anchorChip.textContent = "未绑定";
    anchorChip.className = "chip chip-warn";
  }
  const cnCount = exitLease.mainlandDb?.rangesCount || 0;
  $("cnCidrChip").textContent = cnCount ? `${cnCount.toLocaleString()} 条 CN 网段` : "CN 网段硬拦截";

  // Hardening switches
  $("cfgStrictMode").checked = Boolean(config.strictMode);
  $("cfgHardenCliEnv").checked = config.hardenCliEnv !== false;
  $("cfgDisableTelemetry").checked = config.disableNonEssentialTraffic !== false;
  $("cfgRelayUpdateDownloads").checked = config.relayUpdateDownloads !== false;
  $("cfgAllowLocalMcp").checked = Boolean(config.allowLocalMcp);
  $("cfgAutoKill").checked = Boolean(config.autoKillBypass);
  $("cfgMaskSensitive").checked = Boolean(config.maskSensitive);

  if (state.cliLaunchCommand) {
    $("claudeCodeCmd").textContent = state.cliLaunchCommand;
  }
}

async function fetchState() {
  const data = await apiGet("/api/state");
  if (data && data.config) {
    renderState(data);
  }
  return data;
}

/* ==================== Event Bindings ==================== */
$("btnRefresh").addEventListener("click", async () => {
  const btn = $("btnRefresh");
  btn.classList.add("is-spinning");
  try {
    await fetchState();
    if (activeTab === "settings") await loadProxySources(true);
    showToast("状态已刷新");
  } finally {
    setTimeout(() => btn.classList.remove("is-spinning"), 350);
  }
});

$("btnEmergencyPause").addEventListener("click", async () => {
  if (!appState) return;
  const nextPaused = !appState.config.manualPaused;
  const res = await apiPost("/api/pause", { paused: nextPaused });
  if (res.ok) {
    showToast(nextPaused ? "已触发紧急熔断" : "已恢复外网校验", nextPaused ? "error" : "ok");
  } else {
    showToast(res.error || "暂停状态未保存", "error");
  }
  await fetchState();
});

$("btnMaskToggle").addEventListener("click", async () => {
  if (!appState) return;
  const res = await apiPost("/api/config", { maskSensitive: !appState.config.maskSensitive });
  if (!res.ok) showToast(res.error || "配置保存失败", "error");
  await fetchState();
});

$("btnToggleStrictCenter").addEventListener("click", async () => {
  if (!appState) return;
  const next = !appState.config.strictMode;
  const res = await apiPost("/api/config", { strictMode: next });
  if (res.ok) showToast(next ? "已切换至严格白名单模式" : "已切换至兼容模式");
  else showToast(res.error || "配置保存失败", "error");
  await fetchState();
});

// Tab 1 quick actions
$("btnTestExit").addEventListener("click", async () => {
  const btn = $("btnTestExit");
  await withBusyButton(btn, "复检中...", async () => {
    showInlineFeedback("overviewFeedback", "info", "正在通过守卫核心实测出口 IP 与非大陆锚点...");
    const res = await apiPost("/api/test/exit");
    if (res.ok) {
      showInlineFeedback(
        "overviewFeedback",
        "ok",
        `出口通过 (${res.latencyMs ?? "-"}ms)：${res.ip || "-"} · ${res.loc || "-"} · ${res.timezone || "-"} (${res.source || "-"})`
      );
    } else {
      showInlineFeedback("overviewFeedback", "error", `出口未通过：${res.error || "校验失败"}`);
    }
    await fetchState();
  });
});

async function handleSyncCore(btn, feedbackId) {
  await withBusyButton(btn, "同步中...", async () => {
    showInlineFeedback(feedbackId, "info", "正在导入节点快照、启动核心并验证出口...");
    const res = await apiPost("/api/core/sync");
    if (res.ok) {
      const relays = res.isolatedCore?.relayRequired === false ? "普通代理" : `${res.isolatedCore?.relayCount ?? 0} 个中转`;
      if (res.status === "paused_pending") {
        const msg = `快照已保存（${relays}，当前处于手动暂停状态，恢复后将校验出口）`;
        showInlineFeedback(feedbackId, "info", msg);
        showToast(msg, "info");
      } else {
        const msg = `出口验证通过，快照已同步（${relays} · ${res.isolatedCore?.physicalInterface || "默认路由"}）`;
        showInlineFeedback(feedbackId, "ok", msg);
        showToast(msg, "ok");
      }
    } else {
      showInlineFeedback(feedbackId, "error", `同步失败（已保留旧快照）：${res.error || "未知错误"}`);
    }
    await fetchState();
  });
}

$("btnOverviewSync").addEventListener("click", () => handleSyncCore($("btnOverviewSync"), "overviewFeedback"));
$("btnSyncCoreSettings").addEventListener("click", () => handleSyncCore($("btnSyncCoreSettings"), "settingsFeedback"));

// Tab 1: Minimalist Launchpad bindings
$("launchTargetSeg").addEventListener("click", (e) => {
  const btn = e.target.closest(".launch-seg-btn");
  if (!btn) return;
  const target = btn.dataset.target;
  if (!["cli", "browser", "desktop"].includes(target)) return;
  selectedLaunchTarget = target;
  writeStoredChoice("cg_launch_target", target);
  showLaunchFeedback(null, "");
  renderLaunchpad(appState);
});

$("launchBrowserSeg").addEventListener("click", (e) => {
  const btn = e.target.closest(".mini-seg-btn");
  if (!btn) return;
  const browser = btn.dataset.browser;
  if (!["edge", "chrome"].includes(browser)) return;
  selectedLaunchBrowser = browser;
  writeStoredChoice("cg_launch_browser", browser);
  renderLaunchpad(appState);
});

$("btnLaunchPrimary").addEventListener("click", async () => {
  const btn = $("btnLaunchPrimary");
  const action = btn.dataset.action || selectedLaunchTarget;

  if (action === "select-exit") {
    openSetup();
    return;
  }
  if (action === "route") {
    switchTab("route");
    return;
  }
  if (action === "probing") return;

  btn.dataset.busy = "1";
  try {
    if (action === "resume") {
      await withBusyButton(btn, "恢复中...", async () => {
        const res = await apiPost("/api/pause", { paused: false });
        if (res.ok) {
          showLaunchFeedback("ok", "已恢复外网校验，正在刷新出口租约...");
          showToast("已恢复外网校验", "ok");
        } else {
          showLaunchFeedback("error", res.error || "恢复失败");
        }
        await fetchState();
      });
      return;
    }

    await withBusyButton(btn, "启动中...", async () => {
      if (action === "cli") {
        const workDir = ($("claudeWorkDirInput")?.value || "").trim();
        const res = await apiPost("/api/launch-claude-code", { workDir });
        showLaunchFeedback(
          res.ok ? "ok" : "error",
          res.ok ? `已在终端启动 Claude Code（目录：${res.workDir || "~"}）` : (res.error || "启动失败")
        );
      } else if (action === "browser") {
        const res = await apiPost("/api/launch-isolated-browser", { browser: selectedLaunchBrowser });
        showLaunchFeedback(
          res.ok ? "ok" : "error",
          res.ok ? L("launchedBrowser", { browser: res.browser || selectedLaunchBrowser, language: res.language || "-", timezone: res.timezone || "-" }) : (res.error || L("launchFailed"))
        );
      } else if (action === "desktop") {
        const res = await apiPost("/api/launch-claude-desktop");
        showLaunchFeedback(
          res.ok ? "ok" : "error",
          res.ok ? `已安全启动 Claude Desktop${res.restarted ? "（已重启旧实例）" : ""}` : (res.error || "启动失败")
        );
      }
      await fetchState();
    });
  } finally {
    delete btn.dataset.busy;
    renderLaunchpad(appState);
  }
});

$("claudeWorkDirInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    if (!$("btnLaunchPrimary").disabled) $("btnLaunchPrimary").click();
  }
});

// Tab 2: Audit & 403 Diagnose
$("btnRunAudit").addEventListener("click", async () => {
  const btn = $("btnRunAudit");
  showInlineFeedback("auditActionFeedback", null, "");
  await withBusyButton(btn, "体检中...", async () => {
    lastAuditKey = "";
    $("auditTiersContainer").innerHTML = `<div class="empty-compact">正在执行三档安全体检（双源出口、UDP/IPv6、环境加固与边界检查）...</div>`;
    const res = await apiPost("/api/test/audit");
    if (res && (Array.isArray(res.checks) || res.tiers)) {
      renderAuditResult(res, true);
    } else {
      $("auditTiersContainer").innerHTML = `<div class="empty-compact">体检失败：${escapeHtml(res?.error || "未知错误")}</div>`;
    }
    await fetchState();
  });
});

$("btnRunDiagnose").addEventListener("click", async () => {
  const btn = $("btnRunDiagnose");
  await withBusyButton(btn, "诊断中...", async () => {
    lastDiagnoseKey = "";
    $("diagnoseResultContainer").innerHTML = `<div class="empty-compact">正在通过守卫出口并行探测网络信誉、UA 对照实验、账号与额度...</div>`;
    const res = await apiPost("/api/test/diagnose");
    if (res && res.ok && Array.isArray(res.layers)) {
      renderDiagnoseResult(res, true);
    } else {
      $("diagnoseResultContainer").innerHTML = `<div class="inline-feedback is-error">诊断失败：${escapeHtml(res?.error || "核心未就绪或网络超时")}</div>`;
    }
    await fetchState();
  });
});

$("btnCopyDiagSummary").addEventListener("click", async () => {
  const ok = await copyText(JSON.stringify(appState?.diagnostic || {}, null, 2));
  showToast(ok ? "已复制安全摘要" : "复制失败", ok ? "ok" : "error");
});

// Tab 3: Rules
async function handleAddDomain() {
  const input = $("newDomainInput");
  const dom = input.value.trim();
  if (!dom) return;
  const res = await apiPost("/api/domains", { domain: dom });
  if (res.ok) {
    input.value = "";
    showToast(`已添加白名单：${dom}`, "ok");
    await fetchState();
  } else {
    showInlineFeedback("rulesFeedback", "error", `添加失败：${res.error || "未知错误"}`);
  }
}

$("btnAddDomain").addEventListener("click", handleAddDomain);
$("newDomainInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    handleAddDomain();
  }
});

$("cfgAllowDevToolsRules").addEventListener("change", async (e) => {
  const enabled = e.target.checked;
  const res = await apiPost("/api/config", { allowDevToolDomains: enabled });
  if (res.ok) showToast(enabled ? "已放行 CLI 开发工具域名" : "已关闭开发工具域名放行");
  else showToast(res.error || "配置保存失败", "error");
  await fetchState();
});

$("btnSaveScript").addEventListener("click", async () => {
  const btn = $("btnSaveScript");
  const confirmed = await confirmAction({
    title: "修改 Clash Verge 的 Script.js",
    message: "将在 Clash Verge 的全局 Script.js 中改写 ClaudeGuard 的配置块并校验语法，需要在 Clash Verge 里刷新订阅才会生效。其他内容不会被修改。",
    okText: "保存"
  });
  if (!confirmed) return;
  await withBusyButton(btn, "保存中...", async () => {
    const guardFlags = {
      enableClaudeGuard: true,
      blockWebRtcUdp: $("flagBlockWebRtc").checked,
      blockClaudeQuic: $("flagBlockQuic").checked,
      forceClaudeDesktopChain: $("flagForceDesktop").checked,
      prependDirectProcess: $("flagPrependDirect").checked
    };
    const res = await apiPost("/api/script-flags", { guardFlags, confirm: true });
    if (res.ok) {
      showInlineFeedback("rulesFeedback", "ok", "Script.js 已保存并校验通过。请在 Clash Verge 刷新订阅生效。");
      showToast("Script.js 已保存", "ok");
    } else {
      showInlineFeedback("rulesFeedback", "error", `保存失败：${res.error || "未知错误"}`);
    }
    await fetchState();
  });
});

async function setBrowserWebRtc(browser, disableNonProxiedUdp) {
  const name = browser === "chrome" ? "Chrome" : "Edge";
  const confirmed = await confirmAction({
    title: `${disableNonProxiedUdp ? "锁定" : "恢复"} ${name} 的 WebRTC 设置`,
    message: disableNonProxiedUdp
      ? `将通过 macOS defaults 为 ${name} 写入 WebRtcIPHandling，并记录原值以便恢复；仅影响 ${name}，重启浏览器后生效。`
      : `将把 ${name} 的 WebRtcIPHandling 恢复为写入前的状态；如果该设置在写入后被改动，将拒绝覆盖。`,
    okText: disableNonProxiedUdp ? "锁定" : "恢复"
  });
  if (!confirmed) return;
  const res = await apiPost("/api/browser-webrtc", { browser, disableNonProxiedUdp, confirm: true });
  if (res.ok) {
    showToast(`${name} WebRTC 已${disableNonProxiedUdp ? "锁定防泄露" : "恢复默认"}（重启生效）`, "ok");
    await fetchState();
  } else {
    showInlineFeedback("rulesFeedback", "error", res.error || "设置失败");
  }
}

$("btnEnableEdgeLock").addEventListener("click", () => setBrowserWebRtc("edge", true));
$("btnResetEdgeLock").addEventListener("click", () => setBrowserWebRtc("edge", false));
$("btnEnableChromeLock").addEventListener("click", () => setBrowserWebRtc("chrome", true));
$("btnResetChromeLock").addEventListener("click", () => setBrowserWebRtc("chrome", false));

// Tab 4: Logs
$("logFilters").addEventListener("click", (e) => {
  const btn = e.target.closest(".filter-pill");
  if (!btn) return;
  activeFilter = btn.dataset.filter;
  document.querySelectorAll(".filter-pill").forEach((el) => el.classList.toggle("active", el === btn));
  if (appState) renderLogs(appState.events || []);
});

$("logSearch").addEventListener("input", (e) => {
  searchQuery = e.target.value.trim();
  if (appState) renderLogs(appState.events || []);
});

$("btnClearLogs").addEventListener("click", async () => {
  await apiPost("/api/logs/clear");
  showToast("日志已清空");
  await fetchState();
});

// Tab 5: Settings
async function patchConfig(patch, feedbackMsg) {
  const res = await apiPost("/api/config", patch);
  if (res.state) renderState(res.state);
  else await fetchState();
  if (res.ok) {
    if (res.status === "paused_pending") {
      showInlineFeedback("settingsFeedback", "info", `${feedbackMsg || "配置已保存"}（当前已手动暂停，恢复后将验证出口）`);
    } else {
      showInlineFeedback("settingsFeedback", "ok", feedbackMsg || "配置已保存");
    }
  } else {
    showInlineFeedback("settingsFeedback", "error", res.error || "配置保存失败");
  }
  return res.ok;
}

$("cfgUseIsolatedCore").addEventListener("change", (e) =>
  patchConfig({ useIsolatedCore: e.target.checked }, e.target.checked ? "已启用独立 Mihomo 模式" : "已切换至 Clash 兼容模式")
);
$("cfgStrictMode").addEventListener("change", (e) =>
  patchConfig({ strictMode: e.target.checked }, e.target.checked ? "已开启严格白名单" : "已切换兼容模式")
);
$("cfgHardenCliEnv").addEventListener("change", (e) =>
  patchConfig({ hardenCliEnv: e.target.checked }, e.target.checked ? "已启用 CLI 环境与时区加固" : "已关闭 CLI 环境加固")
);
$("cfgDisableTelemetry").addEventListener("change", (e) =>
  patchConfig({ disableNonEssentialTraffic: e.target.checked }, e.target.checked ? "已禁用 CLI 非必要遥测" : "已恢复默认遥测设置")
);
$("cfgRelayUpdateDownloads").addEventListener("change", async (e) => {
  const box = e.target;
  const enabled = box.checked;
  const ok = await patchConfig(
    { relayUpdateDownloads: enabled },
    enabled ? "已开启更新包高速中转分流（链式模式生效）" : "已关闭更新包高速中转，恢复走家宽出口"
  );
  if (!ok) box.checked = !enabled;
});
$("cfgAllowLocalMcp").addEventListener("change", (e) =>
  patchConfig({ allowLocalMcp: e.target.checked }, e.target.checked ? "已放行本机回环 MCP" : "已关闭回环 MCP 直连")
);
$("cfgAutoKill").addEventListener("change", async (e) => {
  const box = e.target;
  const enabled = box.checked;
  if (enabled) {
    const confirmed = await confirmAction({
      title: "开启宿主机自动断连",
      message: "开启后，ClaudeGuard 会读取宿主机 Clash 的连接列表，并主动断开绕过家宽链路的连接，可能影响其他应用。随时可在此处关闭。",
      okText: "开启"
    });
    if (!confirmed) {
      box.checked = false;
      return;
    }
  }
  const ok = await patchConfig({ autoKillBypass: enabled }, enabled ? "已开启宿主机看门狗自动断连" : "已关闭自动断连");
  if (!ok) box.checked = !enabled;
});
$("cfgMaskSensitive").addEventListener("change", (e) =>
  patchConfig({ maskSensitive: e.target.checked }, e.target.checked ? "已开启敏感 IP 打码" : "已关闭打码")
);

// Segmented controls
$("segBindIface").addEventListener("click", async (e) => {
  const btn = e.target.closest(".seg-btn");
  if (!btn || btn.classList.contains("active")) return;
  const mode = btn.dataset.value;
  showInlineFeedback("settingsFeedback", "info", "正在更新物理网卡绑定策略...");
  await patchConfig({ bindPhysicalIfaceMode: mode }, "物理网卡绑定策略已保存");
});

$("segExitMode").addEventListener("click", async (e) => {
  const btn = e.target.closest(".seg-btn");
  if (!btn || btn.classList.contains("active")) return;
  const mode = btn.dataset.value;
  await patchConfig({ exitPolicy: { mode } }, mode === "static" ? "已切换为静态 IP 锚定" : "已切换为动态非大陆模式");
});

// Kernel install
$("btnInstallKernel").addEventListener("click", async () => {
  const btn = $("btnInstallKernel");
  await withBusyButton(btn, "下载中...", async () => {
    showInlineFeedback("settingsFeedback", "info", "正在下载并校验内置 Mihomo 内核（可能需要数秒）...");
    const res = await apiPost("/api/core/kernel/install");
    if (res.ok) {
      const ver = res.kernel?.version || "";
      showInlineFeedback("settingsFeedback", "ok", `内置内核安装成功 ${ver}`);
      showToast("内置内核安装成功", "ok");
      await loadProxySources(true);
    } else {
      showInlineFeedback("settingsFeedback", "error", `内核下载失败：${res.error || "网络错误"}`);
    }
    await fetchState();
  });
});

// Proxy sources & residential node selection
$("btnRefreshSources").addEventListener("click", async () => {
  await withBusyButton($("btnRefreshSources"), "扫描中...", () => loadProxySources(false));
});

async function applyProxySelection(patch, message) {
  proxySelectionBusy = true;
  populateProxySourceControls();
  try {
    return await patchConfig(patch, message);
  } finally {
    proxySelectionBusy = false;
    pendingProxySource = null;
    populateProxySourceControls(true);
  }
}

$("cfgProxySourceApp").addEventListener("change", async (e) => {
  const appId = e.target.value;
  const current = appState?.config;
  if (current?.residentialNodeName) {
    pendingProxySource = appId === current.proxySourceApp ? null : appId;
    populateProxySourceControls(true);
    showInlineFeedback("settingsFeedback", "info", pendingProxySource ? "请选择新来源的出口，保存后将一起切换。" : "");
    return;
  }
  await applyProxySelection({ proxySourceApp: appId }, "代理来源已保存，请选择出口");
});

async function applyProxyNode(name) {
  const patch = { residentialNodeName: name, ...(pendingProxySource ? { proxySourceApp: pendingProxySource } : {}) };
  const cur = appState?.config;
  const pol = cur?.exitPolicy;
  const hasAnchor = Boolean(pol?.hasAnchor || pol?.expectedCountry);
  const changingExit = Boolean(name) && (name !== cur?.residentialNodeName || Boolean(pendingProxySource));
  if (changingExit && pol?.mode === "static" && hasAnchor) {
    const anchorDesc = [pol.expectedIp, pol.expectedCountry].filter(Boolean).join(" / ") || "已锁定";
    const confirmed = await confirmAction({
      title: "确认更换静态出口并更新锚点",
      message: `当前已锚定静态出口（${anchorDesc}）。切换到「${name}」并通过双源验证后，将更新静态 IP 与国家锚点；若验证失败则保留原出口与原锚点。`,
      okText: "验证并切换"
    });
    if (!confirmed) {
      pendingProxySource = null;
      populateProxySourceControls(true);
      return;
    }
    patch.rebindAnchor = true;
  }
  showInlineFeedback("settingsFeedback", "info", name ? "正在校验并应用所选出口..." : "正在清除出口...");
  await applyProxySelection(patch, name ? `出口「${name}」已校验并保存` : "已清除出口，闸门保持关闭");
}

$("cfgResidentialNodeSelect").addEventListener("change", (e) => {
  const val = e.target.value;
  const customInput = $("cfgResidentialNodeCustom");
  const customBtn = $("btnApplyCustomNode");
  if (val === "__custom__") {
    customInput.classList.remove("hidden");
    customBtn.classList.remove("hidden");
    customInput.value = pendingProxySource ? "" : appState?.config?.residentialNodeName || "";
    customInput.focus();
    return;
  }
  void applyProxyNode(val);
});

async function applyCustomResidentialNode() {
  const name = $("cfgResidentialNodeCustom").value.trim();
  if (name && !proxySelectionBusy) await applyProxyNode(name);
}

$("btnApplyCustomNode").addEventListener("click", applyCustomResidentialNode);
$("cfgResidentialNodeCustom").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    applyCustomResidentialNode();
  }
});

// Dual-source reanchor
$("btnReanchorSettings").addEventListener("click", async () => {
  const btn = $("btnReanchorSettings");
  await withBusyButton(btn, "双源校验中...", async () => {
    showInlineFeedback("settingsFeedback", "info", "正在通过双独立来源交叉验证出口 IP 并重新锚定...");
    const res = await apiPost("/api/exit/reanchor");
    if (res.ok) {
      const msg = `锚点已更新：${res.ip || "-"} (${res.country || "-"}${res.timezone ? " · " + res.timezone : ""})`;
      showInlineFeedback("settingsFeedback", "ok", msg);
      showToast("出口锚点已更新", "ok");
    } else {
      showInlineFeedback("settingsFeedback", "error", `重新锚定失败：${res.error || "双源校验未通过"}`);
    }
    await fetchState();
  });
});

// CLI command copy & zshrc install
$("btnCopyClaudeCmd").addEventListener("click", async () => {
  const cmd = $("claudeCodeCmd").textContent || "";
  const ok = await copyText(cmd);
  showToast(ok ? "已复制终端启动命令" : "复制失败", ok ? "ok" : "error");
});

$("btnRemoveAlias").addEventListener("click", async () => {
  const btn = $("btnRemoveAlias");
  const confirmed = await confirmAction({
    title: "撤销 ~/.zshrc 写入",
    message: "仅删除 ClaudeGuard 写入的配置块并保留其余内容。如果该块在写入后被手动改动，将拒绝删除并提示手动处理。",
    okText: "撤销"
  });
  if (!confirmed) return;
  await withBusyButton(btn, "撤销中...", async () => {
    const res = await apiPost("/api/install-zsh-alias", { remove: true, confirm: true });
    showInlineFeedback("settingsFeedback", res.ok ? "ok" : "error", res.ok ? "已撤销 ~/.zshrc 中的 ClaudeGuard 配置块" : `撤销失败：${res.error || "未知错误"}`);
  });
});

$("btnInstallAlias").addEventListener("click", async () => {
  const btn = $("btnInstallAlias");
  const confirmed = await confirmAction({
    title: "写入 ~/.zshrc",
    message: "将在 ~/.zshrc 末尾追加（或更新）ClaudeGuard 的 claudeg 函数配置块，并保存恢复记录。不会改动块之外的内容，可随时撤销。",
    okText: "写入"
  });
  if (!confirmed) return;
  await withBusyButton(btn, "写入中...", async () => {
    const res = await apiPost("/api/install-zsh-alias", { confirm: true });
    if (res.ok) {
      const msg = `已写入 ${res.path || "~/.zshrc"}，新开终端或 source ~/.zshrc 后运行 claudeg 即可生效。`;
      showInlineFeedback("settingsFeedback", "ok", msg);
      showToast("已写入 ~/.zshrc", "ok");
    } else {
      showInlineFeedback("settingsFeedback", "error", `写入失败：${res.error || "未知错误"}`);
    }
  });
});

/* ==================== Setup Wizard ==================== */
const SETUP_CUSTOM_SOURCES = { yaml: "本地 YAML 文件", manual: "手动代理", local: "本机代理服务" };
const SETUP_SOURCE_KEYS = { yaml: "sourceYaml", manual: "sourceManual", local: "sourceLocal" };
const SETUP_KIND_KEYS = { residential: "kindResidential", chained: "kindChained", datacenter: "kindDatacenter" };

function setupDetail(summaryKey, detail) {
  const summary = L(summaryKey);
  if (!detail) return summary;
  return globalThis.GuardLocale.language() === "en" ? `${summary} — ${detail}` : detail;
}

function applyLocale() {
  $("setupDialog").lang = globalThis.GuardLocale.language();
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = L(el.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-aria-label]").forEach((el) => {
    el.setAttribute("aria-label", L(el.dataset.i18nAriaLabel));
  });
}
const SETUP_APP_LABELS = {
  claudeCode: "Claude Code", claudeDesktop: "Claude Desktop", edge: "Edge", chrome: "Chrome", helm: "Helm"
};
const setup = {
  source: "", nodes: [], nodeName: "", single: true, topologyTouched: false, exitMode: "static",
  rebindAnchor: false, token: 0, busy: false, previewing: false, fileText: ""
};
let setupAutoOpened = false;
applyLocale();

function setupIsCustom() {
  return Object.hasOwn(SETUP_CUSTOM_SOURCES, setup.source);
}

function setupForcedSingle() {
  return setup.source === "manual" || setup.source === "local";
}

function setupSourceLabel() {
  if (!setup.source) return "";
  if (setupIsCustom()) return L(SETUP_SOURCE_KEYS[setup.source]);
  return (proxySourcesCache?.sources || []).find((x) => x.appId === setup.source)?.appName || setup.source;
}

function setupAvailableNodes() {
  if (setupIsCustom()) return setup.nodes;
  return (proxySourcesCache?.sources || []).find((x) => x.appId === setup.source)?.nodes || [];
}

function setupChainPossible() {
  if (!setup.source || setupForcedSingle()) return false;
  const others = setupAvailableNodes().filter((n) => n.name !== setup.nodeName && !n.hasDialer);
  return others.length > 0;
}

function setupInvalidate() {
  setup.token++;
  setup.previewing = false;
  if (setupIsCustom()) {
    setup.nodes = [];
    setup.nodeName = "";
  }
}

function showSetupFeedback(kind, msg) {
  const el = $("setupFeedback");
  if (!msg) {
    el.className = "inline-feedback hidden";
    el.textContent = "";
    return;
  }
  el.className = `inline-feedback ${kind === "ok" ? "is-ok" : kind === "error" ? "is-error" : "is-info"}`;
  el.textContent = msg;
}

function setupMaxBodyBytes() {
  return proxySourcesCache?.setup?.maxBodyBytes || 262144;
}

function setupPayloadTooLarge(payload) {
  return new Blob([JSON.stringify(payload)]).size > setupMaxBodyBytes() - 1024;
}

function setupSizeMessage() {
  return L("tooLarge", { kb: Math.floor(setupMaxBodyBytes() / 1024) });
}

function setupInputPayload() {
  if (setup.source === "yaml") return setup.fileText;
  return {
    type: $("setupEndpointType").value,
    server: setup.source === "local" ? "127.0.0.1" : $("setupHost").value.trim(),
    port: $("setupPort").value.trim()
  };
}

function renderSetupChecks() {
  const ker = appState?.systemHealth?.kernel || proxySourcesCache?.kernel;
  const chip = $("setupKernelChip");
  chip.textContent = ker?.ready ? L("kernelReady") : ker ? L("kernelNotReady") : L("kernelDetecting");
  chip.className = `chip ${ker?.ready ? "chip-ok" : ker ? "chip-warn" : "chip-neutral"}`;
  $("btnSetupInstallKernel").classList.toggle("hidden", !ker || ker.ready);
  const installed = appState?.claudeInstalled || {};
  document.querySelectorAll("#setupChecks [data-app]").forEach((el) => {
    const key = el.dataset.app;
    const has = Boolean(installed[key]);
    el.textContent = L(has ? "appInstalled" : "appMissing", { name: SETUP_APP_LABELS[key] || key });
    el.className = `chip ${has ? "chip-ok" : "chip-neutral"}`;
  });
  renderSetupApply();
}

function renderSetupSources() {
  const sel = $("setupSource");
  const options = [new Option(L("chooseSource"), "")];
  for (const src of proxySourcesCache?.sources || []) {
    options.push(new Option(L("sourceNodes", { name: src.appName, count: src.nodeCount }), src.appId));
  }
  for (const id of Object.keys(SETUP_CUSTOM_SOURCES)) options.push(new Option(L(SETUP_SOURCE_KEYS[id]), id));
  sel.replaceChildren(...options);
  if (!options.some((o) => o.value === setup.source)) {
    setup.source = "";
    setupInvalidate();
  }
  sel.value = setup.source;
}

function renderSetupNodes() {
  const sel = $("setupNode");
  const kindOrder = { residential: 0, chained: 1, other: 2, datacenter: 3 };
  const nodes = setupAvailableNodes().slice().sort((a, b) => {
    const diff = (kindOrder[a.kind] ?? 9) - (kindOrder[b.kind] ?? 9);
    return diff || String(a.name).localeCompare(String(b.name));
  });
  const options = [new Option(setup.source ? L("chooseNode") : L("chooseSourceFirst"), "")];
  for (const n of nodes) {
    const kind = L(SETUP_KIND_KEYS[n.kind] || "kindOther");
    options.push(new Option(`[${kind}] ${n.name}${n.serverMasked ? ` · ${n.serverMasked}` : ""}`, n.name));
  }
  sel.replaceChildren(...options);
  if (!nodes.some((n) => n.name === setup.nodeName)) setup.nodeName = "";
  sel.value = setup.nodeName;
}

function renderSetupTopology() {
  const forced = setupForcedSingle();
  const chainOk = setupChainPossible();
  if (forced || !chainOk) setup.single = true;
  else if (!setup.topologyTouched) setup.single = false;
  const seg = $("setupTopology");
  seg.querySelectorAll(".seg-btn").forEach((btn) => {
    const isSingle = btn.dataset.value === "single";
    btn.classList.toggle("active", isSingle === setup.single);
    btn.setAttribute("aria-pressed", String(isSingle === setup.single));
    btn.disabled = setup.busy || (!isSingle && !chainOk);
  });
  const chosen = setupAvailableNodes().find((n) => n.name === setup.nodeName);
  let hint = "";
  if (forced) hint = L("hintForcedSingle");
  else if (setup.source && !chainOk) hint = L("hintNeedRelay");
  else if (setup.single && chosen?.hasDialer) hint = L("hintDialer");
  else if (!setup.single) hint = L("hintChain");
  $("setupTopologyHint").textContent = hint;
}

function renderSetupRoute() {
  const source = setupSourceLabel() || L("notSelected");
  const exit = setup.nodeName || L("notSelected");
  $("setupRoute").textContent = L(setup.single ? "routeSingle" : "routeChain", { source, exit });
}

function setupNeedsAnchorRebind() {
  if (setup.exitMode !== "static" || !setup.source || !setup.nodeName) return false;
  const cur = appState?.config;
  const pol = cur?.exitPolicy;
  if (!pol?.hasAnchor && !pol?.expectedCountry) return false;
  return (
    setupIsCustom() ||
    setup.source !== cur?.proxySourceApp ||
    setup.nodeName !== cur?.residentialNodeName ||
    setup.single !== Boolean(cur?.singleProxy) ||
    !cur?.useIsolatedCore
  );
}

function renderSetupAnchorNotice() {
  const box = $("setupAnchorBox");
  const need = setupNeedsAnchorRebind();
  box.classList.toggle("hidden", !need);
  if (!need) {
    setup.rebindAnchor = false;
    $("setupRebindAnchor").checked = false;
    return;
  }
  const pol = appState?.config?.exitPolicy || {};
  const anchor = [pol.expectedIp, pol.expectedCountry].filter(Boolean).join(" / ") || "-";
  $("setupAnchorHint").textContent = L("rebindAnchorHint", { anchor });
  $("setupRebindAnchor").checked = setup.rebindAnchor;
  $("setupRebindAnchor").disabled = setup.busy;
}

function renderSetupApply() {
  const ker = appState?.systemHealth?.kernel || proxySourcesCache?.kernel;
  const needRebind = setupNeedsAnchorRebind();
  const ready = Boolean(
    setup.source &&
    setup.nodeName &&
    !setup.previewing &&
    !setup.busy &&
    !(ker && !ker.ready) &&
    (!needRebind || setup.rebindAnchor)
  );
  const chosen = setupAvailableNodes().find((n) => n.name === setup.nodeName);
  $("btnSetupApply").disabled = !ready || (setup.single && Boolean(chosen?.hasDialer));
  $("btnSetupApply").textContent = setup.busy ? L("applyBusy") : L("applyLabel");
  $("btnSetupCancel").disabled = setup.busy;
}

function renderSetupAll() {
  const custom = setupIsCustom();
  $("setupYamlBox").classList.toggle("hidden", setup.source !== "yaml");
  $("setupEndpointBox").classList.toggle("hidden", !(setupForcedSingle()));
  $("setupHostField").classList.toggle("hidden", setup.source === "local");
  renderSetupNodes();
  renderSetupTopology();
  $("setupExitMode").querySelectorAll(".seg-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.value === setup.exitMode);
    btn.setAttribute("aria-pressed", String(btn.dataset.value === setup.exitMode));
    btn.disabled = setup.busy;
  });
  renderSetupAnchorNotice();
  for (const id of ["setupSource", "setupNode", "setupFile", "setupEndpointType", "setupHost", "setupPort", "btnSetupPreview", "btnSetupRescan"]) {
    $(id).disabled = setup.busy;
  }
  $("btnSetupPreview").disabled = setup.busy || setup.previewing || !custom;
  renderSetupRoute();
  renderSetupChecks();
}

function openSetup() {
  const dialog = $("setupDialog");
  if (dialog.open) return;
  Object.assign(setup, {
    source: "", nodes: [], nodeName: "", single: true, topologyTouched: false,
    exitMode: appState?.config?.exitPolicy?.mode === "dynamic" ? "dynamic" : "static",
    rebindAnchor: false, token: setup.token + 1, busy: false, previewing: false, fileText: ""
  });
  $("setupFile").value = "";
  showSetupFeedback(null, "");
  renderSetupSources();
  renderSetupAll();
  dialog.showModal();
  loadProxySources(true).then(() => {
    if (!dialog.open) return;
    renderSetupSources();
    renderSetupAll();
  });
}

function closeSetup() {
  const dialog = $("setupDialog");
  if (dialog.open) dialog.close();
}

async function runSetupPreview() {
  if (!setupIsCustom() || setup.busy) return;
  const payload = { proxySourceApp: setup.source, input: setupInputPayload() };
  if (setupPayloadTooLarge(payload)) {
    showSetupFeedback("error", setupSizeMessage());
    return;
  }
  const token = ++setup.token;
  setup.previewing = true;
  showSetupFeedback("info", L("reading"));
  renderSetupAll();
  const res = await apiPost("/api/setup/preview", payload);
  if (token !== setup.token) return;
  setup.previewing = false;
  if (res.ok && Array.isArray(res.nodes)) {
    setup.nodes = res.nodes;
    setup.nodeName = setupForcedSingle() && res.nodes.length === 1 ? res.nodes[0].name : "";
    showSetupFeedback("ok", L("readOk", { count: res.nodes.length }));
  } else {
    setup.nodes = [];
    setup.nodeName = "";
    showSetupFeedback("error", setupDetail("readFailed", res.error));
  }
  renderSetupAll();
}

async function applySetup() {
  if (setup.busy || !setup.source || !setup.nodeName) return;
  const payload = {
    proxySourceApp: setup.source,
    residentialNodeName: setup.nodeName,
    singleProxy: setup.single,
    exitMode: setup.exitMode,
    ...(setupNeedsAnchorRebind() ? { rebindAnchor: setup.rebindAnchor } : {})
  };
  if (setupIsCustom()) payload.input = setupInputPayload();
  if (setupPayloadTooLarge(payload)) {
    showSetupFeedback("error", setupSizeMessage());
    return;
  }
  setup.busy = true;
  showSetupFeedback("info", L("applying"));
  renderSetupAll();
  const res = await apiPost("/api/setup/apply", payload);
  setup.busy = false;
  if (res.state) renderState(res.state);
  if (res.ok) {
    closeSetup();
    showToast(res.status === "paused_pending" ? L("savedPaused") : L("saved"), "ok");
    await fetchState();
    loadProxySources(true);
    return;
  }
  showSetupFeedback("error", setupDetail("applyFailed", res.error));
  renderSetupAll();
}

function onSetupState(state) {
  if (!setupAutoOpened && state?.configStatus?.code === "setup_required") {
    setupAutoOpened = true;
    openSetup();
    return;
  }
  if ($("setupDialog").open) renderSetupChecks();
}

$("btnOpenSetup").addEventListener("click", openSetup);
$("btnSetupCancel").addEventListener("click", closeSetup);
$("btnSetupApply").addEventListener("click", applySetup);
$("btnSetupPreview").addEventListener("click", runSetupPreview);

$("setupDialog").addEventListener("cancel", (e) => {
  if (setup.busy) e.preventDefault();
});
$("setupDialog").addEventListener("close", () => {
  setup.token++;
  setup.nodes = [];
  setup.fileText = "";
  setup.previewing = false;
  $("setupFile").value = "";
  $("setupHost").value = "";
  $("setupPort").value = "";
});

$("setupSource").addEventListener("change", (e) => {
  setup.source = e.target.value;
  setup.topologyTouched = false;
  setup.fileText = "";
  setup.nodes = [];
  setup.nodeName = "";
  setup.token++;
  setup.previewing = false;
  $("setupFile").value = "";
  showSetupFeedback(null, "");
  renderSetupAll();
});

$("setupNode").addEventListener("change", (e) => {
  setup.nodeName = e.target.value;
  renderSetupAll();
});

$("setupTopology").addEventListener("click", (e) => {
  const btn = e.target.closest(".seg-btn");
  if (!btn || btn.disabled) return;
  setup.topologyTouched = true;
  setup.single = btn.dataset.value === "single";
  renderSetupAll();
});

$("setupExitMode").addEventListener("click", (e) => {
  const btn = e.target.closest(".seg-btn");
  if (!btn || btn.disabled) return;
  setup.exitMode = btn.dataset.value === "dynamic" ? "dynamic" : "static";
  setup.rebindAnchor = false;
  renderSetupAll();
});

$("setupRebindAnchor").addEventListener("change", (e) => {
  setup.rebindAnchor = e.target.checked;
  renderSetupApply();
});

$("setupFile").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  setupInvalidate();
  setup.fileText = "";
  showSetupFeedback(null, "");
  renderSetupAll();
  if (!file) return;
  if (file.size > setupMaxBodyBytes()) {
    showSetupFeedback("error", setupSizeMessage());
    renderSetupAll();
    return;
  }
  const token = setup.token;
  let text;
  try {
    text = await file.text();
  } catch {
    if (token !== setup.token) return;
    showSetupFeedback("error", L("fileFailed"));
    renderSetupAll();
    return;
  }
  if (token !== setup.token) return;
  setup.fileText = text;
  await runSetupPreview();
});

for (const id of ["setupEndpointType", "setupHost", "setupPort"]) {
  $(id).addEventListener("input", () => {
    setupInvalidate();
    showSetupFeedback(null, "");
    renderSetupAll();
  });
}

$("btnSetupRescan").addEventListener("click", async () => {
  await withBusyButton($("btnSetupRescan"), L("detecting"), async () => {
    await Promise.all([loadProxySources(true), fetchState()]);
    renderSetupSources();
    renderSetupAll();
  });
});

$("btnSetupInstallKernel").addEventListener("click", async () => {
  await withBusyButton($("btnSetupInstallKernel"), L("downloading"), async () => {
    showSetupFeedback("info", L("kernelInstalling"));
    const res = await apiPost("/api/core/kernel/install");
    showSetupFeedback(res.ok ? "ok" : "error", res.ok ? L("kernelInstalled") : L("kernelFailed", { detail: res.error || L("networkError") }));
    await Promise.all([loadProxySources(true), fetchState()]);
    renderSetupAll();
  });
});

/* ==================== Live SSE Stream ==================== */
function connectStream() {
  const es = new EventSource(`/api/stream?token=${encodeURIComponent(CG_TOKEN)}`);
  es.addEventListener("state", (e) => {
    try {
      const next = JSON.parse(e.data);
      const merged = { ...(appState || {}), ...next };
      if (next.browserPolicy === undefined && appState?.browserPolicy) {
        merged.browserPolicy = appState.browserPolicy;
      }
      renderState(merged);
    } catch {}
  });
  es.onerror = () => {
    es.close();
    setTimeout(connectStream, 2000);
  };
}

renderLaunchpad(null);
fetchState().then(() => {
  loadProxySources(true);
  connectStream();
});
