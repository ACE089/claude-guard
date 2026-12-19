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

const { msg, detail: engineText, language } = globalThis.GuardLocale;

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
  return d.toLocaleTimeString(language());
}

function showToast(feedbackText, kind = "default") {
  const el = $("toast");
  if (!el) return;
  el.textContent = feedbackText;
  el.className = `toast ${kind === "ok" ? "is-ok" : kind === "error" ? "is-error" : ""}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.classList.add("hidden");
  }, 2800);
}

function showInlineFeedback(id, kind, feedbackText) {
  const el = $(id);
  if (!el) return;
  if (!feedbackText) {
    el.classList.add("hidden");
    return;
  }
  el.className = `inline-feedback ${kind === "ok" ? "is-ok" : kind === "error" ? "is-error" : "is-info"}`;
  el.textContent = feedbackText;
}

function showLaunchFeedback(kind, feedbackText) {
  const el = $("quickLaunchFeedback");
  if (!el) return;
  if (!feedbackText) {
    el.classList.add("hidden");
    return;
  }
  el.className = `launch-feedback ${kind === "ok" ? "is-ok" : kind === "error" ? "is-error" : "is-info"}`;
  el.textContent = feedbackText;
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

function confirmAction({ title, message, okText = msg("确认") }) {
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
    return { ok: false, error: e?.message || msg("网络请求失败") };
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
    return { ok: false, error: e?.message || msg("网络请求失败") };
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
  $("pageTitle").textContent = msg(TAB_TITLE_MAP[tab]);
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
    text.textContent = msg("已紧急暂停 · 点击查看路由");
  } else if (gate.open) {
    const ip = exitLease.obs?.ip || "-";
    const country = exitLease.obs?.country || "-";
    const lease = exitLease.leaseRemainingSec ?? 0;
    pill.className = "launch-status-pill is-open";
    dot.className = "dot dot-green";
    text.textContent = msg("保护中 · {country} {ip} · 租约 {lease}s", { country, ip, lease });
  } else if (exitLease.probing || !state) {
    pill.className = "launch-status-pill is-pending";
    dot.className = "dot dot-amber";
    text.textContent = msg("正在校验出口与安全租约...");
  } else {
    const configBlocked = String(gate.code || "").startsWith("config_");
    const shortReason = configBlocked ? String(engineText(gate.reason) || msg("配置异常")) : String(engineText(gate.reason) || msg("等待验证")).split(/[:：]/)[0];
    pill.className = "launch-status-pill is-blocked";
    dot.className = "dot dot-red";
    text.textContent = msg("Fail-Closed 阻断 · {shortReason}", { shortReason });
  }
  pill.title = engineText(gate.reason) || engineText(exitLease.verdict?.reason) || msg("点击查看路由拓扑");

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
    targetPill.textContent = state ? (!cliOk ? msg("未安装") : gate.open ? msg("已就绪") : msg("已阻断")) : msg("检测中");
    targetPill.className = `status-pill ${state ? (cliOk && gate.open ? "ok" : "warn") : ""}`;
  } else if (selectedLaunchTarget === "browser") {
    nameEl.textContent = msg("隔离浏览器");
    targetPill.textContent = msg("推荐");
    targetPill.className = "status-pill ok";
  } else {
    nameEl.textContent = "Claude Desktop";
    targetPill.textContent = state ? (deskRunning ? msg("运行中") : deskInstalled ? msg("已安装") : msg("未安装")) : msg("检测中");
    targetPill.className = `status-pill ${state ? (deskRunning ? "info" : deskInstalled ? "ok" : "") : ""}`;
    $("launchDesktopStatusText").textContent = !state
      ? msg("检测中")
      : deskRunning
        ? msg("运行中 · 强制 {gwPort} 网关", { gwPort })
        : deskInstalled
          ? msg("已安装 · 强制 {gwPort} 网关", { gwPort })
          : msg("未安装 Claude.app");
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
    btn.textContent = msg("恢复放行");
    btn.className = "launch-primary-btn is-resume";
    btn.disabled = false;
  } else if (!gate.open && (exitLease.probing || !state)) {
    btn.dataset.action = "probing";
    btn.textContent = msg("校验中...");
    btn.className = "launch-primary-btn";
    btn.disabled = true;
  } else if (!gate.open) {
    const needsExit = gate.code === "exit_not_selected";
    btn.dataset.action = needsExit ? "select-exit" : "route";
    btn.textContent = needsExit ? msg("选择出口节点") : msg("查看路由");
    btn.className = "launch-primary-btn is-guarded";
    btn.disabled = false;
  } else if (selectedLaunchTarget === "cli") {
    btn.dataset.action = "cli";
    btn.textContent = msg("启动 Claude Code");
    btn.className = "launch-primary-btn";
    btn.disabled = false;
  } else if (selectedLaunchTarget === "browser") {
    btn.dataset.action = "browser";
    btn.textContent = msg("启动隔离浏览器");
    btn.className = "launch-primary-btn";
    btn.disabled = false;
  } else {
    btn.dataset.action = "desktop";
    btn.textContent = deskInstalled ? msg("启动 Desktop") : msg("未安装");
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
      ? msg("已绕过 ({physicalInterface})", { physicalInterface: core.physicalInterface })
      : msg("运行中 ({value})", { value: tun?.iface || "utun" });
    tunEl.className = `health-v ${bypassed ? "is-ok" : "is-warn"}`;
    tunEl.title = engineText(tun?.reason) || engineText(core.ifaceBindReason) || "";
  } else if (tun?.partial || core.tunPartial) {
    tunEl.textContent = msg("VPN 兼容 ({value})", { value: tun?.iface || "utun" });
    tunEl.className = "health-v is-ok";
    tunEl.title = engineText(tun?.reason) || "";
  } else if (tun) {
    tunEl.textContent = msg("未开启");
    tunEl.className = "health-v is-ok";
    tunEl.title = engineText(tun.reason) || "";
  } else {
    tunEl.textContent = msg("待检测");
    tunEl.className = "health-v";
  }

  // 2. UDP / STUN
  const udpEl = $("healthUdpVal");
  const udp = health.udpLeaks;
  if (!udp) {
    udpEl.textContent = msg("待检测");
    udpEl.className = "health-v";
  } else if (udp.stunDetected) {
    udpEl.textContent = msg("检测到 STUN UDP");
    udpEl.className = "health-v is-fail";
  } else if (udp.udpDetected) {
    udpEl.textContent = msg("有常规 UDP · 无 STUN");
    udpEl.className = "health-v is-warn";
  } else {
    udpEl.textContent = msg("无 STUN 泄露");
    udpEl.className = "health-v is-ok";
  }

  // 3. Claude Desktop
  const deskEl = $("healthDesktopVal");
  const desk = health.desktop;
  if (!desk) {
    const inst = state.claudeInstalled?.claudeDesktop;
    deskEl.textContent = inst ? msg("已安装") : msg("未安装");
    deskEl.className = "health-v";
  } else if (!desk.installed) {
    deskEl.textContent = msg("未安装");
    deskEl.className = "health-v is-ok";
  } else if (desk.running) {
    deskEl.textContent = desk.hasSafeStorage ? msg("运行中 · 已登录") : msg("运行中");
    deskEl.className = "health-v is-warn";
  } else {
    deskEl.textContent = desk.hasSafeStorage ? msg("未运行 · 有本机存储") : msg("已安装 · 未运行");
    deskEl.className = "health-v";
  }

  // 4. Mihomo Kernel
  const kerEl = $("healthKernelVal");
  const ker = health.kernel;
  if (ker?.ready) {
    const srcMap = {
      bundled: msg("内置"),
      "clash-verge": "Clash Verge",
      "clash-verge-alpha": "Clash Verge",
      env: msg("自定义"),
      homebrew: "Homebrew",
      system: msg("系统")
    };
    const srcLabel = srcMap[ker.source] || ker.source || msg("就绪");
    const verShort = (ker.version || "").replace(/^Mihomo\s+Meta\s+/i, "").split(/\s+/)[0] || "";
    kerEl.textContent = verShort ? `${verShort} · ${srcLabel}` : msg("已就绪 · {srcLabel}", { srcLabel });
    kerEl.className = "health-v is-ok";
    kerEl.title = ker.path || "";
  } else if (core.online) {
    kerEl.textContent = `${core.version || msg("在线")} · ${core.kernelSource || msg("独立核心")}`;
    kerEl.className = "health-v is-ok";
  } else {
    kerEl.textContent = ker?.error ? msg("未就绪") : msg("待检测");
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
    badge.textContent = msg("待运行");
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
    badge.textContent = msg("{failCount} 项异常{value}{latency}", { failCount, value: warnCount ? msg(" · {warnCount} 提醒", { warnCount }) : "", latency });
    badge.className = "status-pill fail";
    navDot.classList.remove("hidden", "is-warn");
  } else if (tiers.actionable.length > 0) {
    badge.textContent = msg("{count} 项需处理{latency}", { count: tiers.actionable.length, latency });
    badge.className = "status-pill warn";
    navDot.classList.remove("hidden");
    navDot.classList.add("is-warn");
  } else {
    badge.textContent = msg("全部通过{latency}", { latency });
    badge.className = "status-pill ok";
    navDot.classList.add("hidden");
  }

  const markChar = (st) => (st === "pass" ? "✓" : st === "fail" ? "✗" : st === "warn" ? "!" : "i");
  const renderRow = (c) => {
    const st = ["pass", "warn", "fail", "info"].includes(c.status) ? c.status : "info";
    const actionBtn = c.action?.kind
      ? `<button type="button" class="btn-subtle btn-xs" data-audit-action="${escapeHtml(c.action.kind)}">${escapeHtml(c.action.kind === "lock-webrtc" ? msg("前往浏览器设置") : engineText(c.action.label) || msg("一键修复"))}</button>`
      : "";
    return `
      <li class="tier-row">
        <div class="tier-row-main">
          <span class="audit-mark ${st}">${markChar(st)}</span>
          <div class="tier-row-text">
            <span class="tier-row-name">${escapeHtml(engineText(c.name))}</span>
            <span class="tier-row-detail">${escapeHtml(engineText(c.detail))}</span>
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
          <span>${escapeHtml(msg("需处理（{count}）", { count: tiers.actionable.length }))}</span>
          <span>${escapeHtml(msg("支持一键修复"))}</span>
        </div>
        <ul class="tier-list">${tiers.actionable.map(renderRow).join("")}</ul>
      </div>
    `);
  }

  if (tiers.hardened.length > 0) {
    parts.push(`
      <div class="tier-box tier-hardened">
        <div class="tier-head">
          <span>${escapeHtml(msg("已加固（{count}）", { count: tiers.hardened.length }))}</span>
          <span>${escapeHtml(msg("实测通过"))}</span>
        </div>
        <ul class="tier-list">${tiers.hardened.map(renderRow).join("")}</ul>
      </div>
    `);
  }

  if (tiers.boundary.length > 0) {
    parts.push(`
      <div class="tier-box tier-boundary">
        <div class="tier-head">
          <span>${escapeHtml(msg("能力边界（{count}）", { count: tiers.boundary.length }))}</span>
          <span>${escapeHtml(msg("透明告知"))}</span>
        </div>
        <ul class="tier-list">${tiers.boundary.map(renderRow).join("")}</ul>
      </div>
    `);
  }

  container.innerHTML = parts.length
    ? parts.join("")
    : `<div class="empty-compact">${escapeHtml(msg("体检未返回检查项。"))}</div>`;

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
  showInlineFeedback("auditActionFeedback", "info", msg("正在执行修复操作..."));
  await withBusyButton(btn, msg("处理中..."), async () => {
    let res = { ok: false, error: msg("未知操作：{kind}", { kind }) };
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
          ? msg("快照已保存（当前处于手动暂停状态，恢复后将验证出口）。")
          : msg("已验证出口并同步节点快照。"),
        reanchor: msg("已重新锚定出口：{value} ({value2})", { value: res.ip || "-", value2: res.country || "-" }),
        "install-kernel": msg("已安装内置 Mihomo 内核。")
      };
      const feedbackText = okMsgMap[kind] || msg("修复完成。");
      showInlineFeedback("auditActionFeedback", "ok", feedbackText);
      showToast(feedbackText, "ok");
      await fetchState();
      const freshAudit = await apiPost("/api/test/audit");
      if (freshAudit && (Array.isArray(freshAudit.checks) || freshAudit.tiers)) {
        renderAuditResult(freshAudit, true);
      }
    } else {
      const err = engineText(res.error) || msg("执行失败");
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
    badge.textContent = msg("待诊断");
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
  badge.textContent = metaParts.join(" · ") || msg("已完成");
  badge.className = `status-pill ${!diag.blocker ? "ok" : blockerLayer?.status === "fail" ? "fail" : "warn"}`;

  // UA Control Experiment Strip
  const uv = diag.uaVerdict || {};
  const bStatus = uv.browserStatus ?? uv.browser;
  const cStatus = uv.cliStatus ?? uv.cli;
  const bLabel = bStatus != null ? `${bStatus}${uv.browserChallenged ? msg(" 挑战") : ""}` : msg("未测");
  const cLabel = cStatus != null ? `${cStatus}${uv.cliChallenged ? msg(" 挑战") : ""}` : msg("未测");
  const bPillCls = uv.browserChallenged ? "warn" : bStatus && bStatus < 400 ? "ok" : "";
  const cPillCls = uv.cliChallenged ? "warn" : cStatus && cStatus < 400 ? "ok" : "";

  const uaStripHtml = `
    <div class="ua-strip ${uv.uaDecidesResult ? "is-ua-blocker" : ""}">
      <div class="ua-compare">
        <strong>${escapeHtml(msg("UA 对照实验"))}</strong>
        <span class="ua-box">
          <span>${escapeHtml(msg("浏览器 UA"))}</span>
          <span class="status-pill ${bPillCls}">${escapeHtml(bLabel)}</span>
        </span>
        <span class="ua-vs">vs</span>
        <span class="ua-box">
          <span>CLI UA</span>
          <span class="status-pill ${cPillCls}">${escapeHtml(cLabel)}</span>
        </span>
      </div>
      <div class="ua-verdict-text">${escapeHtml(engineText(uv.summary) || msg("已完成 UA 对照检测"))}</div>
    </div>
  `;

  const layerStatusText = (st) => {
    if (st === "ok") return { label: msg("正常"), cls: "ok" };
    if (st === "warn") return { label: msg("提醒"), cls: "warn" };
    if (st === "fail") return { label: msg("阻断"), cls: "fail" };
    return { label: msg("未知"), cls: "" };
  };

  const layersHtml = `
    <div class="diag-layers-grid">
      ${diag.layers.map((l) => {
        const meta = layerStatusText(l.status);
        const cardCls = l.status === "fail" ? "is-fail" : l.status === "warn" ? "is-warn" : l.status === "ok" ? "is-ok" : "";
        return `
          <div class="diag-layer-card ${cardCls}">
            <div class="diag-layer-top">
              <span class="diag-layer-label">${escapeHtml(engineText(l.label) || l.id)}</span>
              <span class="status-pill ${meta.cls}">${meta.label}</span>
            </div>
            <div class="diag-layer-detail">${escapeHtml(engineText(l.detail) || "-")}</div>
            ${engineText(l.note) ? `<div class="diag-layer-note">${escapeHtml(engineText(l.note))}</div>` : ""}
          </div>
        `;
      }).join("")}
    </div>
  `;

  const unverified = Array.isArray(diag.unverified) ? diag.unverified : [];
  const boundaryHtml = unverified.length
    ? `
      <details class="boundary-details">
        <summary>${escapeHtml(msg("诊断边界说明（未实测项 · {count} 条）", { count: unverified.length }))}</summary>
        <ul>${unverified.map((u) => `<li>${escapeHtml(engineText(u))}</li>`).join("")}</ul>
      </details>
    `
    : "";

  container.innerHTML = `
    <div class="diag-headline ${headlineCls}">
      <span>${escapeHtml(engineText(diag.headline) || msg("诊断完成"))}</span>
      ${diag.blocker ? `<span class="status-pill ${blockerLayer?.status === "fail" ? "fail" : "warn"}">${escapeHtml(msg("归因："))}${escapeHtml(engineText(blockerLayer?.label) || diag.blocker)}</span>` : `<span class="status-pill ok">${escapeHtml(msg("四层畅通"))}</span>`}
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
  const info = NODE_KIND_LABEL[hit?.kind] || { text: hit ? msg("节点") : nodeName ? msg("自定义") : msg("未选择"), cls: "chip-neutral" };
  badge.textContent = msg(info.text);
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

  countChip.textContent = sources.length ? msg("已发现 {count} 个客户端", { count: sources.length }) : msg("未检测到配置");
  countChip.className = `chip ${sources.length ? "chip-ok" : "chip-warn"}`;

  // Populate App Source dropdown (skip while focused)
  if (force || document.activeElement !== appSelect) {
    const opts = [
      { value: "auto", label: sources.length ? msg("自动识别 ({appName})", { appName: sources[0].appName }) : msg("自动识别 (auto)") }
    ];
    for (const s of sources) {
      opts.push({
        value: s.appId,
        label: msg("{appName} ({nodeCount} 节点)", { appName: s.appName, nodeCount: s.nodeCount })
      });
    }
    if (!isolated) {
      opts.splice(0, opts.length, { value: "clash-verge", label: msg("Clash Verge（兼容模式）") });
    } else if (currentApp !== "auto" && !opts.some((o) => o.value === currentApp)) {
      opts.push({ value: currentApp, label: SETUP_CUSTOM_SOURCES[currentApp] ? msg("{value}（已导入）", { value: msg(SETUP_CUSTOM_SOURCES[currentApp]) }) : currentApp });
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

    const placeholder = currentNode ? msg("清除已选出口") : msg("请选择出口节点");
    const nodeOpts = [`<option value="" ${currentNode ? "" : "disabled"}>${escapeHtml(placeholder)}</option>`];
    const hasCurrent = sorted.some((n) => n.name === currentNode);
    if (currentNode && !hasCurrent) {
      nodeOpts.push(`<option value="${escapeHtml(currentNode)}">${escapeHtml(msg("[当前] "))}${escapeHtml(currentNode)}</option>`);
    }
    for (const n of sorted) {
      const kLabel = msg(NODE_KIND_LABEL[n.kind]?.text || "") || msg("节点");
      const suffix = n.serverMasked ? ` · ${n.serverMasked}` : "";
      nodeOpts.push(`<option value="${escapeHtml(n.name)}">[${kLabel}] ${escapeHtml(n.name)}${escapeHtml(suffix)}</option>`);
    }
    nodeOpts.push(`<option value="__custom__">${escapeHtml(msg("手动输入节点名..."))}</option>`);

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
      showToast(msg("已扫描到 {value} 个代理客户端", { value: res.sources?.length || 0 }), "ok");
    }
  } else if (!silent) {
    showToast(engineText(res?.error) || msg("扫描代理来源失败"), "error");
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
    listEl.innerHTML = `<div class="empty-compact">${escapeHtml(msg("当前筛选条件下暂无日志记录"))}</div>`;
    return;
  }

  listEl.innerHTML = filtered.map((ev) => `
    <div class="log-row ${ev.action === "blocked" ? "is-blocked" : ""}">
      <div class="log-top">
        <div class="log-tags">
          <span class="badge ${ev.action === "blocked" ? "badge-blocked" : "badge-allowed"}">
            ${ev.action === "blocked" ? msg("已阻止") : msg("家宽放行")}
          </span>
          <span class="badge badge-neutral">${escapeHtml(ev.client || msg("系统"))}</span>
          <span class="badge badge-neutral">${escapeHtml(ev.protocol || "-")}</span>
          <span class="log-target">${escapeHtml(ev.target || "-")}</span>
        </div>
        <span class="log-time">${formatTime(ev.timestamp)}</span>
      </div>
      <div class="log-reason">${escapeHtml(ev.reason)}</div>
      <div class="log-meta">
        <span>${escapeHtml(msg("路径 "))}${escapeHtml(ev.attemptedRoute || "-")} → ${escapeHtml(ev.actualRoute || "-")} · ${escapeHtml(ev.rule || "-")}</span>
        ${ev.action === "blocked" && ev.hostOnly ? `<button type="button" class="btn-subtle btn-xs" data-allow-host="${escapeHtml(ev.hostOnly)}">${escapeHtml(msg("加白名单"))}</button>` : ""}
      </div>
    </div>
  `).join("");

  listEl.querySelectorAll("[data-allow-host]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const host = btn.dataset.allowHost;
      const res = await apiPost("/api/domains", { domain: host });
      if (res.ok) {
        showToast(msg("已将 {host} 加入家宽白名单", { host }), "ok");
        await fetchState();
      } else {
        showToast(engineText(res.error) || msg("添加失败"), "error");
      }
    });
  });
}

/* ==================== Main State Renderer ==================== */
let lastStateStart = null;
let lastStateRevision = 0;

function renderState(state, relocalize = false) {
  if (!state) return;
  const started = state.stats?.startedAt ?? null;
  if (!relocalize && Number.isFinite(state.revision)) {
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
  configNotice.textContent = showConfigStatus ? engineText(configStatus.reason) : "";
  onSetupState(state);
  if (config.useIsolatedCore === false) pendingProxySource = null;

  // Brand tooltip
  $("brandMark").title = `ClaudeGuard v${state.version || "2.1"}`;

  // Topbar: Mask & Emergency Pause
  $("btnMaskToggle").classList.toggle("active", Boolean(config.maskSensitive));
  $("maskLabel").textContent = config.maskSensitive ? msg("已打码") : msg("打码");

  const pauseBtn = $("btnEmergencyPause");
  pauseBtn.classList.toggle("btn-danger-active", Boolean(config.manualPaused));
  $("pauseDot").className = `dot ${config.manualPaused ? "dot-red" : gate.open ? "dot-green" : "dot-amber"}`;
  $("pauseLabel").textContent = config.manualPaused ? msg("已熔断 · 恢复") : msg("紧急暂停");

  // Subheader
  $("coreModeChip").textContent = config.useIsolatedCore
    ? (core.physicalInterface
        ? `${core.physicalInterface}${core.tunActive && core.ifaceBindActive ? msg(" · 绕过 TUN") : ""}`
        : msg("独立核心"))
    : msg("Clash 兼容");
  $("modeBadge").textContent = config.strictMode ? msg("严格白名单") : msg("兼容模式");

  const liveDot = $("liveStatusDot");
  const liveText = $("liveStatusText");
  const gatePill = $("gatePill");

  if (configStatus && configStatus.code.startsWith("config_")) {
    liveDot.className = "dot dot-red";
    liveText.textContent = engineText(configStatus.reason);
    gatePill.textContent = msg("已阻断");
    gatePill.className = "gate-pill gate-closed";
  } else if (config.manualPaused) {
    liveDot.className = "dot dot-red";
    liveText.textContent = msg("已紧急暂停外网，所有活跃隧道已切断");
    gatePill.textContent = msg("已熔断");
    gatePill.className = "gate-pill gate-closed";
  } else if (gate.open) {
    liveDot.className = "dot dot-green";
    const ip = exitLease.obs?.ip || "-";
    const country = exitLease.obs?.country || "-";
    const tz = exitLease.obs?.timezone ? ` · ${exitLease.obs.timezone}` : "";
    liveText.textContent = msg("{ip} ({country}{tz}) · 租约 {value}s", { ip, country, tz, value: exitLease.leaseRemainingSec ?? 0 });
    gatePill.textContent = msg("已放行");
    gatePill.className = "gate-pill gate-open";
  } else if (exitLease.probing) {
    liveDot.className = "dot dot-amber";
    liveText.textContent = msg("正在执行出口 IP 与非大陆校验...");
    gatePill.textContent = msg("校验中");
    gatePill.className = "gate-pill gate-pending";
  } else {
    liveDot.className = "dot dot-red";
    const shortReason = String(engineText(gate.reason) || msg("等待验证")).split(/[:：]/)[0];
    liveText.textContent = msg("Fail-Closed 阻断 · {shortReason}", { shortReason });
    gatePill.textContent = msg("已阻断");
    gatePill.className = "gate-pill gate-closed";
  }
  liveText.title = engineText(gate.reason) || engineText(exitLease.verdict?.reason) || liveText.textContent;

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
  $("btnToggleStrictCenter").textContent = `${config.strictMode ? msg("严格白名单") : msg("兼容模式")} ›`;

  // Hero chips
  const heroCoreChip = $("heroCoreChip");
  if (config.useIsolatedCore) {
    heroCoreChip.textContent = core.online
      ? msg("独立核心 {value}", { value: core.version ? core.version.split(/\s+/)[0] : msg("在线") })
      : msg("独立核心离线");
    heroCoreChip.className = `chip chip-mono ${core.online ? "chip-ok" : "chip-fail"}`;
  } else {
    heroCoreChip.textContent = msg("Clash 兼容模式");
    heroCoreChip.className = "chip chip-neutral";
  }

  const heroTunChip = $("heroTunChip");
  if (core.tunActive) {
    heroTunChip.classList.remove("hidden");
    heroTunChip.textContent = core.ifaceBindActive ? msg("TUN 已绕过") : msg("TUN 活跃");
    heroTunChip.className = `chip ${core.ifaceBindActive ? "chip-ok" : "chip-warn"}`;
  } else if (core.tunPartial) {
    heroTunChip.classList.remove("hidden");
    heroTunChip.textContent = msg("VPN 兼容");
    heroTunChip.className = "chip chip-info";
  } else {
    heroTunChip.classList.add("hidden");
  }

  // Node 1: Clients
  const activeClients = runtime.activeClients?.length
    ? runtime.activeClients.slice(0, 3).join(" · ")
    : msg("隔离浏览器 · CLI · Desktop");
  $("clientSubText").textContent = activeClients;
  $("clientSubText").title = activeClients;
  $("clientTunnelChip").textContent = msg("{value} 活跃隧道", { value: state.activeTunnelsCount ?? 0 });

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
  const nodeNameDisplay = nodeName ? `${nodeName}${serverMask ? ` (${serverMask})` : ""}` : msg("请选择出口节点");
  $("exitNodeName").textContent = nodeNameDisplay;
  $("exitNodeName").title = nodeNameDisplay;
  $("exitProtoChip").textContent = config.useIsolatedCore ? `:${corePort}` : "Clash";

  const physChip = $("physIfaceChip");
  if (config.useIsolatedCore) {
    if (core.ifaceBindActive && core.physicalInterface) {
      physChip.textContent = `${core.physicalInterface}${core.tunActive ? msg(" · 绕过TUN") : ""}`;
      physChip.className = "mini-chip chip-ok";
    } else if (core.physicalInterface) {
      physChip.textContent = msg("{physicalInterface} · 未绑", { physicalInterface: core.physicalInterface });
      physChip.className = "mini-chip";
    } else {
      physChip.textContent = msg("默认路由");
      physChip.className = "mini-chip";
    }
    physChip.title = engineText(core.ifaceBindReason) || core.hardwarePort || "";
  } else {
    physChip.textContent = msg("跟随 Clash");
    physChip.className = "mini-chip";
  }

  const singleProxy = config.useIsolatedCore && core.relayRequired === false;
  const relayName = config.useIsolatedCore ? core.relayGroupNow : runtime.dialerProxyNow;
  $("dialerGroupChip").textContent = singleProxy ? msg("普通代理 · 无中转") : msg("中转 {value}", { value: relayName || "-" });
  $("dialerGroupChip").title = singleProxy ? "" : relayName || "";

  const obs = exitLease.obs;
  const anchorEl = $("exitAnchorText");
  if (obs?.ip) {
    const tzPart = obs.timezone ? ` · ${obs.timezone}` : "";
    const modeTag = config.exitPolicy?.mode === "static"
      ? (config.exitPolicy.expectedIp === obs.ip ? msg("锚定") : msg("漂移"))
      : msg("动态");
    anchorEl.textContent = `${modeTag} · ${obs.ip} (${obs.country || "-"}${tzPart})`;
  } else if (config.exitPolicy?.expectedIp) {
    anchorEl.textContent = msg("锚点 {expectedIp} ({value}) · 待复检", { expectedIp: config.exitPolicy.expectedIp, value: config.exitPolicy.expectedCountry || "-" });
  } else {
    anchorEl.textContent = engineText(exitLease.error) || msg("出口待检测");
  }
  anchorEl.title = anchorEl.textContent;

  // KPI Row (4 tiles)
  const leaseEl = $("statLease");
  if (gate.open) {
    leaseEl.textContent = `${exitLease.leaseRemainingSec ?? 0}s`;
    leaseEl.className = "kpi-value kpi-ok";
  } else if (exitLease.probing) {
    leaseEl.textContent = msg("检测中");
    leaseEl.className = "kpi-value kpi-warn";
  } else {
    leaseEl.textContent = msg("关闭");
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
    traceList.innerHTML = `<li class="trace-empty">${escapeHtml(msg("暂无最近动态"))}</li>`;
  } else {
    traceList.innerHTML = recent.map((ev) => `
      <li class="trace-item">
        <span class="dot ${ev.action === "blocked" ? "dot-red" : "dot-green"}"></span>
        <span class="badge ${ev.action === "blocked" ? "badge-blocked" : "badge-allowed"}">${ev.action === "blocked" ? msg("拦截") : msg("放行")}</span>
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
  $("whitelistCountBadge").textContent = msg("{count} 域名", { count: chainDomains.length });
  $("devToolCountBadge").textContent = msg("{count} 域名", { count: devToolDomains.length });
  $("cfgAllowDevToolsRules").checked = Boolean(config.allowDevToolDomains);

  const chipsEl = $("domainChips");
  const domainsKey = JSON.stringify(chainDomains);
  if (domainsKey !== lastChainDomainsKey) {
    lastChainDomainsKey = domainsKey;
    chipsEl.innerHTML = chainDomains.map((d) => `
      <span class="domain-chip">
        <span>${escapeHtml(d)}</span>
        <button type="button" title="${escapeHtml(msg("移除"))}" data-remove-domain="${escapeHtml(d)}">&times;</button>
      </span>
    `).join("");
    chipsEl.querySelectorAll("[data-remove-domain]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const dom = btn.dataset.removeDomain;
        const res = await apiPost("/api/domains", { domain: dom, remove: true });
        if (res.ok) {
          showToast(msg("已移除 {dom}", { dom }), "ok");
          await fetchState();
        } else {
          showToast(engineText(res.error) || msg("移除失败"), "error");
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
  $("btnSaveScript").title = clashMeta.scriptJsExists ? "" : msg("未找到 Clash Verge 的 Script.js");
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
    $("edgePolicyPill").textContent = edgeLocked ? msg("Edge 已锁定") : msg("Edge 默认");
    $("edgePolicyPill").className = `status-pill ${edgeLocked ? "ok" : ""}`;
    $("chromePolicyPill").textContent = chromeLocked ? msg("Chrome 已锁定") : msg("Chrome 默认");
    $("chromePolicyPill").className = `status-pill ${chromeLocked ? "ok" : ""}`;
  }

  // ========== TAB 4: Logs ==========
  renderLogs(events);

  // ========== TAB 5: Settings ==========
  $("cfgUseIsolatedCore").checked = Boolean(config.useIsolatedCore);
  const importedSource = ["yaml", "manual", "local"].includes(config.proxySourceApp);
  $("btnSyncCoreSettings").disabled = !config.useIsolatedCore || importedSource;
  $("btnSyncCoreSettings").title = importedSource ? msg("导入的节点不会自动同步，请使用出口向导重新导入") : "";

  const coreChip = $("coreRuntimeChip");
  if (core.online) {
    const topology = core.relayRequired === false ? msg("普通代理") : msg("{value} 中转", { value: core.relayCount ?? 0 });
    coreChip.textContent = msg("在线 · {topology} · {value}", { topology, value: formatTime(core.snapshotImportedAt) || msg("已就绪") });
    coreChip.className = "status-pill ok";
  } else if (core.lockHeldByOther) {
    coreChip.textContent = msg("实例锁被占用");
    coreChip.className = "status-pill warn";
  } else {
    coreChip.textContent = core.error ? msg("异常") : msg("未启动");
    coreChip.className = "status-pill fail";
    coreChip.title = engineText(core.error) || "";
  }

  // Kernel chip & button
  const ker = health.kernel || proxySourcesCache?.kernel;
  const kChip = $("kernelStatusChip");
  const kBtn = $("btnInstallKernel");
  if (ker?.ready) {
    const srcMap = {
      bundled: msg("内置"),
      "clash-verge": "Clash Verge",
      "clash-verge-alpha": "Clash Verge",
      env: msg("环境变量"),
      homebrew: "Homebrew",
      system: msg("系统")
    };
    const ver = (ker.version || "").replace(/^Mihomo\s+Meta\s+/i, "").split(/\s+/)[0] || "";
    kChip.textContent = `${ver ? ver + " · " : ""}${srcMap[ker.source] || ker.source || msg("就绪")}`;
    kChip.className = "status-pill ok";
    kChip.title = ker.path || "";
    if (!kBtn.disabled) {
      kBtn.textContent = ker.source === "bundled" ? msg("重装内置内核") : msg("下载内置内核");
    }
  } else if (core.online) {
    kChip.textContent = `${core.version || msg("已就绪")} · ${core.kernelSource || msg("独立")}`;
    kChip.className = "status-pill ok";
  } else {
    kChip.textContent = msg("未就绪");
    kChip.className = "status-pill fail";
    if (!kBtn.disabled) kBtn.textContent = msg("下载内置内核");
  }

  // Proxy sources dropdowns
  populateProxySourceControls();

  // Physical NIC bind segmented control
  setSegmentedValue("segBindIface", config.bindPhysicalIfaceMode || "auto");
  const nicChip = $("nicBindStatusChip");
  if (core.ifaceBindActive && core.physicalInterface) {
    nicChip.textContent = `${core.physicalInterface}${core.tunActive ? msg(" · 绕过 TUN") : msg(" · 已绑定")}`;
    nicChip.className = "chip chip-mono chip-ok";
  } else if (core.tunPartial) {
    nicChip.textContent = msg("VPN 兼容 · 不绑口");
    nicChip.className = "chip chip-info";
  } else if (config.bindPhysicalIfaceMode === "off") {
    nicChip.textContent = msg("已关闭");
    nicChip.className = "chip chip-neutral";
  } else {
    nicChip.textContent = core.physicalInterface || msg("默认路由");
    nicChip.className = "chip chip-mono";
  }
  nicChip.title = engineText(core.ifaceBindReason) || "";

  // Exit anchoring
  setSegmentedValue("segExitMode", config.exitPolicy?.mode || "static");
  const expIp = config.exitPolicy?.expectedIp;
  const expCountry = config.exitPolicy?.expectedCountry;
  const anchorChip = $("anchorValueChip");
  if (expIp) {
    anchorChip.textContent = `${expIp} · ${expCountry || "-"}`;
    anchorChip.className = `chip chip-mono ${gate.open ? "chip-ok" : "chip-warn"}`;
  } else {
    anchorChip.textContent = msg("未绑定");
    anchorChip.className = "chip chip-warn";
  }
  const cnCount = exitLease.mainlandDb?.rangesCount || 0;
  $("cnCidrChip").textContent = cnCount ? msg("{value} 条 CN 网段", { value: cnCount.toLocaleString(language()) }) : msg("CN 网段硬拦截");

  // Hardening switches
  $("cfgStrictMode").checked = Boolean(config.strictMode);
  $("cfgHardenCliEnv").checked = config.hardenCliEnv !== false;
  $("cfgDisableTelemetry").checked = config.disableNonEssentialTraffic !== false;
  $("cfgRelayUpdateDownloads").checked = config.relayUpdateDownloads !== false;
  $("cfgAllowLocalMcp").checked = Boolean(config.allowLocalMcp);
  $("cfgAutoKill").checked = Boolean(config.autoKillBypass);
  $("cfgMaskSensitive").checked = Boolean(config.maskSensitive);

  // The box is a <pre>, which the locale module leaves alone, so its placeholder is written here.
  $("claudeCodeCmd").textContent = state.cliLaunchCommand || msg("加载中…");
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
    showToast(msg("状态已刷新"));
  } finally {
    setTimeout(() => btn.classList.remove("is-spinning"), 350);
  }
});

$("btnEmergencyPause").addEventListener("click", async () => {
  if (!appState) return;
  const nextPaused = !appState.config.manualPaused;
  const res = await apiPost("/api/pause", { paused: nextPaused });
  if (res.ok) {
    showToast(nextPaused ? msg("已触发紧急熔断") : msg("已恢复外网校验"), nextPaused ? "error" : "ok");
  } else {
    showToast(engineText(res.error) || msg("暂停状态未保存"), "error");
  }
  await fetchState();
});

$("btnMaskToggle").addEventListener("click", async () => {
  if (!appState) return;
  const res = await apiPost("/api/config", { maskSensitive: !appState.config.maskSensitive });
  if (!res.ok) showToast(engineText(res.error) || msg("配置保存失败"), "error");
  await fetchState();
});

$("btnToggleStrictCenter").addEventListener("click", async () => {
  if (!appState) return;
  const next = !appState.config.strictMode;
  const res = await apiPost("/api/config", { strictMode: next });
  if (res.ok) showToast(next ? msg("已切换至严格白名单模式") : msg("已切换至兼容模式"));
  else showToast(engineText(res.error) || msg("配置保存失败"), "error");
  await fetchState();
});

// Tab 1 quick actions
$("btnTestExit").addEventListener("click", async () => {
  const btn = $("btnTestExit");
  await withBusyButton(btn, msg("复检中..."), async () => {
    showInlineFeedback("overviewFeedback", "info", msg("正在通过守卫核心实测出口 IP 与非大陆锚点..."));
    const res = await apiPost("/api/test/exit");
    if (res.ok) {
      showInlineFeedback(
        "overviewFeedback",
        "ok",
        msg("出口通过 ({value}ms)：{value2} · {value3} · {value4} ({value5})", { value: res.latencyMs ?? "-", value2: res.ip || "-", value3: res.loc || "-", value4: res.timezone || "-", value5: res.source || "-" })
      );
    } else {
      showInlineFeedback("overviewFeedback", "error", msg("出口未通过：{value}", { value: engineText(res.error) || msg("校验失败") }));
    }
    await fetchState();
  });
});

async function handleSyncCore(btn, feedbackId) {
  await withBusyButton(btn, msg("同步中..."), async () => {
    showInlineFeedback(feedbackId, "info", msg("正在导入节点快照、启动核心并验证出口..."));
    const res = await apiPost("/api/core/sync");
    if (res.ok) {
      const relays = res.isolatedCore?.relayRequired === false ? msg("普通代理") : msg("{value} 个中转", { value: res.isolatedCore?.relayCount ?? 0 });
      if (res.status === "paused_pending") {
        const feedbackText = msg("快照已保存（{relays}，当前处于手动暂停状态，恢复后将校验出口）", { relays });
        showInlineFeedback(feedbackId, "info", feedbackText);
        showToast(feedbackText, "info");
      } else {
        const feedbackText = msg("出口验证通过，快照已同步（{relays} · {value}）", { relays, value: res.isolatedCore?.physicalInterface || msg("默认路由") });
        showInlineFeedback(feedbackId, "ok", feedbackText);
        showToast(feedbackText, "ok");
      }
    } else {
      showInlineFeedback(feedbackId, "error", msg("同步失败（已保留旧快照）：{value}", { value: engineText(res.error) || msg("未知错误") }));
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
      await withBusyButton(btn, msg("恢复中..."), async () => {
        const res = await apiPost("/api/pause", { paused: false });
        if (res.ok) {
          showLaunchFeedback("ok", msg("已恢复外网校验，正在刷新出口租约..."));
          showToast(msg("已恢复外网校验"), "ok");
        } else {
          showLaunchFeedback("error", engineText(res.error) || msg("恢复失败"));
        }
        await fetchState();
      });
      return;
    }

    await withBusyButton(btn, msg("启动中..."), async () => {
      if (action === "cli") {
        const workDir = ($("claudeWorkDirInput")?.value || "").trim();
        const res = await apiPost("/api/launch-claude-code", { workDir });
        showLaunchFeedback(
          res.ok ? "ok" : "error",
          res.ok ? msg("已在终端启动 Claude Code（目录：{value}）", { value: res.workDir || "~" }) : (engineText(res.error) || msg("启动失败"))
        );
      } else if (action === "browser") {
        const res = await apiPost("/api/launch-isolated-browser", { browser: selectedLaunchBrowser });
        showLaunchFeedback(
          res.ok ? "ok" : "error",
          res.ok ? msg("已启动隔离 {browser}（{language} · TZ={timezone}）", { browser: res.browser || selectedLaunchBrowser, language: res.language || "-", timezone: res.timezone || "-" }) : (engineText(res.error) || msg("启动失败"))
        );
      } else if (action === "desktop") {
        const res = await apiPost("/api/launch-claude-desktop");
        showLaunchFeedback(
          res.ok ? "ok" : "error",
          res.ok ? msg("已安全启动 Claude Desktop{value}", { value: res.restarted ? msg("（已重启旧实例）") : "" }) : (engineText(res.error) || msg("启动失败"))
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
  await withBusyButton(btn, msg("体检中..."), async () => {
    lastAuditKey = "";
    $("auditTiersContainer").innerHTML = `<div class="empty-compact">${escapeHtml(msg("正在执行三档安全体检（双源出口、UDP/IPv6、环境加固与边界检查）..."))}</div>`;
    const res = await apiPost("/api/test/audit");
    if (res && (Array.isArray(res.checks) || res.tiers)) {
      renderAuditResult(res, true);
    } else {
      $("auditTiersContainer").innerHTML = `<div class="empty-compact">${escapeHtml(msg("体检失败："))}${escapeHtml(engineText(res?.error) || msg("未知错误"))}</div>`;
    }
    await fetchState();
  });
});

$("btnRunDiagnose").addEventListener("click", async () => {
  const btn = $("btnRunDiagnose");
  await withBusyButton(btn, msg("诊断中..."), async () => {
    lastDiagnoseKey = "";
    $("diagnoseResultContainer").innerHTML = `<div class="empty-compact">${escapeHtml(msg("正在通过守卫出口并行探测网络信誉、UA 对照实验、账号与额度..."))}</div>`;
    const res = await apiPost("/api/test/diagnose");
    if (res && res.ok && Array.isArray(res.layers)) {
      renderDiagnoseResult(res, true);
    } else {
      $("diagnoseResultContainer").innerHTML = `<div class="inline-feedback is-error">${escapeHtml(msg("诊断失败："))}${escapeHtml(engineText(res?.error) || msg("核心未就绪或网络超时"))}</div>`;
    }
    await fetchState();
  });
});

$("btnCopyDiagSummary").addEventListener("click", async () => {
  const ok = await copyText(JSON.stringify(appState?.diagnostic || {}, null, 2));
  showToast(ok ? msg("已复制安全摘要") : msg("复制失败"), ok ? "ok" : "error");
});

// Tab 3: Rules
async function handleAddDomain() {
  const input = $("newDomainInput");
  const dom = input.value.trim();
  if (!dom) return;
  const res = await apiPost("/api/domains", { domain: dom });
  if (res.ok) {
    input.value = "";
    showToast(msg("已添加白名单：{dom}", { dom }), "ok");
    await fetchState();
  } else {
    showInlineFeedback("rulesFeedback", "error", msg("添加失败：{value}", { value: engineText(res.error) || msg("未知错误") }));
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
  if (res.ok) showToast(enabled ? msg("已放行 CLI 开发工具域名") : msg("已关闭开发工具域名放行"));
  else showToast(engineText(res.error) || msg("配置保存失败"), "error");
  await fetchState();
});

$("btnSaveScript").addEventListener("click", async () => {
  const btn = $("btnSaveScript");
  const confirmed = await confirmAction({
    title: msg("修改 Clash Verge 的 Script.js"),
    message: msg("将在 Clash Verge 的全局 Script.js 中改写 ClaudeGuard 的配置块并校验语法，需要在 Clash Verge 里刷新订阅才会生效。其他内容不会被修改。"),
    okText: msg("保存")
  });
  if (!confirmed) return;
  await withBusyButton(btn, msg("保存中..."), async () => {
    const guardFlags = {
      enableClaudeGuard: true,
      blockWebRtcUdp: $("flagBlockWebRtc").checked,
      blockClaudeQuic: $("flagBlockQuic").checked,
      forceClaudeDesktopChain: $("flagForceDesktop").checked,
      prependDirectProcess: $("flagPrependDirect").checked
    };
    const res = await apiPost("/api/script-flags", { guardFlags, confirm: true });
    if (res.ok) {
      showInlineFeedback("rulesFeedback", "ok", msg("Script.js 已保存并校验通过。请在 Clash Verge 刷新订阅生效。"));
      showToast(msg("Script.js 已保存"), "ok");
    } else {
      showInlineFeedback("rulesFeedback", "error", msg("保存失败：{value}", { value: engineText(res.error) || msg("未知错误") }));
    }
    await fetchState();
  });
});

async function setBrowserWebRtc(browser, disableNonProxiedUdp) {
  const name = browser === "chrome" ? "Chrome" : "Edge";
  const confirmed = await confirmAction({
    title: msg("{value} {name} 的 WebRTC 设置", { value: disableNonProxiedUdp ? msg("锁定") : msg("恢复"), name }),
    message: disableNonProxiedUdp
      ? msg("将通过 macOS defaults 为 {name} 写入 WebRtcIPHandling，并记录原值以便恢复；仅影响 {name2}，重启浏览器后生效。", { name, name2: name })
      : msg("将把 {name} 的 WebRtcIPHandling 恢复为写入前的状态；如果该设置在写入后被改动，将拒绝覆盖。", { name }),
    okText: disableNonProxiedUdp ? msg("锁定") : msg("恢复")
  });
  if (!confirmed) return;
  const res = await apiPost("/api/browser-webrtc", { browser, disableNonProxiedUdp, confirm: true });
  if (res.ok) {
    showToast(msg("{name} WebRTC 已{value}（重启生效）", { name, value: disableNonProxiedUdp ? msg("锁定防泄露") : msg("恢复默认") }), "ok");
    await fetchState();
  } else {
    showInlineFeedback("rulesFeedback", "error", engineText(res.error) || msg("设置失败"));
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
  showToast(msg("日志已清空"));
  await fetchState();
});

// Tab 5: Settings
async function patchConfig(patch, feedbackMsg) {
  const res = await apiPost("/api/config", patch);
  if (res.state) renderState(res.state);
  else await fetchState();
  if (res.ok) {
    if (res.status === "paused_pending") {
      showInlineFeedback("settingsFeedback", "info", msg("{value}（当前已手动暂停，恢复后将验证出口）", { value: feedbackMsg || msg("配置已保存") }));
    } else {
      showInlineFeedback("settingsFeedback", "ok", feedbackMsg || msg("配置已保存"));
    }
  } else {
    showInlineFeedback("settingsFeedback", "error", engineText(res.error) || msg("配置保存失败"));
  }
  return res.ok;
}

$("cfgUseIsolatedCore").addEventListener("change", (e) =>
  patchConfig({ useIsolatedCore: e.target.checked }, e.target.checked ? msg("已启用独立 Mihomo 模式") : msg("已切换至 Clash 兼容模式"))
);
$("cfgStrictMode").addEventListener("change", (e) =>
  patchConfig({ strictMode: e.target.checked }, e.target.checked ? msg("已开启严格白名单") : msg("已切换兼容模式"))
);
$("cfgHardenCliEnv").addEventListener("change", (e) =>
  patchConfig({ hardenCliEnv: e.target.checked }, e.target.checked ? msg("已启用 CLI 环境与时区加固") : msg("已关闭 CLI 环境加固"))
);
$("cfgDisableTelemetry").addEventListener("change", (e) =>
  patchConfig({ disableNonEssentialTraffic: e.target.checked }, e.target.checked ? msg("已禁用 CLI 非必要遥测") : msg("已恢复默认遥测设置"))
);
$("cfgRelayUpdateDownloads").addEventListener("change", async (e) => {
  const box = e.target;
  const enabled = box.checked;
  const ok = await patchConfig(
    { relayUpdateDownloads: enabled },
    enabled ? msg("已开启更新包高速中转分流（链式模式生效）") : msg("已关闭更新包高速中转，恢复走家宽出口")
  );
  if (!ok) box.checked = !enabled;
});
$("cfgAllowLocalMcp").addEventListener("change", (e) =>
  patchConfig({ allowLocalMcp: e.target.checked }, e.target.checked ? msg("已放行本机回环 MCP") : msg("已关闭回环 MCP 直连"))
);
$("cfgAutoKill").addEventListener("change", async (e) => {
  const box = e.target;
  const enabled = box.checked;
  if (enabled) {
    const confirmed = await confirmAction({
      title: msg("开启宿主机自动断连"),
      message: msg("开启后，ClaudeGuard 会读取宿主机 Clash 的连接列表，并主动断开绕过家宽链路的连接，可能影响其他应用。随时可在此处关闭。"),
      okText: msg("开启")
    });
    if (!confirmed) {
      box.checked = false;
      return;
    }
  }
  const ok = await patchConfig({ autoKillBypass: enabled }, enabled ? msg("已开启宿主机看门狗自动断连") : msg("已关闭自动断连"));
  if (!ok) box.checked = !enabled;
});
$("cfgMaskSensitive").addEventListener("change", (e) =>
  patchConfig({ maskSensitive: e.target.checked }, e.target.checked ? msg("已开启敏感 IP 打码") : msg("已关闭打码"))
);

// Segmented controls
$("segBindIface").addEventListener("click", async (e) => {
  const btn = e.target.closest(".seg-btn");
  if (!btn || btn.classList.contains("active")) return;
  const mode = btn.dataset.value;
  showInlineFeedback("settingsFeedback", "info", msg("正在更新物理网卡绑定策略..."));
  await patchConfig({ bindPhysicalIfaceMode: mode }, msg("物理网卡绑定策略已保存"));
});

$("segExitMode").addEventListener("click", async (e) => {
  const btn = e.target.closest(".seg-btn");
  if (!btn || btn.classList.contains("active")) return;
  const mode = btn.dataset.value;
  await patchConfig({ exitPolicy: { mode } }, mode === "static" ? msg("已切换为静态 IP 锚定") : msg("已切换为动态非大陆模式"));
});

// Kernel install
$("btnInstallKernel").addEventListener("click", async () => {
  const btn = $("btnInstallKernel");
  await withBusyButton(btn, msg("下载中..."), async () => {
    showInlineFeedback("settingsFeedback", "info", msg("正在下载并校验内置 Mihomo 内核（可能需要数秒）..."));
    const res = await apiPost("/api/core/kernel/install");
    if (res.ok) {
      const ver = res.kernel?.version || "";
      showInlineFeedback("settingsFeedback", "ok", msg("内置内核安装成功 {ver}", { ver }));
      showToast(msg("内置内核安装成功"), "ok");
      await loadProxySources(true);
    } else {
      showInlineFeedback("settingsFeedback", "error", msg("内核下载失败：{value}", { value: engineText(res.error) || msg("网络错误") }));
    }
    await fetchState();
  });
});

// Proxy sources & residential node selection
$("btnRefreshSources").addEventListener("click", async () => {
  await withBusyButton($("btnRefreshSources"), msg("扫描中..."), () => loadProxySources(false));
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
    showInlineFeedback("settingsFeedback", "info", pendingProxySource ? msg("请选择新来源的出口，保存后将一起切换。") : "");
    return;
  }
  await applyProxySelection({ proxySourceApp: appId }, msg("代理来源已保存，请选择出口"));
});

async function applyProxyNode(name) {
  const patch = { residentialNodeName: name, ...(pendingProxySource ? { proxySourceApp: pendingProxySource } : {}) };
  const cur = appState?.config;
  const pol = cur?.exitPolicy;
  const hasAnchor = Boolean(pol?.hasAnchor || pol?.expectedCountry);
  const changingExit = Boolean(name) && (name !== cur?.residentialNodeName || Boolean(pendingProxySource));
  if (changingExit && pol?.mode === "static" && hasAnchor) {
    const anchorDesc = [pol.expectedIp, pol.expectedCountry].filter(Boolean).join(" / ") || msg("已锁定");
    const confirmed = await confirmAction({
      title: msg("确认更换静态出口并更新锚点"),
      message: msg("当前已锚定静态出口（{anchorDesc}）。切换到「{name}」并通过双源验证后，将更新静态 IP 与国家锚点；若验证失败则保留原出口与原锚点。", { anchorDesc, name }),
      okText: msg("验证并切换")
    });
    if (!confirmed) {
      pendingProxySource = null;
      populateProxySourceControls(true);
      return;
    }
    patch.rebindAnchor = true;
  }
  showInlineFeedback("settingsFeedback", "info", name ? msg("正在校验并应用所选出口...") : msg("正在清除出口..."));
  await applyProxySelection(patch, name ? msg("出口「{name}」已校验并保存", { name }) : msg("已清除出口，闸门保持关闭"));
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
  await withBusyButton(btn, msg("双源校验中..."), async () => {
    showInlineFeedback("settingsFeedback", "info", msg("正在通过双独立来源交叉验证出口 IP 并重新锚定..."));
    const res = await apiPost("/api/exit/reanchor");
    if (res.ok) {
      const feedbackText = msg("锚点已更新：{value} ({value2}{value3})", { value: res.ip || "-", value2: res.country || "-", value3: res.timezone ? " · " + res.timezone : "" });
      showInlineFeedback("settingsFeedback", "ok", feedbackText);
      showToast(msg("出口锚点已更新"), "ok");
    } else {
      showInlineFeedback("settingsFeedback", "error", msg("重新锚定失败：{value}", { value: engineText(res.error) || msg("双源校验未通过") }));
    }
    await fetchState();
  });
});

// CLI command copy & zshrc install
$("btnCopyClaudeCmd").addEventListener("click", async () => {
  const cmd = $("claudeCodeCmd").textContent || "";
  const ok = await copyText(cmd);
  showToast(ok ? msg("已复制终端启动命令") : msg("复制失败"), ok ? "ok" : "error");
});

$("btnRemoveAlias").addEventListener("click", async () => {
  const btn = $("btnRemoveAlias");
  const confirmed = await confirmAction({
    title: msg("撤销 ~/.zshrc 写入"),
    message: msg("仅删除 ClaudeGuard 写入的配置块并保留其余内容。如果该块在写入后被手动改动，将拒绝删除并提示手动处理。"),
    okText: msg("撤销")
  });
  if (!confirmed) return;
  await withBusyButton(btn, msg("撤销中..."), async () => {
    const res = await apiPost("/api/install-zsh-alias", { remove: true, confirm: true });
    showInlineFeedback("settingsFeedback", res.ok ? "ok" : "error", res.ok ? msg("已撤销 ~/.zshrc 中的 ClaudeGuard 配置块") : msg("撤销失败：{value}", { value: engineText(res.error) || msg("未知错误") }));
  });
});

$("btnInstallAlias").addEventListener("click", async () => {
  const btn = $("btnInstallAlias");
  const confirmed = await confirmAction({
    title: msg("写入 ~/.zshrc"),
    message: msg("将在 ~/.zshrc 末尾追加（或更新）ClaudeGuard 的 claudeg 函数配置块，并保存恢复记录。不会改动块之外的内容，可随时撤销。"),
    okText: msg("写入")
  });
  if (!confirmed) return;
  await withBusyButton(btn, msg("写入中..."), async () => {
    const res = await apiPost("/api/install-zsh-alias", { confirm: true });
    if (res.ok) {
      const feedbackText = msg("已写入 {value}，新开终端或 source ~/.zshrc 后运行 claudeg 即可生效。", { value: res.path || "~/.zshrc" });
      showInlineFeedback("settingsFeedback", "ok", feedbackText);
      showToast(msg("已写入 ~/.zshrc"), "ok");
    } else {
      showInlineFeedback("settingsFeedback", "error", msg("写入失败：{value}", { value: engineText(res.error) || msg("未知错误") }));
    }
  });
});

/* ==================== Setup Wizard ==================== */
const SETUP_CUSTOM_SOURCES = { yaml: "本地 YAML 文件", manual: "手动代理", local: "本机代理服务" };
const SETUP_KINDS = { residential: "住宅", chained: "链式", datacenter: "机房" };

function setupDetail(summarySource, detail) {
  const summary = msg(summarySource);
  if (!detail) return summary;
  return language() === "zh-CN" ? detail : `${summary} — ${detail}`;
}


const SETUP_APP_LABELS = {
  claudeCode: "Claude Code", claudeDesktop: "Claude Desktop", edge: "Edge", chrome: "Chrome", helm: "Helm"
};
const setup = {
  source: "", nodes: [], nodeName: "", single: true, topologyTouched: false, exitMode: "static",
  rebindAnchor: false, token: 0, busy: false, previewing: false, fileText: ""
};
let setupAutoOpened = false;


function setupIsCustom() {
  return Object.hasOwn(SETUP_CUSTOM_SOURCES, setup.source);
}

function setupForcedSingle() {
  return setup.source === "manual" || setup.source === "local";
}

function setupSourceLabel() {
  if (!setup.source) return "";
  if (setupIsCustom()) return msg(SETUP_CUSTOM_SOURCES[setup.source]);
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

function showSetupFeedback(kind, feedbackText) {
  const el = $("setupFeedback");
  if (!feedbackText) {
    el.className = "inline-feedback hidden";
    el.textContent = "";
    return;
  }
  el.className = `inline-feedback ${kind === "ok" ? "is-ok" : kind === "error" ? "is-error" : "is-info"}`;
  el.textContent = feedbackText;
}

function setupMaxBodyBytes() {
  return proxySourcesCache?.setup?.maxBodyBytes || 262144;
}

function setupPayloadTooLarge(payload) {
  return new Blob([JSON.stringify(payload)]).size > setupMaxBodyBytes() - 1024;
}

function setupSizeMessage() {
  return msg("导入内容超过 {kb} KB 上限，请精简后重试", { kb: Math.floor(setupMaxBodyBytes() / 1024) });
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
  chip.textContent = ker?.ready ? msg("Mihomo 内核就绪") : ker ? msg("Mihomo 内核未就绪") : msg("内核检测中");
  chip.className = `chip ${ker?.ready ? "chip-ok" : ker ? "chip-warn" : "chip-neutral"}`;
  $("btnSetupInstallKernel").classList.toggle("hidden", !ker || ker.ready);
  const installed = appState?.claudeInstalled || {};
  document.querySelectorAll("#setupChecks [data-app]").forEach((el) => {
    const key = el.dataset.app;
    const has = Boolean(installed[key]);
    el.textContent = msg(has ? "{name} 已安装" : "{name} 未安装", { name: SETUP_APP_LABELS[key] || key });
    el.className = `chip ${has ? "chip-ok" : "chip-neutral"}`;
  });
  renderSetupApply();
}

function renderSetupSources() {
  const sel = $("setupSource");
  const options = [new Option(msg("请选择来源"), "")];
  for (const src of proxySourcesCache?.sources || []) {
    options.push(new Option(msg("{name}（{count} 节点）", { name: src.appName, count: src.nodeCount }), src.appId));
  }
  for (const id of Object.keys(SETUP_CUSTOM_SOURCES)) options.push(new Option(msg(SETUP_CUSTOM_SOURCES[id]), id));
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
  const options = [new Option(setup.source ? msg("请选择出口节点") : msg("请先选择来源"), "")];
  for (const n of nodes) {
    const kind = msg(SETUP_KINDS[n.kind] || "节点");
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
  if (forced) hint = msg("手动或本机代理没有中转节点，只能使用普通代理。");
  else if (setup.source && !chainOk) hint = msg("链式代理需要来源里还有另一个不依赖前置代理的中转节点。");
  else if (setup.single && chosen?.hasDialer) hint = msg("所选节点依赖前置代理，不能作为普通代理出口，请改用链式代理或换一个节点。");
  else if (!setup.single) hint = msg("流量先经中转节点，再到出口节点。");
  $("setupTopologyHint").textContent = hint;
}

function renderSetupRoute() {
  const source = setupSourceLabel() || msg("未选择");
  const exit = setup.nodeName || msg("未选择");
  $("setupRoute").textContent = msg(setup.single ? "来源 {source} → 出口 {exit}" : "来源 {source} → 中转 → 出口 {exit}", { source, exit });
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
  $("setupAnchorHint").textContent = msg("当前已锚定静态出口（{anchor}）。切换出口并通过双源验证后，将改绑为新出口的 IP 与国家；若验证失败将保留原配置。", { anchor });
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
  $("btnSetupApply").textContent = setup.busy ? msg("验证中...") : msg("验证并保存");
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
  showSetupFeedback("info", msg("正在读取节点..."));
  renderSetupAll();
  const res = await apiPost("/api/setup/preview", payload);
  if (token !== setup.token) return;
  setup.previewing = false;
  if (res.ok && Array.isArray(res.nodes)) {
    setup.nodes = res.nodes;
    setup.nodeName = setupForcedSingle() && res.nodes.length === 1 ? res.nodes[0].name : "";
    showSetupFeedback("ok", msg("读取到 {count} 个可用节点，请选择出口节点", { count: res.nodes.length }));
  } else {
    setup.nodes = [];
    setup.nodeName = "";
    showSetupFeedback("error", setupDetail("读取失败", engineText(res.error)));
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
  showSetupFeedback("info", msg("正在启动核心并验证出口，请稍候..."));
  renderSetupAll();
  const res = await apiPost("/api/setup/apply", payload);
  setup.busy = false;
  if (res.state) renderState(res.state);
  if (res.ok) {
    closeSetup();
    showToast(res.status === "paused_pending" ? msg("已保存（当前处于手动暂停，恢复后将启用出口）") : msg("已保存，出口验证通过"), "ok");
    await fetchState();
    loadProxySources(true);
    return;
  }
  showSetupFeedback("error", setupDetail("验证失败，已保留原配置", engineText(res.error)));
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
    showSetupFeedback("error", msg("文件读取失败，请重新选择 YAML 文件"));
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
  await withBusyButton($("btnSetupRescan"), msg("检测中..."), async () => {
    await Promise.all([loadProxySources(true), fetchState()]);
    renderSetupSources();
    renderSetupAll();
  });
});

$("btnSetupInstallKernel").addEventListener("click", async () => {
  await withBusyButton($("btnSetupInstallKernel"), msg("下载中..."), async () => {
    showSetupFeedback("info", msg("正在下载并校验内置 Mihomo 内核..."));
    const res = await apiPost("/api/core/kernel/install");
    showSetupFeedback(res.ok ? "ok" : "error", res.ok ? msg("内置内核安装成功") : msg("内核下载失败：{detail}", { detail: engineText(res.error) || msg("网络错误") }));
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

window.addEventListener("guardlanguagechange", () => {
  $("pageTitle").textContent = msg(TAB_TITLE_MAP[activeTab]);
  lastAuditKey = lastDiagnoseKey = lastChainDomainsKey = "";
  if (appState) renderState(appState, true);
  else renderLaunchpad(null);
  if (proxySourcesCache) populateProxySourceControls(true);
  if ($("setupDialog").open) {
    renderSetupSources();
    renderSetupAll();
  }
});

renderLaunchpad(null);
fetchState().then(() => {
  loadProxySources(true);
  connectStream();
});
