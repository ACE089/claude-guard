import http from "node:http";
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { execFile, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  crossVerifyExitViaProxy,
  evaluateExitPolicy,
  getMainlandCidrInfo,
  isPublicIpv4,
  isReservedOrPrivateIpv4,
  probeExitViaProxy
} from "./exit-policy.mjs";
import {
  prepareStaticAnchorMigration,
  syncSnapshotWithVerification,
  verifyCandidateExit
} from "./exit-verification.mjs";
import { IsolatedMihomoManager } from "./isolated-core.mjs";
import { runFullSecurityAudit } from "./security-probes.mjs";
import { runConnectivityDiagnose } from "./diagnose.mjs";
import { detectProxySources, isSupportedProxySource, previewSetupNodes, setupNodes } from "./proxy-sources.mjs";
import { getProxySelectionBlock, isSnapshotOnlySource, normalizeProxyPort, SetupError } from "./proxy-selection.mjs";
import { findBestMihomoBinary, getKernelStatus, installPinnedKernel } from "./mihomo-kernel.mjs";
import { hostInDomains } from "./direct-domains.mjs";
import { GuardConfigError, isConfigBlocked, openGuardConfig, RELAY_UPDATE_DOMAINS, writePrivateFile } from "./config-store.mjs";
import { changeDomain } from "./guard-settings.mjs";
import {
  diagnosticSummary, publicClashMeta, publicEvent, publicExitCheck, publicIsolatedCore, publicKernelStatus,
  publicResult, publicSystemHealth, redactText
} from "./public-state.mjs";
import {
  browserPolicyChange, editShellBlock, HostSettingsError, SHELL_MARKER_END, SHELL_MARKER_START, writeHostFile
} from "./host-settings.mjs";
import { applyConfigTransaction, createConfigQueue } from "./config-transaction.mjs";
import {
  probeClaudeDesktop,
  probeTunMode,
  probeUdpLeaks
} from "./system-probes.mjs";

import { APP_VERSION } from "./version.mjs";
import {
  findApp, findClaudeCli, localeLanguages, loginConfigLine, resolveLocale, resolvePorts, shellSingleQuote, systemTimeZone
} from "./runtime-paths.mjs";

const { ui: UI_PORT, proxy: GUARD_PROXY_PORT, core: ISOLATED_CORE_PORT } = resolvePorts();
const LOCALE = resolveLocale();
const LANGUAGES = localeLanguages(LOCALE);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_ROOT = path.resolve(__dirname, "..");
const UI_DIR = path.join(APP_ROOT, "ui");

const CLASH_DIR = path.join(
  os.homedir(),
  "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
);
const CLASH_YAML_PATH = path.join(CLASH_DIR, "clash-verge.yaml");
const VERGE_YAML_PATH = path.join(CLASH_DIR, "verge.yaml");
const SCRIPT_JS_PATH = path.join(CLASH_DIR, "profiles/Script.js");
const MIHOMO_SOCK = "/tmp/verge/verge-mihomo.sock";


const LEASE_DURATION_MS = 120_000;
const EXIT_PROBE_INTERVAL_MS = 45_000;
const MAX_CONCURRENT_TUNNELS = 256;
const MAX_HTTP_HEAD_BYTES = 65536;
const SOCKET_IDLE_TIMEOUT_MS = 180_000;
const MAX_API_BODY_BYTES = 262144;

const STATE_DIR = path.join(os.homedir(), "Library/Application Support/ClaudeGuard");
const CONFIG_PATH = path.join(STATE_DIR, "config.json");
const LOGS_PATH = path.join(STATE_DIR, "events.json");
const SESSION_TOKEN_PATH = path.join(STATE_DIR, "session.token");
const ISOLATED_BROWSER_PROFILE_DIR = path.join(STATE_DIR, "browser-profile");
const LAUNCHERS_DIR = path.join(STATE_DIR, "launchers");

fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });

// Per-process API session token (P0 CSRF / local API hardening)
const SESSION_TOKEN = crypto.randomBytes(32).toString("hex");
fs.writeFileSync(SESSION_TOKEN_PATH, SESSION_TOKEN, { mode: 0o600 });
try { fs.chmodSync(SESSION_TOKEN_PATH, 0o600); } catch {}

function loadEvents() {
  try {
    if (fs.existsSync(LOGS_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(LOGS_PATH, "utf8"));
      if (Array.isArray(parsed)) return parsed.slice(0, 300).map((event) => publicEvent(event, [config.residentialNodeName])).filter(Boolean);
    }
  } catch {}
  return [];
}

function sensitiveNames() {
  try {
    return [config.residentialNodeName, ...(isolatedCore.snapshot?.relayNodes || []).map((node) => node.name)];
  } catch {
    return [];
  }
}

function publicText(value) {
  return redactText(value, { maskIp: true, names: sensitiveNames() });
}

const configStore = openGuardConfig(CONFIG_PATH);
const queueConfigChange = createConfigQueue();
let config = configStore.config;
let routingChange = false;
let runtimeConfigError = null;
let scriptRestoreError = null;

function configBlock() {
  const status = configStore.status;
  if (isConfigBlocked(status)) return { open: false, ...status };
  if (routingChange) {
    return { open: false, code: "config_applying", reason: "正在更新代理配置，等待重新校验出口" };
  }
  const rollbackError = scriptRestoreError || runtimeConfigError;
  if (rollbackError) {
    return { open: false, code: "config_rollback_failed", reason: rollbackError };
  }
  return null;
}

function persistGuardSettings(patch) {
  try {
    config = configStore.commit(configStore.prepare(patch));
  } catch (error) {
    if (isConfigBlocked(configStore.status)) teardownAllActiveTunnels(configStore.status.reason);
    throw error;
  }
}
let events = loadEvents();
let persistTimer = null;

function scheduleSaveEvents() {
  if (persistTimer) return;
  persistTimer = setTimeout(() => {
    persistTimer = null;
    try {
      writePrivateFile(LOGS_PATH, JSON.stringify(events.slice(0, 300), null, 2));
    } catch {}
  }, 600);
}

const sseClients = new Set();

function broadcast(type, payload) {
  const line = `event: ${type}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(line);
    } catch {
      sseClients.delete(res);
    }
  }
}

const stats = {
  totalChecked: 0,
  allowedResidential: 0,
  blockedBypass: 0,
  blockedWebRtc: 0,
  gatewayRequests: 0,
  startedAt: new Date().toISOString()
};

for (const ev of events) {
  stats.totalChecked++;
  if (ev.action === "allowed" && ev.category !== "direct-model") stats.allowedResidential++;
  if (ev.action === "blocked") {
    stats.blockedBypass++;
    if (ev.category === "webrtc" || ev.category === "quic") stats.blockedWebRtc++;
  }
}

function addEvent(ev) {
  const item = publicEvent({
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: new Date().toISOString(),
    ...ev
  }, sensitiveNames());
  events.unshift(item);
  if (events.length > 300) events.length = 300;
  stats.totalChecked++;
  if (item.action === "allowed" && item.category !== "direct-model") stats.allowedResidential++;
  if (item.action === "blocked") {
    stats.blockedBypass++;
    if (item.category === "webrtc" || item.category === "quic") stats.blockedWebRtc++;
  }
  scheduleSaveEvents();
  broadcast("event", item);
  broadcast("state", getPublicState());
  return item;
}

// ----------------- Cached Clash Meta (P1: No sync disk reads on proxy hot path) -----------------
let clashMetaCache = null;
let clashMetaCachedAt = 0;

function readClashMetaFresh() {
  const meta = {
    clashYamlExists: fs.existsSync(CLASH_YAML_PATH),
    scriptJsExists: fs.existsSync(SCRIPT_JS_PATH),
    tunEnabled: false,
    mixedPort: normalizeProxyPort(config.clashMixedPort),
    secret: "set-your-secret",
    clashAppliedAt: null,
    scriptUpdatedAt: null,
    scriptPendingApply: false,
    guardFlags: {
      enableClaudeGuard: false,
      blockWebRtcUdp: false,
      blockClaudeQuic: false,
      forceClaudeDesktopChain: false,
      prependDirectProcess: false
    },
    residentialServerMasked: "***.***.***.***"
  };

  try {
    if (meta.clashYamlExists) {
      const st = fs.statSync(CLASH_YAML_PATH);
      meta.clashAppliedAt = st.mtime.toISOString();
      const raw = fs.readFileSync(CLASH_YAML_PATH, "utf8");
      const secMatch = raw.match(/^secret:\s*(.+)$/m);
      if (secMatch) meta.secret = secMatch[1].trim().replace(/^['"]|['"]$/g, "");
      const mixedPort = normalizeProxyPort(raw.match(/^mixed-port:[ \t]*(\d+)[ \t]*(?:#[^\r\n]*)?\r?$/m)?.[1]);
      if (mixedPort) meta.mixedPort = mixedPort;
      const tunMatch = raw.match(/^tun:\n(?:[ \t]+.*\n)*?[ \t]+enable:\s*(true|false)/m);
      if (tunMatch) meta.tunEnabled = tunMatch[1] === "true";
    }
  } catch {}

  try {
    if (fs.existsSync(VERGE_YAML_PATH)) {
      const vraw = fs.readFileSync(VERGE_YAML_PATH, "utf8");
      const tm = vraw.match(/^enable_tun_mode:\s*(true|false)/m);
      if (tm) meta.tunEnabled = tm[1] === "true";
      const mixedPort = normalizeProxyPort(vraw.match(/^verge_mixed_port:[ \t]*(\d+)[ \t]*(?:#[^\r\n]*)?\r?$/m)?.[1]);
      if (mixedPort) meta.mixedPort = mixedPort;
    }
  } catch {}

  try {
    if (meta.scriptJsExists) {
      const st = fs.statSync(SCRIPT_JS_PATH);
      meta.scriptUpdatedAt = st.mtime.toISOString();
      const sraw = fs.readFileSync(SCRIPT_JS_PATH, "utf8");
      const cfgMatch = sraw.match(/const\s+claudeGuardConfig\s*=\s*(\{[\s\S]*?\});/);
      if (cfgMatch) {
        meta.guardFlags = JSON.parse(cfgMatch[1]);
      }
      const srvMatch = sraw.match(/"server":\s*"([^"]+)"/);
      if (srvMatch) {
        const parts = srvMatch[1].split(".");
        meta.residentialServerMasked = parts.length === 4
          ? `${parts[0]}.${parts[1]}.*.*`
          : "***";
      }
    }
  } catch {}

  if (meta.clashAppliedAt && meta.scriptUpdatedAt) {
    meta.scriptPendingApply = new Date(meta.scriptUpdatedAt).getTime() > new Date(meta.clashAppliedAt).getTime() + 1500;
  }

  clashMetaCache = meta;
  clashMetaCachedAt = Date.now();
  return meta;
}

function readClashMeta(force = false) {
  if (!force && clashMetaCache && Date.now() - clashMetaCachedAt < 3000) {
    return clashMetaCache;
  }
  return readClashMetaFresh();
}

function setupClashMetaWatchers() {
  const invalidate = () => { clashMetaCachedAt = 0; };
  for (const dir of [CLASH_DIR, path.join(CLASH_DIR, "profiles")]) {
    try {
      if (fs.existsSync(dir)) {
        const watcher = fs.watch(dir, { persistent: false }, invalidate);
        watcher.on("error", () => {});
      }
    } catch {}
  }
}
setupClashMetaWatchers();

function mihomoRequest(method, apiPath) {
  const meta = readClashMeta();
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(MIHOMO_SOCK)) {
      return reject(new Error("Clash Verge unix socket 不存在，Clash Verge 可能未运行"));
    }
    const req = http.request(
      {
        socketPath: MIHOMO_SOCK,
        path: apiPath,
        method,
        headers: {
          Authorization: `Bearer ${meta.secret}`
        },
        timeout: 2500
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const body = Buffer.concat(chunks).toString("utf8");
          if (res.statusCode >= 400) {
            return reject(new Error(`HTTP ${res.statusCode}: ${body}`));
          }
          if (!body) return resolve({});
          try {
            resolve(JSON.parse(body));
          } catch {
            resolve({ raw: body });
          }
        });
      }
    );
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error("Clash Verge API timeout")));
    req.end();
  });
}

// ----------------- Isolated Mihomo Core & Exit Lease Gate (Route 2 + P0) -----------------
const isolatedCore = new IsolatedMihomoManager({
  stateDir: STATE_DIR,
  clashYamlPath: CLASH_YAML_PATH,
  scriptJsPath: SCRIPT_JS_PATH,
  corePort: ISOLATED_CORE_PORT,
  chainGroupName: config.chainGroupName,
  relayGroupName: config.relayGroupName,
  residentialNodeName: config.residentialNodeName,
  proxySourceApp: config.proxySourceApp,
  singleProxy: config.singleProxy,
  relayUpdateDownloads: config.relayUpdateDownloads,
  bindPhysicalIfaceMode: config.bindPhysicalIfaceMode,
  onEvent: addEvent
});

const activeGatewaySockets = new Set();

function teardownAllActiveTunnels(reasonText) {
  let closed = 0;
  for (const sock of activeGatewaySockets) {
    try {
      sock.destroy();
      closed++;
    } catch {}
  }
  activeGatewaySockets.clear();
  isolatedCore.killAllConnections().catch(() => {});
  if (closed > 0 && reasonText) {
    addEvent({
      action: "blocked",
      category: "bypass",
      source: "guard-killswitch",
      clientId: "gateway",
      client: "守卫熔断器",
      protocol: "Kill-Switch",
      target: `${closed} 条活跃隧道`,
      attemptedRoute: "已存在长连接",
      actualRoute: "立即切断全部隧道",
      rule: "Guard:Kill-Switch",
      reason: reasonText
    });
  }
}

let exitLease = {
  probing: false,
  lastProbeAt: null,
  leaseExpiresAt: 0,
  obs: null,
  verdict: { state: "unknown", reason: "启动中，正在执行首次真实出口 IP 与大陆网段校验..." },
  error: null,
  lastAudit: null,
  lastDiagnose: null
};

let lastExitProbePromise = null;

function isLeaseValid() {
  return (
    exitLease.verdict.state === "passed" &&
    exitLease.leaseExpiresAt > Date.now()
  );
}

function getUpstreamProxyConfig() {
  if (config.useIsolatedCore) {
    return isolatedCore.getProxyCredentials();
  }
  const meta = readClashMeta();
  if (!meta.mixedPort) return null;
  return {
    host: "127.0.0.1",
    port: meta.mixedPort,
    username: "",
    password: ""
  };
}

function getUpstreamRouteLabel() {
  if (config.useIsolatedCore) {
    return `独立核心 (${isolatedCore.status.physicalInterface || "系统路由"}) → ${isolatedCore.getSelectedExitName() || "未选择出口"}`;
  }
  return `${config.chainGroupName || "未指定 Clash 链式组"} → ${config.residentialNodeName || "未选择出口"}`;
}

function crossVerifyConfiguredExit() {
  const proxyOpts = getUpstreamProxyConfig();
  const block = getProxySelectionBlock(config, isolatedCore.getSelectedExitName(), proxyOpts?.port);
  if (block) return { ok: false, reason: block.reason };
  return crossVerifyExitViaProxy(proxyOpts);
}

function getGateEvaluation() {
  const blocked = configBlock();
  if (blocked) return blocked;
  if (config.manualPaused) {
    return { open: false, code: "manual_paused", reason: "用户已手动暂停外网（紧急熔断模式）" };
  }

  const isolatedExitName = isolatedCore.getSelectedExitName();
  const clashMixedPort = config.useIsolatedCore ? null : readClashMeta().mixedPort;
  const selectionBlock = getProxySelectionBlock(config, isolatedExitName, clashMixedPort);
  if (selectionBlock) return selectionBlock;

  if (config.useIsolatedCore) {
    const cs = isolatedCore.status;
    if (!cs.online) {
      return { open: false, code: "core_offline", reason: `独立 Mihomo 核心未就绪：${cs.error || "离线"}` };
    }
    if (!cs.chainHealthy || !cs.relayHealthy || cs.chainGroupNow !== isolatedExitName) {
      return {
        open: false,
        code: "core_chain_unhealthy",
        reason: `独立核心链式通道异常（chain=${cs.chainGroupNow || "-"}，relay=${cs.relayGroupNow || "-"}）`
      };
    }
  } else {
    if (!runtimeStatus.mihomoOnline || !runtimeStatus.chainHealthy || !runtimeStatus.relayHealthy) {
      return {
        open: false,
        code: "clash_unhealthy",
        reason: runtimeStatus.mihomoOnline
          ? `Clash Verge 链式异常（链式=${runtimeStatus.chainGroupNow || "-"}，中转=${runtimeStatus.dialerProxyNow || "-"}）`
          : "Clash Verge 未运行"
      };
    }
  }

  if (exitLease.verdict.state !== "passed") {
    return {
      open: false,
      code: "exit_policy_failed",
      reason: exitLease.verdict.reason || "出口 IP 校验未通过"
    };
  }
  if (exitLease.leaseExpiresAt <= Date.now()) {
    return {
      open: false,
      code: "lease_expired",
      reason: "出口安全租约已到期且未能续期（Fail-Closed 已关闭网关）"
    };
  }

  return { open: true, code: "open", reason: "独立链式出口与安全租约已验证" };
}

function pendingExitCheck(reason) {
  return { ok: false, obs: null, verdict: { state: "unknown", reason }, error: reason };
}

function invalidateExitLease(reason) {
  exitLease.leaseExpiresAt = 0;
  exitLease.verdict = { state: "unknown", reason };
  exitLease.obs = null;
  exitLease.error = null;
  runtimeStatus.lastExitCheck = null;
}

async function withRoutingChange(operation) {
  const reason = "代理配置正在变更，需重新校验出口";
  routingChange = true;
  invalidateExitLease(reason);
  teardownAllActiveTunnels(reason);
  try {
    await lastExitProbePromise?.catch(() => {});
    return await operation();
  } finally {
    routingChange = false;
  }
}

async function verifyClashSelection(candidate) {
  const block = getProxySelectionBlock(candidate, "", readClashMeta().mixedPort);
  if (block) throw new Error(block.reason);
  const { proxies = {} } = await mihomoRequest("GET", "/proxies");
  const exit = proxies[candidate.residentialNodeName];
  const relay = proxies[exit?.["dialer-proxy"]]?.now;
  if (proxies[candidate.chainGroupName]?.now !== candidate.residentialNodeName ||
      !relay || /^(DIRECT|REJECT|REJECT-DROP)$/i.test(relay)) {
    throw new Error("Clash 兼容模式未采用所选链式出口");
  }
}

const SETUP_APPLY_FAILED = "节点未能启用，已保留原配置。请确认节点可用、网络正常后重试";

function commitVerifiedExitLease(result) {
  if (!result?.verified || !result.obs || result.verdict?.state !== "passed") return;
  exitLease.lastProbeAt = result.obs.checkedAt || new Date().toISOString();
  exitLease.obs = result.obs;
  exitLease.error = null;
  exitLease.verdict = result.verdict;
  exitLease.leaseExpiresAt = config.manualPaused ? 0 : Date.now() + LEASE_DURATION_MS;
  if (!config.manualPaused) {
    runtimeStatus.lastExitCheck = {
      ok: true,
      latencyMs: result.obs.latencyMs,
      ip: config.maskSensitive ? maskIpInText(result.obs.ip) : result.obs.ip,
      loc: result.obs.country,
      colo: result.obs.colo,
      timezone: result.obs.timezone,
      source: result.obs.source,
      consistent: result.cross ? result.cross.consistent : undefined,
      at: result.obs.checkedAt
    };
  }
}

async function changeGuardSettings(rawPatch, options = null) {
  const previous = config;
  const setup = options?.setup || null;
  const rebindAnchor = Boolean(options?.rebindAnchor);
  const { patch } = prepareStaticAnchorMigration(previous, rawPatch, {
    isSetup: Boolean(setup),
    rebindAnchor
  });
  const candidate = configStore.prepare(patch);
  const sourceChanged = candidate.proxySourceApp !== previous.proxySourceApp;
  const nodeChanged = candidate.residentialNodeName !== previous.residentialNodeName;
  const singleChanged = candidate.singleProxy !== previous.singleProxy;
  const relayUpdateChanged = candidate.relayUpdateDownloads !== previous.relayUpdateDownloads;
  const bindingChanged = candidate.bindPhysicalIfaceMode !== previous.bindPhysicalIfaceMode;
  const modeChanged = candidate.useIsolatedCore !== previous.useIsolatedCore;
  if (!setup && isSnapshotOnlySource(candidate.proxySourceApp) && (sourceChanged || (nodeChanged && candidate.residentialNodeName) || singleChanged)) {
    throw new GuardConfigError("导入的节点需要通过首次设置向导重新选择", 409, "setup_required_for_source");
  }
  const needsCoreChange = sourceChanged || nodeChanged || singleChanged || bindingChanged || modeChanged ||
    (relayUpdateChanged && candidate.useIsolatedCore && !candidate.singleProxy) || Boolean(setup);
  const needsRecheck = needsCoreChange || candidate.manualPaused !== previous.manualPaused ||
    JSON.stringify(candidate.exitPolicy) !== JSON.stringify(previous.exitPolicy);
  if (!needsRecheck) {
    persistGuardSettings(patch);
    if (relayUpdateChanged) isolatedCore.updateOptions(candidate);
    return { status: "saved", verified: false, exitCheck: null };
  }

  let exitResult = null;
  let committed = false;
  try {
    await withRoutingChange(async () => {
      const previousCore = needsCoreChange ? isolatedCore.captureConfigChange() : null;
      config = await applyConfigTransaction(configStore, candidate, {
        async apply() {
          if (!needsCoreChange) return;
          isolatedCore.updateOptions(candidate);
          if (!candidate.useIsolatedCore || !candidate.residentialNodeName) {
            if (candidate.residentialNodeName && (modeChanged || nodeChanged)) {
              await verifyClashSelection(candidate);
            }
            if (previous.useIsolatedCore && isolatedCore.child) await isolatedCore.stop();
            if (!candidate.residentialNodeName) isolatedCore.rememberSnapshot(null);
            return;
          }
          const verifyExit = async () => {
            exitResult = await verifyCandidateExit({
              candidate,
              getProxyCredentials: () => isolatedCore.getProxyCredentials(),
              crossVerify: crossVerifyExitViaProxy,
              probeExit: probeExitViaProxy,
              evaluateExitPolicy,
              forceCross: Boolean(setup?.verify || rebindAnchor),
              isSetup: Boolean(setup)
            });
          };
          try {
            if (sourceChanged || nodeChanged || singleChanged || setup) {
              await isolatedCore.syncFromClashAndRestart(setup?.input, { verifyExit });
            } else {
              const status = await isolatedCore.start();
              if (!status.online || !status.chainHealthy || !status.relayHealthy) {
                throw new Error(status.error || "独立核心未能采用所选出口");
              }
              await verifyExit();
            }
          } catch (error) {
            if (setup && !(error instanceof SetupError) && !(error instanceof GuardConfigError)) {
              throw new SetupError(SETUP_APPLY_FAILED);
            }
            throw error;
          }
        },
        async rollback() {
          if (previousCore) await isolatedCore.restoreConfigChange(previousCore, previous);
        }
      });
      if (needsCoreChange) runtimeConfigError = null;
      committed = true;
    });
    if (exitResult?.verified) commitVerifiedExitLease(exitResult);
    return {
      status: exitResult?.status || (config.manualPaused ? "paused_pending" : "saved"),
      verified: Boolean(exitResult?.verified),
      exitCheck: exitResult
    };
  } catch (error) {
    if (error.code === "config_rollback_failed") runtimeConfigError = error.message;
    throw error;
  } finally {
    if (!config.manualPaused && !(committed && exitResult?.verified)) {
      runExitLeaseCheck({ force: true }).catch(() => {});
    }
  }
}

async function runExitLeaseCheck({ force = false, rebindAnchor = false } = {}) {
  const blocked = configBlock();
  if (blocked) return pendingExitCheck(blocked.reason);
  if (config.manualPaused) return pendingExitCheck("用户已手动暂停外网（紧急熔断模式）");
  if (lastExitProbePromise) {
    if (!force) return lastExitProbePromise;
    await lastExitProbePromise.catch(() => {});
    return runExitLeaseCheck({ force, rebindAnchor });
  }

  const task = (async () => {
    exitLease.probing = true;
    const prevState = exitLease.verdict.state;
    try {
      let proxyOpts = config.useIsolatedCore ? null : getUpstreamProxyConfig();
      const selectionBlock = getProxySelectionBlock(config, isolatedCore.getSelectedExitName(), proxyOpts?.port);
      if (selectionBlock) {
        exitLease.verdict = { state: "failed", reason: selectionBlock.reason };
        exitLease.leaseExpiresAt = 0;
        exitLease.error = selectionBlock.reason;
        if (prevState === "passed") teardownAllActiveTunnels(selectionBlock.reason);
        return { ok: false, obs: null, verdict: exitLease.verdict, error: exitLease.error };
      }

      if (config.useIsolatedCore) {
        const cs = await isolatedCore.pollHealth();
        if (routingChange) return pendingExitCheck("代理配置正在变更");
        if (!cs.online || !cs.chainHealthy || !cs.relayHealthy) {
          exitLease.verdict = { state: "failed", reason: `独立核心链路不可用：${cs.error || "链式/中转未就绪"}` };
          exitLease.leaseExpiresAt = 0;
          exitLease.error = exitLease.verdict.reason;
          exitLease.lastProbeAt = new Date().toISOString();
          teardownAllActiveTunnels("独立核心链路异常，已自动切断所有活跃隧道。");
          return { ok: false, obs: null, verdict: exitLease.verdict, error: exitLease.error };
        }
        proxyOpts = isolatedCore.getProxyCredentials();
      }

      const needsCrossVerify =
        rebindAnchor === true ||
        (config.exitPolicy.mode === "static" && !config.exitPolicy.expectedIp);

      let obs = null;
      let cross = null;

      if (needsCrossVerify) {
        cross = await crossVerifyExitViaProxy(proxyOpts);
        if (routingChange) return pendingExitCheck("代理配置正在变更");
        exitLease.lastProbeAt = new Date().toISOString();

        if (!cross || !cross.ok) {
          const errMsg = cross?.reason || cross?.error || "双源出口交叉验证失败";
          exitLease.error = errMsg;
          if (exitLease.leaseExpiresAt <= Date.now()) {
            exitLease.verdict = { state: "unknown", reason: `双源出口探测失败且租约已到期：${errMsg}` };
            teardownAllActiveTunnels(`双源出口检测失败（${errMsg}），安全租约已到期，已切断活跃连接。`);
          }
          return { ok: false, obs: null, cross, verdict: exitLease.verdict, error: errMsg };
        }

        if (cross.consistent !== true) {
          const reason = cross.reason || (
            cross.consistent === false
              ? "两个独立出口源返回的 IP/国家不一致，拒绝更新静态锚点"
              : "仅单个出口源响应，未完成双源交叉验证，拒绝更新静态锚点"
          );
          if (rebindAnchor) {
            if (cross.consistent === false) {
              exitLease.obs = cross;
              exitLease.error = reason;
              exitLease.verdict = { state: "failed", reason };
              exitLease.leaseExpiresAt = 0;
              teardownAllActiveTunnels(`双源出口交叉验证不一致：${reason}`);
              addEvent({
                action: "blocked",
                category: "bypass",
                source: "exit-policy",
                clientId: "gateway",
                client: "出口哨兵",
                protocol: "Dual-Source Verify",
                target: `${cross.ip || "-"} (${cross.country || "-"})`,
                attemptedRoute: "双源重新锚定",
                actualRoute: "拒绝覆盖锚点并熔断",
                rule: "Policy:CrossVerify-Mismatch",
                reason
              });
            }
            return {
              ok: false,
              obs: cross,
              cross,
              verdict: {
                state: cross.consistent === false ? "failed" : "unknown",
                reason
              },
              error: reason
            };
          }

          // Initial static anchor with unverified or inconsistent dual-source probe: stay Fail-Closed
          exitLease.obs = cross;
          exitLease.error = reason;
          exitLease.leaseExpiresAt = 0;
          exitLease.verdict = {
            state: cross.consistent === false ? "failed" : "unknown",
            needsBinding: true,
            reason
          };
          if (cross.consistent === false) {
            teardownAllActiveTunnels(`双源出口交叉验证不一致：${reason}`);
          }
          return { ok: false, obs: cross, cross, verdict: exitLease.verdict, error: reason };
        }

        obs = cross;
        exitLease.obs = obs;
        exitLease.error = null;

        // Bind/update static anchor ONLY when dual-source cross-verify is consistent AND non-mainland public IPv4
        const preCheck = evaluateExitPolicy(
          { mode: "dynamic", expectedCountry: "" },
          cross
        );
        if (preCheck.state === "passed") {
          if (rebindAnchor) {
            persistGuardSettings({
              exitPolicy: { expectedIp: cross.ip, expectedCountry: cross.country }
            });
            addEvent({
              action: "allowed",
              category: "system",
              source: "exit-policy",
              clientId: "system",
              client: "出口锚定",
              protocol: "Dual-Source Anchor",
              target: `${cross.ip} (${cross.country})`,
              attemptedRoute: "双源交叉验证重新锚定",
              actualRoute: "已更新静态家宽锚点",
              rule: "Policy:Dual-Source-Reanchor",
              reason: `双源交叉验证一致（${cross.source || "双源"}），非大陆家宽出口 ${cross.ip}（${cross.country}${cross.timezone ? " / " + cross.timezone : ""}），已更新静态基准锚点。`
            });
          } else if (config.exitPolicy.mode === "static" && !config.exitPolicy.expectedIp) {
            persistGuardSettings({
              exitPolicy: { expectedIp: cross.ip, expectedCountry: config.exitPolicy.expectedCountry || cross.country }
            });
            addEvent({
              action: "allowed",
              category: "system",
              source: "exit-policy",
              clientId: "system",
              client: "出口锚定",
              protocol: "Dual-Source Anchor",
              target: `${cross.ip} (${cross.country})`,
              attemptedRoute: "首次双源非大陆家宽验证",
              actualRoute: "已自动锁定为静态家宽锚点",
              rule: "Policy:Initial-Anchor",
              reason: `首次双源交叉验证一致（${cross.source || "双源"}），非大陆家宽出口 ${cross.ip}（${cross.country}${cross.timezone ? " / " + cross.timezone : ""}），已自动锚定为静态基准；后续若发生漂移将立即熔断。`
            });
          }
        }
      } else {
        obs = await probeExitViaProxy(proxyOpts);
        if (routingChange) return pendingExitCheck("代理配置正在变更");
        exitLease.lastProbeAt = new Date().toISOString();

        if (!obs.ok) {
          exitLease.error = obs.error;
          // Do NOT extend lease; if already expired, mark failed and close tunnels
          if (exitLease.leaseExpiresAt <= Date.now()) {
            exitLease.verdict = { state: "unknown", reason: `出口采样失败且租约已到期：${obs.error}` };
            teardownAllActiveTunnels(`出口检测持续失败（${obs.error}），安全租约已到期，已切断活跃连接。`);
          }
          return { ok: false, obs: null, verdict: exitLease.verdict, error: obs.error };
        }

        exitLease.obs = obs;
        exitLease.error = null;
      }

      const verdict = evaluateExitPolicy(config.exitPolicy, obs);
      exitLease.verdict = verdict;

      if (verdict.state === "passed") {
        exitLease.leaseExpiresAt = Date.now() + LEASE_DURATION_MS;
        runtimeStatus.lastExitCheck = {
          ok: true,
          latencyMs: obs.latencyMs,
          ip: config.maskSensitive ? maskIpInText(obs.ip) : obs.ip,
          loc: obs.country,
          colo: obs.colo,
          timezone: obs.timezone,
          source: obs.source,
          consistent: cross ? cross.consistent : undefined,
          at: obs.checkedAt
        };
      } else {
        exitLease.leaseExpiresAt = 0;
        if (prevState === "passed" || verdict.state === "failed") {
          teardownAllActiveTunnels(`出口策略校验失败：${verdict.reason}`);
          addEvent({
            action: "blocked",
            category: "bypass",
            source: "exit-policy",
            clientId: "gateway",
            client: "出口哨兵",
            protocol: "Exit Policy",
            target: `${obs.ip} (${obs.country || "-"})`,
            attemptedRoute: "出口巡检",
            actualRoute: "网关熔断关闭",
            rule: "Policy:Exit-Violation",
            reason: verdict.reason
          });
        }
      }

      return { ok: true, obs, cross, verdict };
    } catch (error) {
      const reason = error instanceof GuardConfigError ? error.message : "出口校验失败，等待重新检查";
      invalidateExitLease(reason);
      exitLease.error = reason;
      teardownAllActiveTunnels(reason);
      return { ...pendingExitCheck(reason), cross: null };
    } finally {
      exitLease.probing = false;
      broadcast("state", getPublicState());
    }
  })();

  lastExitProbePromise = task;
  try {
    return await task;
  } finally {
    if (lastExitProbePromise === task) lastExitProbePromise = null;
  }
}

// ----------------- Clash Verge Secondary Watchdog -----------------
let runtimeStatus = {
  mihomoOnline: false,
  mihomoVersion: "",
  chainGroupNow: "",
  chainHealthy: false,
  relayHealthy: false,
  rulesHealthy: false,
  rulesDriftWarning: "",
  residentialUdp: false,
  dialerProxyGroup: "",
  dialerProxyNow: "",
  normalGroupNow: "",
  activeConnectionsCount: 0,
  activeClients: [],
  loadedGuardRulesCount: 0,
  lastExitCheck: null,
  error: null
};

const seenConnIds = new Set();
const killedConnIds = new Set();

function isHostInList(host, list) {
  if (!host) return false;
  const h = host.toLowerCase().replace(/\.$/, "");
  return list.some((pattern) => {
    const p = pattern.toLowerCase().trim();
    return h === p || h.endsWith("." + p);
  });
}

function isLoopbackHost(host) {
  if (!host) return false;
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h.startsWith("127.");
}

function isLocalOrLanHost(host) {
  if (!host) return false;
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  return (
    isLoopbackHost(h) ||
    h.startsWith("192.168.") ||
    h.startsWith("10.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(h)
  );
}

function isIpv6Literal(host) {
  if (!host) return false;
  const h = host.replace(/^\[|\]$/g, "");
  return net.isIPv6(h);
}

function isBlockedReservedHost(host) {
  if (!host) return true;
  const h = host.replace(/^\[|\]$/g, "");
  if (net.isIPv6(h)) return !isLoopbackHost(h);
  if (net.isIPv4(h)) {
    if (isLoopbackHost(h)) return false;
    return isReservedOrPrivateIpv4(h);
  }
  return false;
}

function classifyClient(proc, inboundName) {
  const p = (proc || "").toLowerCase();
  if (p.includes("claude")) return { id: "claude-desktop", label: p === "claude" ? "Claude Code CLI" : "Claude Desktop" };
  if (p === "edge" || p.includes("microsoft edge")) return { id: "browser", label: "Edge 浏览器" };
  if (p.includes("chrome")) return { id: "browser", label: "Chrome 浏览器" };
  if (p.includes("safari")) return { id: "browser", label: "Safari 浏览器" };
  if (p.includes("arc")) return { id: "browser", label: "Arc 浏览器" };
  if (p.includes("firefox")) return { id: "browser", label: "Firefox 浏览器" };
  if (p === "node" || p.includes("terminal") || p.includes("iterm") || p.includes("warp")) {
    return { id: "claude-code", label: "Claude Code / 终端" };
  }
  if (inboundName === "DEFAULT-TUN" && !proc) {
    return { id: "tun-system", label: "系统 / 浏览器 TUN" };
  }
  return { id: "other", label: proc || inboundName || "系统进程" };
}

function isWebRtcTarget(host, dstPort) {
  const p = String(dstPort || "");
  const h = (host || "").toLowerCase();
  return (
    p === "3478" ||
    p === "5349" ||
    p === "19302" ||
    h.startsWith("stun.") ||
    h.startsWith("stun1.") ||
    h.startsWith("stun2.") ||
    h.startsWith("stun3.") ||
    h.startsWith("stun4.") ||
    h.includes(".stun.") ||
    h.startsWith("turn.") ||
    h.includes(".turn.") ||
    /(^|[.-])stun[0-9]*\./.test(h)
  );
}

function isClaudeTarget(host, proc) {
  const p = (proc || "").toLowerCase();
  if (p.includes("claude")) return true;
  return isHostInList(host, [
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "statsig.anthropic.com",
    "http-intake.logs.us5.datadoghq.com",
    "ping0.cc"
  ]);
}

let lastDriftAlertAt = 0;

async function pollMihomo() {
  if (configBlock() || !config.residentialNodeName) return;
  const observedConfig = config;
  if (config.useIsolatedCore) {
    await isolatedCore.pollHealth();
    if (!config.autoKillBypass || config !== observedConfig || configBlock()) {
      runtimeStatus = {
        ...runtimeStatus,
        mihomoOnline: false,
        chainHealthy: false,
        relayHealthy: false,
        rulesHealthy: false,
        activeConnectionsCount: 0,
        activeClients: [],
        error: null
      };
      return;
    }
  }

  try {
    const [ver, proxiesResp, connsResp, rulesResp] = await Promise.all([
      mihomoRequest("GET", "/version"),
      mihomoRequest("GET", "/proxies"),
      mihomoRequest("GET", "/connections"),
      mihomoRequest("GET", "/rules").catch(() => ({ rules: [] }))
    ]);

    if (configBlock() || config !== observedConfig) return;
    const proxies = proxiesResp.proxies || {};
    const clashRouteConfigured = Boolean(config.chainGroupName && config.residentialNodeName);
    const chainGroup = proxies[config.chainGroupName] || {};
    const resNode = proxies[config.residentialNodeName] || {};
    const dialerName = resNode["dialer-proxy"] || "";
    const dialerGroup = dialerName ? proxies[dialerName] || {} : {};
    const normalGroup = proxies[config.normalGroupName] || {};

    const relayNow = dialerGroup.now || "";
    const relayHealthy = Boolean(relayNow) && !/^(DIRECT|REJECT|REJECT-DROP)$/i.test(relayNow);
    const chainHealthy =
      clashRouteConfigured && chainGroup.now === config.residentialNodeName && Boolean(dialerName) && relayHealthy;

    const rules = rulesResp.rules || [];
    const hasClaudeRule = Boolean(config.chainGroupName) && rules.some(
      (r) => r.payload && r.payload.includes("claude.ai") && r.proxy === config.chainGroupName
    );
    const rulesDriftWarning = config.chainGroupName && !hasClaudeRule
      ? "Clash Verge 当前激活订阅未包含 claude.ai → 链式代理规则（宿主机普通浏览器可能泄露，独立核心与隔离浏览器不受影响）"
      : "";

    if (rulesDriftWarning && Date.now() - lastDriftAlertAt > 120_000) {
      lastDriftAlertAt = Date.now();
      addEvent({
        action: "blocked",
        category: "bypass",
        source: "mihomo-watchdog",
        clientId: "system",
        client: "Clash 规则巡检",
        protocol: "Rule Drift",
        target: "clash-verge.yaml",
        attemptedRoute: "订阅切换 / 规则漂移",
        actualRoute: config.useIsolatedCore ? "独立核心不受影响" : "网关已熔断",
        rule: "Watchdog:Rule-Drift",
        reason: rulesDriftWarning
      });
    }

    const guardRulesCount = rules.filter(
      (r) =>
        (r.proxy === "REJECT-DROP" || r.proxy === "REJECT") ||
        (r.payload && (r.payload.includes("claude") || r.payload.includes("anthropic") || r.payload.includes("3478") || r.payload.includes("19302") || /stun/i.test(r.payload)))
    ).length;

    const conns = connsResp.connections || [];
    const activeClientSet = new Set();

    for (const c of conns) {
      const m = c.metadata || {};
      const host = m.host || m.destinationIP || "";
      const dstPort = m.destinationPort || "";
      const network = (m.network || "tcp").toLowerCase();
      const proc = m.process || "";
      const chains = c.chains || [];
      const chainText = chains.slice().reverse().join(" → ") || "未知";
      const client = classifyClient(proc, m.inboundName);
      if (isClaudeTarget(host, proc) || isWebRtcTarget(host, dstPort)) {
        activeClientSet.add(client.label);
      }

      if (!clashRouteConfigured) continue;
      if (seenConnIds.has(c.id)) continue;
      seenConnIds.add(c.id);
      if (seenConnIds.size > 4000) {
        const iter = seenConnIds.values();
        for (let i = 0; i < 1000; i++) seenConnIds.delete(iter.next().value);
      }

      const target = dstPort ? `${host}:${dstPort}` : host;
      const webRtc = isWebRtcTarget(host, dstPort);
      const claudeRel = isClaudeTarget(host, proc);

      if (!webRtc && !claudeRel) continue;
      if (isLocalOrLanHost(m.host) || isLocalOrLanHost(m.destinationIP)) continue;

      const isRejected = chains.some((ch) => ch === "REJECT" || ch === "REJECT-DROP");
      const usesResidential = chains.includes(config.residentialNodeName);

      if (webRtc) {
        if (isRejected) {
          addEvent({
            action: "blocked",
            category: "webrtc",
            source: "mihomo-rule",
            clientId: client.id,
            client: client.label,
            protocol: `${network.toUpperCase()} STUN/TURN`,
            target,
            attemptedRoute: config.normalGroupName
              ? `${config.normalGroupName} (${normalGroup.now || "普通代理"})`
              : "普通代理",
            actualRoute: chainText,
            rule: `${c.rule || "Rule"}${c.rulePayload ? ":" + c.rulePayload : ""}`,
            reason: `${client.label} 尝试发起 WebRTC ${network.toUpperCase()} 探测（${target}），已被内核规则拦截并丢弃。`
          });
        } else if (!usesResidential) {
          if (config.autoKillBypass && !killedConnIds.has(c.id)) {
            killedConnIds.add(c.id);
            mihomoRequest("DELETE", `/connections/${encodeURIComponent(c.id)}`).catch(() => {});
          }
          addEvent({
            action: "blocked",
            category: "webrtc",
            source: "mihomo-watchdog",
            clientId: client.id,
            client: client.label,
            protocol: `${network.toUpperCase()} STUN/TURN`,
            target,
            attemptedRoute: chainText,
            actualRoute: config.autoKillBypass ? "已主动断开 (DELETE)" : chainText,
            rule: `${c.rule || "Match"}${c.rulePayload ? ":" + c.rulePayload : ""}`,
            reason: `${client.label} 的 WebRTC ${network.toUpperCase()} 请求 ${target} 未被规则拦住（落入「${chainText}」），${config.autoKillBypass ? "守卫已强行断开连接" : "已记录告警"}。建议刷新 Script.js 规则。`
          });
        }
        continue;
      }

      if (network === "udp") {
        if (isRejected) {
          addEvent({
            action: "blocked",
            category: "quic",
            source: "mihomo-rule",
            clientId: client.id,
            client: client.label,
            protocol: dstPort === "443" ? "UDP QUIC (443)" : "UDP",
            target,
            attemptedRoute: "UDP 直出/普通代理",
            actualRoute: chainText,
            rule: `${c.rule || "Rule"}${c.rulePayload ? ":" + c.rulePayload : ""}`,
            reason: `${client.label} 对 Claude 目标 ${target} 发起 UDP/QUIC 请求，已阻断迫使其降级走链式 TCP TLS。`
          });
        } else if (!usesResidential) {
          if (config.autoKillBypass && !killedConnIds.has(c.id)) {
            killedConnIds.add(c.id);
            mihomoRequest("DELETE", `/connections/${encodeURIComponent(c.id)}`).catch(() => {});
          }
          addEvent({
            action: "blocked",
            category: "quic",
            source: "mihomo-watchdog",
            clientId: client.id,
            client: client.label,
            protocol: dstPort === "443" ? "UDP QUIC (443)" : "UDP",
            target,
            attemptedRoute: chainText,
            actualRoute: config.autoKillBypass ? "已主动断开 (DELETE)" : chainText,
            rule: `${c.rule || "Match"}${c.rulePayload ? ":" + c.rulePayload : ""}`,
            reason: `${client.label} 对 Claude 目标 ${target} 发起了绕过 UDP 请求（落入「${chainText}」），已主动断开。`
          });
        }
        continue;
      }

      if (usesResidential) {
        const recentGatewaySame =
          proc === "node" &&
          events.some(
            (ev) =>
              ev.source === "guard-gateway" &&
              ev.action === "allowed" &&
              ev.target === target &&
              Date.now() - new Date(ev.timestamp).getTime() < 4000
          );
        if (!recentGatewaySame) {
          addEvent({
            action: "allowed",
            category: "claude-tcp",
            source: "mihomo-tun",
            clientId: client.id,
            client: client.label,
            protocol: "TCP TLS",
            target,
            attemptedRoute: chainText,
            actualRoute: chainText,
            rule: `${c.rule || "Rule"}${c.rulePayload ? ":" + c.rulePayload : ""}`,
            reason: `${client.label} 请求 ${target} 已命中 Clash 链式规则，通过 ${config.residentialNodeName} 安全出口。`
          });
        }
      } else if (isRejected) {
        addEvent({
          action: "blocked",
          category: "bypass",
          source: "mihomo-rule",
          clientId: client.id,
          client: client.label,
          protocol: "TCP",
          target,
          attemptedRoute: chainText,
          actualRoute: chainText,
          rule: `${c.rule || "Rule"}`,
          reason: `${client.label} 请求 ${target} 被 Clash 规则拦截。`
        });
      } else {
        if (config.autoKillBypass && !killedConnIds.has(c.id)) {
          killedConnIds.add(c.id);
          mihomoRequest("DELETE", `/connections/${encodeURIComponent(c.id)}`).catch(() => {});
        }
        addEvent({
          action: "blocked",
          category: "bypass",
          source: "mihomo-watchdog",
          clientId: client.id,
          client: client.label,
          protocol: "TCP",
          target,
          attemptedRoute: chainText,
          actualRoute: config.autoKillBypass ? "已主动断开 (DELETE)" : chainText,
          rule: `${c.rule || "Match"}${c.rulePayload ? ":" + c.rulePayload : ""}`,
          hostOnly: m.host || "",
          reason: `检测到宿主机 ${client.label} 请求 ${target} 绕过了链式家宽（实际落入「${chainText}」），已主动断开。建议网页端改用「隔离浏览器」彻底脱离宿主机 Clash 订阅切换影响。`
        });
      }
    }

    runtimeStatus = {
      ...runtimeStatus,
      mihomoOnline: true,
      mihomoVersion: ver.version || "",
      chainGroupNow: chainGroup.now || "",
      chainHealthy,
      relayHealthy,
      rulesHealthy: hasClaudeRule,
      rulesDriftWarning,
      residentialUdp: Boolean(resNode.udp),
      dialerProxyGroup: dialerName,
      dialerProxyNow: relayNow,
      normalGroupNow: normalGroup.now || "",
      activeConnectionsCount: conns.length,
      activeClients: Array.from(activeClientSet),
      loadedGuardRulesCount: guardRulesCount,
      error: null
    };
  } catch (err) {
    runtimeStatus = {
      ...runtimeStatus,
      mihomoOnline: false,
      chainHealthy: false,
      relayHealthy: false,
      rulesHealthy: false,
      error: err.message
    };
  }
}

// ----------------- Strict Fail-Closed Guard Proxy (127.0.0.1:17899) -----------------
function forwardTcpViaUpstream(clientSocket, host, port, onConnected) {
  const upCfg = getUpstreamProxyConfig();
  if (!upCfg) {
    clientSocket.destroy();
    return;
  }
  const upstream = net.connect({ host: upCfg.host, port: upCfg.port }, () => {
    const authHeader = upCfg.username || upCfg.password
      ? `Proxy-Authorization: Basic ${Buffer.from(`${upCfg.username}:${upCfg.password}`).toString("base64")}\r\n`
      : "";
    upstream.write(
      `CONNECT ${host}:${port} HTTP/1.1\r\n` +
      `Host: ${host}:${port}\r\n` +
      authHeader +
      `\r\n`
    );
  });

  upstream.setTimeout(SOCKET_IDLE_TIMEOUT_MS, () => {
    try { upstream.destroy(); } catch {}
    try { clientSocket.destroy(); } catch {}
  });

  let headerBuf = Buffer.alloc(0);
  let established = false;

  upstream.on("data", (chunk) => {
    if (established) return;
    headerBuf = Buffer.concat([headerBuf, chunk]);
    if (headerBuf.length > 16384) {
      clientSocket.destroy();
      upstream.destroy();
      return;
    }
    const idx = headerBuf.indexOf("\r\n\r\n");
    if (idx === -1) return;
    const head = headerBuf.slice(0, idx).toString("utf8");
    const rest = headerBuf.slice(idx + 4);
    const statusLine = head.split("\r\n")[0] || "";
    if (!/HTTP\/1\.[01]\s+200\b/.test(statusLine)) {
      clientSocket.destroy();
      upstream.destroy();
      return;
    }
    established = true;
    onConnected(upstream, rest);
  });

  upstream.on("error", () => {
    try { clientSocket.destroy(); } catch {}
  });
  clientSocket.on("error", () => {
    try { upstream.destroy(); } catch {}
  });
  clientSocket.on("close", () => {
    try { upstream.destroy(); } catch {}
  });
  upstream.on("close", () => {
    try { clientSocket.destroy(); } catch {}
  });
}

function evaluateGatewayRequest(host, port, protocol, clientLabel = "网关客户端 (Claude Code / 隔离浏览器)") {
  stats.gatewayRequests++;
  const target = `${host}:${port}`;

  const configuration = configBlock();
  if (configuration) return { allow: false, reason: configuration.reason };

  // 1. Loopback MCP direct (strictly loopback ONLY: 127.0.0.1 / localhost / ::1)
  if (config.allowLocalMcp && isLoopbackHost(host)) {
    return { allow: true, localDirect: true };
  }

  // 2. Block IPv6 literals & reserved/link-local/CGNAT IPs (e.g. 169.254.169.254)
  if (isBlockedReservedHost(host)) {
    addEvent({
      action: "blocked",
      category: "bypass",
      source: "guard-gateway",
      clientId: "gateway",
      client: clientLabel,
      protocol,
      target,
      attemptedRoute: isIpv6Literal(host) ? "IPv6 出口" : "内网/保留段直连",
      actualRoute: "网关拦截 (403)",
      rule: isIpv6Literal(host) ? "Guard:Deny-IPv6" : "Guard:Deny-Reserved-IP",
      reason: `${clientLabel} 尝试访问 ${target}（${isIpv6Literal(host) ? "IPv6 地址禁止出站以防绕过 IPv4 家宽" : "保留/内网/元数据地址禁止越权访问"}），已直接阻止。`
    });
    return { allow: false, reason: "IPv6 or reserved/private address blocked by ClaudeGuard" };
  }

  // 3. Block WebRTC STUN/TURN on ANY port (including 443!)
  if (isWebRtcTarget(host, port)) {
    addEvent({
      action: "blocked",
      category: "webrtc",
      source: "guard-gateway",
      clientId: "gateway",
      client: clientLabel,
      protocol,
      target,
      attemptedRoute: "守卫网关 → STUN/TURN",
      actualRoute: "网关拦截 (403)",
      rule: "Guard:WebRTC-Block",
      reason: `${clientLabel} 尝试通过守卫网关访问 WebRTC STUN/TURN 目标 ${target}，已阻止请求与响应。`
    });
    return { allow: false, reason: "WebRTC/STUN blocked by ClaudeGuard" };
  }

  // 4. Fail-Closed Gate + Lease check
  const gate = getGateEvaluation();
  if (!gate.open) {
    addEvent({
      action: "blocked",
      category: "bypass",
      source: "guard-gateway",
      clientId: "gateway",
      client: clientLabel,
      protocol,
      target,
      attemptedRoute: gate.code,
      actualRoute: "Fail-Closed 拦截 (403)",
      rule: `Guard:Fail-Closed:${gate.code}`,
      reason: `${clientLabel} 请求 ${target} 被 Fail-Closed 闸门阻止：${gate.reason}`
    });
    return { allow: false, reason: gate.reason };
  }

  // 5. Two-tier domain policy (Core AI Allowlist + DevTool Allowlist -> ALL via same residential chain!)
  const isGoogleOAuthRegional = /^accounts\.google\.[a-z.]{2,}$/i.test(host) && config.chainDomains.includes("google.com");
  const inChainAllowlist = isHostInList(host, config.chainDomains) || isGoogleOAuthRegional;
  const inDevToolAllowlist = config.allowDevToolDomains && isHostInList(host, config.devToolDomains);

  // 自配置模型直连：命中 directDomains 且不在家宽白名单时，由网关本机直连（不经家宽出口，闸门已在上一步校验）
  if (!inChainAllowlist && hostInDomains(host, config.directDomains)) {
    addEvent({
      action: "allowed",
      category: "direct-model",
      source: "guard-gateway",
      clientId: "gateway",
      client: clientLabel,
      protocol,
      target,
      attemptedRoute: "自配置模型直连",
      actualRoute: "网关直连（不经家宽）",
      rule: "Guard:Direct-Custom-Model",
      reason: `${clientLabel} 请求 ${target} 命中自配置模型直连名单，由网关本机直连放行（不经家宽出口）。`
    });
    return { allow: true, localDirect: true };
  }

  if (config.strictMode && !inChainAllowlist && !inDevToolAllowlist) {
    addEvent({
      action: "blocked",
      category: "bypass",
      source: "guard-gateway",
      clientId: "gateway",
      client: clientLabel,
      protocol,
      target,
      attemptedRoute: "非白名单外网域名",
      actualRoute: "网关严格拦截 (403)",
      rule: "Guard:Strict-Allowlist",
      hostOnly: host,
      reason: `${clientLabel} 尝试请求 ${target}，不在家宽白名单或开发工具白名单内，严格模式已阻止（可在日志中一键加入白名单）。`
    });
    return { allow: false, reason: "Domain not in ClaudeGuard allowlist" };
  }

  const viaFastRelay = config.useIsolatedCore &&
    !config.singleProxy &&
    config.relayUpdateDownloads !== false &&
    RELAY_UPDATE_DOMAINS.includes(host);
  const routeLabel = viaFastRelay
    ? `${isolatedCore.relayGroupName}（高速中转）`
    : getUpstreamRouteLabel();

  addEvent({
    action: "allowed",
    category: "claude-tcp",
    source: "guard-gateway",
    clientId: "gateway",
    client: clientLabel,
    protocol,
    target,
    attemptedRoute: routeLabel,
    actualRoute: routeLabel,
    rule: viaFastRelay
      ? "Guard:Relay-Update-Download"
      : inChainAllowlist
        ? "Guard:Chain-Verified"
        : inDevToolAllowlist
          ? "Guard:DevTool-Residential"
          : "Guard:Permissive-Isolated",
    reason: viaFastRelay
      ? `${clientLabel} 请求 ${target} 命中更新包高速分流，经「${routeLabel}」下载（不经家宽出口）。`
      : `${clientLabel} 请求 ${target} 已通过租约与白名单校验，经「${routeLabel}」安全出口。`
  });

  return { allow: true, localDirect: false };
}

function handleSocks5(socket, firstByteChunk) {
  let state = "greeting";
  let buf = firstByteChunk;

  function processBuf() {
    if (buf.length > 4096) {
      socket.destroy();
      return;
    }
    if (state === "greeting") {
      if (buf.length < 2) return;
      const nMethods = buf[1];
      if (buf.length < 2 + nMethods) return;
      buf = buf.slice(2 + nMethods);
      socket.write(Buffer.from([0x05, 0x00]));
      state = "request";
    }
    if (state === "request") {
      if (buf.length < 4) return;
      const cmd = buf[1];
      const atyp = buf[3];
      let host = "";
      let portOffset = 0;
      if (atyp === 0x01) {
        if (buf.length < 10) return;
        host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
        portOffset = 8;
      } else if (atyp === 0x03) {
        if (buf.length < 5) return;
        const len = buf[4];
        if (buf.length < 5 + len + 2) return;
        host = buf.slice(5, 5 + len).toString("utf8");
        portOffset = 5 + len;
      } else if (atyp === 0x04) {
        if (buf.length < 22) return;
        const segs = [];
        for (let i = 0; i < 16; i += 2) segs.push(buf.readUInt16BE(4 + i).toString(16));
        host = segs.join(":");
        portOffset = 20;
      } else {
        socket.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return;
      }

      const port = buf.readUInt16BE(portOffset);
      const rest = buf.slice(portOffset + 2);
      state = "done";
      socket.removeListener("data", onSocksData);

      if (cmd === 0x03) {
        addEvent({
          action: "blocked",
          category: "webrtc",
          source: "guard-gateway",
          clientId: "gateway",
          client: "SOCKS5 客户端",
          protocol: "SOCKS5 UDP ASSOCIATE",
          target: `${host || "0.0.0.0"}:${port}`,
          attemptedRoute: "UDP 直出 / WebRTC",
          actualRoute: "网关拒绝 (0x07)",
          rule: "Guard:Deny-UDP-Associate",
          reason: "检测到客户端尝试建立 SOCKS5 UDP 转发（可能用于 WebRTC / QUIC 绕过），已拒绝 UDP Associate。"
        });
        socket.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return;
      }

      if (cmd !== 0x01) {
        socket.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return;
      }

      const verdict = evaluateGatewayRequest(host, port, "SOCKS5 TCP", "SOCKS5 客户端");
      if (!verdict.allow) {
        socket.end(Buffer.from([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return;
      }

      if (verdict.localDirect) {
        const targetSock = net.connect({ host, port }, () => {
          socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          if (rest.length) targetSock.write(rest);
          socket.pipe(targetSock);
          targetSock.pipe(socket);
        });
        targetSock.on("error", () => socket.destroy());
        return;
      }

      forwardTcpViaUpstream(socket, host, port, (upstream, upRest) => {
        socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        if (rest.length) upstream.write(rest);
        if (upRest.length) socket.write(upRest);
        socket.pipe(upstream);
        upstream.pipe(socket);
      });
    }
  }

  function onSocksData(chunk) {
    buf = Buffer.concat([buf, chunk]);
    processBuf();
  }

  socket.on("data", onSocksData);
  processBuf();
}

function injectProxyAuthIntoPlainHttp(rawBuf, username, password) {
  if (!username && !password) return rawBuf;
  const idx = rawBuf.indexOf("\r\n\r\n");
  if (idx === -1) return rawBuf;
  const head = rawBuf.slice(0, idx).toString("utf8");
  const rest = rawBuf.slice(idx);
  const lines = head.split("\r\n").filter((l) => !/^proxy-authorization:/i.test(l));
  const auth = Buffer.from(`${username}:${password}`).toString("base64");
  lines.push(`Proxy-Authorization: Basic ${auth}`);
  return Buffer.concat([Buffer.from(lines.join("\r\n"), "utf8"), rest]);
}

function handleHttpRaw(socket, initialChunk) {
  let buf = initialChunk;
  const onData = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > MAX_HTTP_HEAD_BYTES) {
      socket.end("HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n");
      return;
    }
    const idx = buf.indexOf("\r\n\r\n");
    if (idx === -1) return;
    socket.removeListener("data", onData);
    const head = buf.slice(0, idx).toString("utf8");
    const rest = buf.slice(idx + 4);
    const lines = head.split("\r\n");
    const [method, rawTarget] = (lines[0] || "").split(" ");

    if (method === "CONNECT") {
      const lastColon = rawTarget.lastIndexOf(":");
      const host = lastColon > -1 ? rawTarget.slice(0, lastColon).replace(/^\[|\]$/g, "") : rawTarget;
      const port = lastColon > -1 ? Number(rawTarget.slice(lastColon + 1)) || 443 : 443;
      const uaLine = lines.find((l) => l.toLowerCase().startsWith("user-agent:")) || "";
      const clientLabel = uaLine.toLowerCase().includes("claude")
        ? "Claude 客户端"
        : uaLine.toLowerCase().includes("node") || uaLine.toLowerCase().includes("undici")
          ? "Claude Code (Node)"
          : uaLine.toLowerCase().includes("chrome") || uaLine.toLowerCase().includes("edg")
            ? "隔离浏览器"
            : "HTTPS 网关客户端";

      const verdict = evaluateGatewayRequest(host, port, "HTTP CONNECT", clientLabel);
      if (!verdict.allow) {
        socket.end(
          `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nBlocked by ClaudeGuard: ${verdict.reason}\r\n`
        );
        return;
      }

      if (verdict.localDirect) {
        const direct = net.connect({ host, port }, () => {
          socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          if (rest.length) direct.write(rest);
          socket.pipe(direct);
          direct.pipe(socket);
        });
        direct.on("error", () => socket.destroy());
        return;
      }

      forwardTcpViaUpstream(socket, host, port, (upstream, upRest) => {
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (rest.length) upstream.write(rest);
        if (upRest.length) socket.write(upRest);
        socket.pipe(upstream);
        upstream.pipe(socket);
      });
    } else {
      let host = "";
      let port = 80;
      try {
        const u = new URL(rawTarget);
        host = u.hostname;
        port = Number(u.port) || 80;
      } catch {
        const hostHeader = lines.find((l) => l.toLowerCase().startsWith("host:"));
        if (hostHeader) {
          const hp = hostHeader.slice(5).trim();
          const idxC = hp.lastIndexOf(":");
          host = idxC > -1 ? hp.slice(0, idxC) : hp;
          port = idxC > -1 ? Number(hp.slice(idxC + 1)) || 80 : 80;
        }
      }

      const verdict = evaluateGatewayRequest(host, port, "HTTP", "HTTP 网关客户端");
      if (!verdict.allow) {
        socket.end(
          `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nBlocked by ClaudeGuard: ${verdict.reason}\r\n`
        );
        return;
      }

      const upCfg = verdict.localDirect ? null : getUpstreamProxyConfig();
      if (!verdict.localDirect && !upCfg) {
        socket.end("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n");
        return;
      }
      const targetHost = verdict.localDirect ? host : upCfg.host;
      const targetPort = verdict.localDirect ? port : upCfg.port;
      const outBuf = verdict.localDirect
        ? buf
        : injectProxyAuthIntoPlainHttp(buf, upCfg.username, upCfg.password);

      const upstream = net.connect({ host: targetHost, port: targetPort }, () => {
        upstream.write(outBuf);
        socket.pipe(upstream);
        upstream.pipe(socket);
      });
      upstream.setTimeout(SOCKET_IDLE_TIMEOUT_MS, () => {
        try { upstream.destroy(); } catch {}
        try { socket.destroy(); } catch {}
      });
      upstream.on("error", () => socket.destroy());
      socket.on("error", () => upstream.destroy());
    }
  };
  socket.on("data", onData);
  socket.emit("data", Buffer.alloc(0));
}

const guardProxyServer = net.createServer((socket) => {
  if (activeGatewaySockets.size >= MAX_CONCURRENT_TUNNELS) {
    socket.end("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\nToo many active tunnels\r\n");
    return;
  }
  activeGatewaySockets.add(socket);
  socket.on("close", () => activeGatewaySockets.delete(socket));
  socket.setTimeout(SOCKET_IDLE_TIMEOUT_MS, () => {
    try { socket.destroy(); } catch {}
  });

  socket.once("data", (chunk) => {
    if (!chunk.length) return socket.destroy();
    if (chunk[0] === 0x05) {
      handleSocks5(socket, chunk);
    } else {
      handleHttpRaw(socket, chunk);
    }
  });
  socket.on("error", () => {});
});

// ----------------- System & Script.js Actions -----------------
function execFileAsync(cmd, args) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: 10000 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(stderr || err.message));
      resolve({ stdout: stdout.trim(), stderr: stderr.trim() });
    });
  });
}

async function getBrowserWebRtcPolicy() {
  const res = { edge: "default", chrome: "default" };
  try {
    const out = await execFileAsync("defaults", ["read", "com.microsoft.Edge", "WebRtcIPHandling"]);
    res.edge = out.stdout || "default";
  } catch {}
  try {
    const out = await execFileAsync("defaults", ["read", "com.google.Chrome", "WebRtcIPHandling"]);
    res.chrome = out.stdout || "default";
  } catch {}
  return res;
}

async function updateScriptJsFlags(newFlags, extraDomainToAdd) {
  if (!fs.existsSync(SCRIPT_JS_PATH)) {
    throw new Error("未找到 Clash Verge 全局 Script.js");
  }
  configStore.prepare({});
  const original = fs.readFileSync(SCRIPT_JS_PATH, "utf8");
  const mode = fs.statSync(SCRIPT_JS_PATH).mode & 0o777;
  let raw = original;
  let domainToSave = "";

  if (newFlags) {
    const cfgRegex = /(const\s+claudeGuardConfig\s*=\s*)(\{[\s\S]*?\});/;
    if (!cfgRegex.test(raw)) throw new Error("Script.js 中未找到 claudeGuardConfig 配置块");
    const merged = { ...readClashMeta(true).guardFlags, ...newFlags };
    raw = raw.replace(cfgRegex, `$1${JSON.stringify(merged, null, 2)};`);
  }

  if (extraDomainToAdd) {
    const dom = extraDomainToAdd.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(dom)) {
      throw new Error("域名格式无效: " + dom);
    }
    const domRegex = /(const\s+claudeExtraDomains\s*=\s*)(\[[\s\S]*?\]);/;
    const match = raw.match(domRegex);
    if (!match) throw new Error("Script.js 中未找到 claudeExtraDomains");
    const arr = JSON.parse(match[2]);
    const ruleStr = `DOMAIN-SUFFIX,${dom}`;
    if (!arr.includes(ruleStr)) {
      arr.push(ruleStr);
      raw = raw.replace(domRegex, `$1${JSON.stringify(arr, null, 2)};`);
    }
    domainToSave = dom;
  }

  const tmpPath = path.join(STATE_DIR, `Script.check-${crypto.randomUUID()}.js`);
  try {
    fs.writeFileSync(tmpPath, raw, { mode: 0o600, flag: "wx" });
    await execFileAsync("node", ["--check", tmpPath]);
  } finally {
    try { fs.unlinkSync(tmpPath); } catch {}
  }
  if (fs.readFileSync(SCRIPT_JS_PATH, "utf8") !== original) {
    throw new GuardConfigError("Script.js 已在其他程序中修改，请刷新后重试", 409);
  }
  writePrivateFile(SCRIPT_JS_PATH, raw, mode);
  try {
    if (domainToSave && !config.chainDomains.includes(domainToSave)) {
      persistGuardSettings({ chainDomains: [...config.chainDomains, domainToSave] });
    }
  } catch (error) {
    try {
      writePrivateFile(SCRIPT_JS_PATH, original, mode);
    } catch {
      scriptRestoreError = "配置保存失败，且未能恢复 Script.js，请核对宿主机规则后重启 ClaudeGuard。";
      teardownAllActiveTunnels(scriptRestoreError);
      throw new GuardConfigError(scriptRestoreError, 503, "config_rollback_failed");
    }
    throw error;
  }
  clashMetaCachedAt = 0;
  return readClashMeta(true);
}

function maskIpInText(str) {
  if (!config.maskSensitive || !str) return str;
  return String(str).replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, "$1.$2.*.*");
}

function maskProviderEntry(entry) {
  if (!entry || typeof entry !== "object") return entry;
  if (!config.maskSensitive) return entry;
  return {
    ...entry,
    ip: entry.ip ? maskIpInText(entry.ip) : entry.ip,
    error: entry.error ? maskIpInText(entry.error) : entry.error
  };
}

function maskObsForPublic(obs) {
  if (!obs || typeof obs !== "object") return null;
  if (!config.maskSensitive) return obs;
  const out = {
    ...obs,
    ip: obs.ip ? maskIpInText(obs.ip) : obs.ip
  };
  if (out.reason) out.reason = maskIpInText(out.reason);
  if (out.error) out.error = maskIpInText(out.error);
  if (out.primary) out.primary = maskProviderEntry(out.primary);
  if (out.secondary) out.secondary = maskProviderEntry(out.secondary);
  return out;
}

function getSafeExitTimezone(explicitTz) {
  const raw = String(explicitTz ?? exitLease.obs?.timezone ?? "").trim();
  if (/^[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+)*$/.test(raw)) {
    return raw;
  }
  return systemTimeZone();
}

function findClaudeCliBinary() {
  return findClaudeCli();
}

const HARDENED_UNSET_VARS = [
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_AUTH_TOKEN",
  "ANTHROPIC_BASE_URL",
  "CLAUDE_CODE_OAUTH_TOKEN",
  "ANTHROPIC_CUSTOM_HEADERS",
  "ANTHROPIC_UNIX_SOCKET",
  "CLAUDECODE",
  "CLAUDE_CODE_CHILD_SESSION",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
  "AWS_PROFILE",
  "AWS_REGION",
  "AWS_DEFAULT_REGION",
  "GOOGLE_APPLICATION_CREDENTIALS",
  "ANTHROPIC_VERTEX_PROJECT_ID",
  "ANTHROPIC_BEDROCK_BASE_URL",
  "ANTHROPIC_VERTEX_BASE_URL",
  "GIT_CONFIG_COUNT",
  "GIT_CONFIG_PARAMETERS",
  "OTEL_EXPORTER_OTLP_ENDPOINT",
  "OTEL_EXPORTER_OTLP_HEADERS"
];

const HARDENED_UNSET_PREFIXES = ["CLAUDE_CODE_", "OTEL_", "GIT_CONFIG_KEY_"];

function buildProxyEnvMap(exitTz) {
  const proxyUrl = `http://127.0.0.1:${GUARD_PROXY_PORT}`;
  const noProxy = "127.0.0.1,localhost,::1";
  const safeTz = getSafeExitTimezone(exitTz);
  const env = {
    HTTP_PROXY: proxyUrl,
    HTTPS_PROXY: proxyUrl,
    ALL_PROXY: proxyUrl,
    NO_PROXY: noProxy,
    http_proxy: proxyUrl,
    https_proxy: proxyUrl,
    all_proxy: proxyUrl,
    no_proxy: noProxy,
    npm_config_proxy: proxyUrl,
    npm_config_https_proxy: proxyUrl,
    npm_config_noproxy: noProxy,
    YARN_HTTP_PROXY: proxyUrl,
    YARN_HTTPS_PROXY: proxyUrl
  };
  if (config.disableNonEssentialTraffic) {
    env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "1";
  }
  if (config.hardenCliEnv) {
    Object.assign(env, {
      TZ: safeTz,
      LANG: LOCALE,
      LC_ALL: LOCALE,
      TERM_PROGRAM: "Apple_Terminal"
    });
  }
  return env;
}

function buildProxyEnvExportString(exitTz) {
  return Object.entries(buildProxyEnvMap(exitTz))
    .map(([key, value]) => `${key}=${value}`)
    .join(" ");
}

function buildCliEnvPayload() {
  const gate = getGateEvaluation();
  const tz = getSafeExitTimezone();
  const leaseRemainingSec = Math.max(0, Math.floor((exitLease.leaseExpiresAt - Date.now()) / 1000));
  return {
    ok: true,
    version: APP_VERSION,
    gate: {
      open: gate.open,
      code: gate.code,
      reason: maskIpInText(gate.reason)
    },
    strictMode: config.strictMode,
    manualPaused: config.manualPaused,
    hardenCliEnv: config.hardenCliEnv,
    timezone: tz,
    exit: {
      country: exitLease.obs?.country ?? null,
      ip: maskObsForPublic(exitLease.obs)?.ip ?? null,
      leaseRemainingSec
    },
    leaseDurationSec: LEASE_DURATION_MS / 1000,
    claudeBin: findClaudeCliBinary(),
    supportsLoginConfigDir: true,
    env: buildProxyEnvMap(tz),
    unset: config.hardenCliEnv ? HARDENED_UNSET_VARS : [],
    unsetPrefixes: config.hardenCliEnv ? HARDENED_UNSET_PREFIXES : []
  };
}

function buildHardenedCliShellPrefix(exitTz, { multiline = false, indent = "    " } = {}) {
  const safeTz = getSafeExitTimezone(exitTz);
  const envExport = buildProxyEnvExportString(safeTz);
  const stmts = [];
  if (config.hardenCliEnv) {
    stmts.push(`unset ${HARDENED_UNSET_VARS.join(" ")}`);
    stmts.push(
      `for _cg_v in $(env | awk -F= '/^(${HARDENED_UNSET_PREFIXES.join("|")})[A-Za-z0-9_]*=/{print $1}'); do unset "$_cg_v"; done`
    );
    stmts.push("unset _cg_v");
  }
  stmts.push(`export ${envExport}`);
  if (multiline) {
    return stmts.map((s) => `${indent}${s}`).join("\n");
  }
  return stmts.join("; ");
}

function buildCliLaunchCommand(exitTz) {
  return `(\n${buildHardenedCliShellPrefix(exitTz, { multiline: true, indent: "  " })}\n  command claude\n)`;
}

function pruneStaleLauncherScripts(dir, maxAgeMs = 5 * 60_000) {
  try {
    const now = Date.now();
    for (const entry of fs.readdirSync(dir)) {
      if (!/^cli-.*\.sh$/.test(entry)) continue;
      const full = path.join(dir, entry);
      try {
        const st = fs.statSync(full);
        if (st.isFile() && now - st.mtimeMs > maxAgeMs) {
          fs.unlinkSync(full);
        }
      } catch {}
    }
  } catch {}
}

function writeCliLauncherScript({ workDir, claudeBin, banner, exitTz, loginOnly = false, loginLine = "" }) {
  let targetDir = LAUNCHERS_DIR;
  if (Buffer.byteLength(`/bin/sh ${shellSingleQuote(path.join(targetDir, "cli-0000000000000-00000000.sh"))}`, "utf8") > 512) {
    targetDir = path.join("/tmp", `claudeguard-${process.getuid()}`, "launchers");
  }
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(targetDir, 0o700); } catch {}
  pruneStaleLauncherScripts(targetDir);

  const scriptName = `cli-${Date.now()}-${crypto.randomBytes(4).toString("hex")}.sh`;
  const scriptPath = path.join(targetDir, scriptName);
  const hardenedLines = buildHardenedCliShellPrefix(exitTz, { multiline: true, indent: "" });

  const scriptContent = [
    "#!/bin/sh",
    `_cg_self=${shellSingleQuote(scriptPath)}`,
    `trap 'rm -f -- "$_cg_self" 2>/dev/null || true' EXIT`,
    `cd ${shellSingleQuote(workDir)} || exit 1`,
    hardenedLines,
    ...(loginOnly ? [loginLine] : []),
    "clear 2>/dev/null || true",
    `printf '%s\\n' ${shellSingleQuote(banner)}`,
    `rm -f -- "$_cg_self" 2>/dev/null || true`,
    "unset _cg_self",
    `exec ${shellSingleQuote(claudeBin)}${loginOnly ? " auth login" : ""}`,
    ""
  ].join("\n");

  fs.writeFileSync(scriptPath, scriptContent, { mode: 0o700 });
  try { fs.chmodSync(scriptPath, 0o700); } catch {}
  return scriptPath;
}

// ----------------- Cached System Health Snapshot (Synchronous Fast Path) -----------------
let cachedKernelStatus = {
  ready: false,
  source: null,
  path: null,
  version: "",
  pinnedVersion: "",
  downloading: false,
  progressPct: 0,
  error: null
};

async function refreshKernelStatus() {
  try {
    const st = typeof isolatedCore.getKernelStatus === "function"
      ? await isolatedCore.getKernelStatus()
      : await getKernelStatus(STATE_DIR);
    if (st && typeof st === "object") {
      cachedKernelStatus = st;
    }
    return cachedKernelStatus;
  } catch (err) {
    cachedKernelStatus = {
      ...cachedKernelStatus,
      ready: false,
      error: err.message
    };
    return cachedKernelStatus;
  }
}

function getSystemHealthSnapshot() {
  let tun = null;
  let udpLeaks = null;
  let desktop = null;
  try {
    tun = probeTunMode();
  } catch {}
  try {
    udpLeaks = probeUdpLeaks();
  } catch {}
  try {
    desktop = probeClaudeDesktop();
  } catch {}
  return publicSystemHealth(
    { tun, udpLeaks, desktop, kernel: cachedKernelStatus },
    { maskIp: config.maskSensitive }
  );
}

let stateRevision = 0;

function getPublicState() {
  const clashMeta = publicClashMeta(readClashMeta());
  const gate = getGateEvaluation();
  const leaseRemainingSec = Math.max(0, Math.floor((exitLease.leaseExpiresAt - Date.now()) / 1000));
  const maskedEvents = config.maskSensitive
    ? events.map((e) => ({
        ...e,
        target: maskIpInText(e.target),
        reason: maskIpInText(e.reason)
      }))
    : events;

  const maskedObs = maskObsForPublic(exitLease.obs);

  const maskedExitPolicy = {
    ...config.exitPolicy,
    expectedIp: config.maskSensitive ? maskIpInText(config.exitPolicy.expectedIp) : config.exitPolicy.expectedIp,
    hasAnchor: Boolean(config.exitPolicy.expectedIp)
  };

  const state = {
    revision: ++stateRevision,
    version: APP_VERSION,
    gatewayPort: GUARD_PROXY_PORT,
    corePort: ISOLATED_CORE_PORT,
    uiPort: UI_PORT,
    config: {
      ...config,
      exitPolicy: maskedExitPolicy
    },
    configStatus: (scriptRestoreError || runtimeConfigError) && !isConfigBlocked(configStore.status)
      ? { code: "config_rollback_failed", reason: scriptRestoreError || runtimeConfigError }
      : configStore.status,
    gate: {
      ...gate,
      reason: maskIpInText(gate.reason)
    },
    isolatedCore: publicIsolatedCore(isolatedCore.status, { maskIp: config.maskSensitive, names: sensitiveNames() }),
    exitLease: {
      probing: exitLease.probing,
      lastProbeAt: exitLease.lastProbeAt,
      leaseRemainingSec,
      leaseValid: isLeaseValid(),
      obs: maskedObs,
      verdict: {
        ...exitLease.verdict,
        reason: maskIpInText(exitLease.verdict.reason)
      },
      mainlandDb: getMainlandCidrInfo(),
      error: exitLease.error ? maskIpInText(exitLease.error) : null,
      lastAudit: exitLease.lastAudit,
      lastDiagnose: exitLease.lastDiagnose
    },
    clashMeta,
    runtime: runtimeStatus,
    stats,
    activeTunnelsCount: activeGatewaySockets.size,
    cliLaunchCommand: buildCliLaunchCommand(),
    systemHealth: getSystemHealthSnapshot(),
    claudeInstalled: {
      claudeCode: Boolean(findClaudeCliBinary()),
      claudeDesktop: Boolean(findApp("Claude")),
      helm: Boolean(findApp("Helm")),
      edge: Boolean(findApp("Microsoft Edge")),
      chrome: Boolean(findApp("Google Chrome"))
    },
    events: maskedEvents
  };
  state.diagnostic = diagnosticSummary(state);
  return state;
}

// ----------------- Reversible host settings (shell alias, browser policy) -----------------
const HOST_RECORD_PATH = path.join(STATE_DIR, "host-settings.json");
const WEBRTC_DOMAINS = { edge: "com.microsoft.Edge", chrome: "com.google.Chrome" };

function readHostRecord() {
  let raw;
  try {
    raw = fs.readFileSync(HOST_RECORD_PATH, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return {};
    throw new HostSettingsError("宿主机设置记录无法读取，已拒绝修改。", "record_unreadable");
  }
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
  } catch {}
  throw new HostSettingsError("宿主机设置记录已损坏，已拒绝修改。请核对后删除 host-settings.json 再重试。", "record_unreadable");
}

function writeHostRecord(record) {
  writePrivateFile(HOST_RECORD_PATH, `${JSON.stringify(record, null, 2)}\n`);
}

function readBrowserManaged() {
  try {
    const browsers = readHostRecord().browsers || {};
    return { edge: Boolean(browsers.edge), chrome: Boolean(browsers.chrome) };
  } catch {
    return { edge: false, chrome: false };
  }
}

function sendHostError(res, error) {
  const safe = error instanceof HostSettingsError || error instanceof GuardConfigError;
  const status = error?.code === "confirm_required" || error?.code === "invalid_request" ? 400 : safe ? 409 : 500;
  return sendJson(res, status, { ok: false, error: safe ? error.message : "操作失败，请核对当前设置。" });
}

async function readBrowserWebRtc(domain) {
  try {
    const out = await execFileAsync("defaults", ["read", domain, "WebRtcIPHandling"]);
    return String(out.stdout || "").trim() || null;
  } catch (error) {
    if (/does not exist/i.test(String(error?.message || error?.stderr || ""))) return null;
    throw new HostSettingsError("无法读取浏览器当前设置，已拒绝修改。", "read_failed");
  }
}

async function changeBrowserWebRtc(key, enabled) {
  const domain = WEBRTC_DOMAINS[key];
  const current = await readBrowserWebRtc(domain);
  const record = readHostRecord();
  const change = browserPolicyChange(current, record.browsers?.[key] ?? null, enabled);
  if (change.action === "noop") return;
  const browsers = { ...record.browsers };
  if (change.record) browsers[key] = change.record;
  else delete browsers[key];
  writeHostRecord({ ...record, browsers });
  try {
    if (change.action === "delete") await execFileAsync("defaults", ["delete", domain, "WebRtcIPHandling"]);
    else await execFileAsync("defaults", ["write", domain, "WebRtcIPHandling", "-string", change.value]);
  } catch {
    writeHostRecord(record);
    throw new HostSettingsError("浏览器设置写入失败，已保留原状态。", "write_failed");
  }
}

async function changeShellAlias(remove) {
  const zshrc = path.join(os.homedir(), ".zshrc");
  let content = "";
  try {
    content = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(fs.readFileSync(zshrc));
  } catch (error) {
    if (error.code !== "ENOENT") throw new HostSettingsError("~/.zshrc 无法按 UTF-8 读取，已拒绝修改。", "read_failed");
  }
  const record = readHostRecord();
  let nextBlock = null;
  if (!remove) {
    const hardenedBody = buildHardenedCliShellPrefix(getSafeExitTimezone(), { multiline: true });
    nextBlock = [
      SHELL_MARKER_START,
      "unalias claudeg 2>/dev/null || true",
      "claudeg() {",
      "  (",
      hardenedBody,
      '    command claude "$@"',
      "  )",
      "}",
      SHELL_MARKER_END
    ].join("\n") + "\n";
  }
  const edit = editShellBlock(content, record.shell?.installed ?? null, nextBlock);
  if (edit.content === content && (record.shell?.installed ?? null) === edit.installed) {
    return { path: "~/.zshrc", changed: false };
  }
  const nextRecord = { ...record };
  if (edit.installed) nextRecord.shell = { installed: edit.installed };
  else delete nextRecord.shell;
  if (edit.content !== content) writeHostFile(zshrc, edit.content);
  try {
    writeHostRecord(nextRecord);
  } catch {
    if (edit.content !== content) {
      try {
        writeHostFile(zshrc, content);
      } catch {
        throw new HostSettingsError("恢复记录和 Shell 回滚均失败，请手动检查 ~/.zshrc。", "rollback_failed");
      }
    }
    throw new HostSettingsError("无法保存恢复记录，已撤销对 ~/.zshrc 的修改。", "record_unwritable");
  }
  return { path: "~/.zshrc", changed: true, removed: remove };
}

// ----------------- Hardened Local UI & API Server (P0 Auth + Host/Origin Checks) -----------------
function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function isValidLocalHostHeader(req) {
  const host = String(req.headers.host || "").toLowerCase();
  return host === `127.0.0.1:${UI_PORT}` || host === `localhost:${UI_PORT}`;
}

function isAllowedOriginAndFetchSite(req) {
  const origin = req.headers.origin;
  if (origin) {
    const o = String(origin).toLowerCase();
    if (o !== `http://127.0.0.1:${UI_PORT}` && o !== `http://localhost:${UI_PORT}`) {
      return false;
    }
  }
  const sfs = String(req.headers["sec-fetch-site"] || "").toLowerCase();
  if (sfs && sfs !== "same-origin" && sfs !== "none") {
    return false;
  }
  return true;
}

function checkApiAuth(req, url) {
  if (!isValidLocalHostHeader(req)) {
    return { ok: false, status: 403, error: "Invalid Host header (DNS rebinding blocked)" };
  }
  if (!isAllowedOriginAndFetchSite(req)) {
    return { ok: false, status: 403, error: "Cross-origin request blocked" };
  }
  let provided = String(req.headers["x-claudeguard-token"] || "");
  if (!provided && url.pathname === "/api/stream") {
    provided = String(url.searchParams.get("token") || "");
  }
  if (!timingSafeEqualStr(provided, SESSION_TOKEN)) {
    return { ok: false, status: 401, error: "Unauthorized: invalid or missing X-ClaudeGuard-Token" };
  }
  return { ok: true };
}

const SETUP_RESERVED_PORTS = [GUARD_PROXY_PORT, ISOLATED_CORE_PORT, UI_PORT];
const SAFE_BODY_ERRORS = new Set(["Request body too large", "Invalid JSON body", "Content-Type must be application/json"]);

function validateSetupBody(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new GuardConfigError("请求格式无效");
  const source = typeof body.proxySourceApp === "string" ? body.proxySourceApp.trim().toLowerCase() : "";
  if (!source || source === "auto" || !isSupportedProxySource(source)) throw new GuardConfigError("请明确选择代理来源");
  const nodeName = typeof body.residentialNodeName === "string" ? body.residentialNodeName.trim() : "";
  if (!nodeName) throw new GuardConfigError("请选择出口节点");
  if (typeof body.singleProxy !== "boolean") throw new GuardConfigError("请选择普通或链式模式");
  if (body.exitMode !== "static" && body.exitMode !== "dynamic") throw new GuardConfigError("出口策略必须为 static 或 dynamic");
  const custom = isSnapshotOnlySource(source);
  if (custom) {
    if (source !== "yaml" && !body.singleProxy) throw new GuardConfigError("手动或本机代理只能作为普通单代理使用");
    const nodes = setupNodes(source, body.input, SETUP_RESERVED_PORTS);
    if (!nodes.some((node) => String(node.name).trim() === nodeName)) throw new GuardConfigError("所选节点不在导入结果中");
  }
  if (Object.hasOwn(body, "rebindAnchor") && typeof body.rebindAnchor !== "boolean") {
    throw new GuardConfigError("rebindAnchor 必须是布尔值");
  }
  if (!findBestMihomoBinary(STATE_DIR)) throw new GuardConfigError("请先安装 Mihomo 内核后再验证", 409, "kernel_missing");
  return {
    source,
    nodeName,
    singleProxy: body.singleProxy,
    exitMode: body.exitMode,
    rebindAnchor: body.rebindAnchor === true,
    input: custom ? body.input : undefined
  };
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const ct = String(req.headers["content-type"] || "").toLowerCase();
    const cl = Number(req.headers["content-length"] || 0);
    if (cl > 0 && !ct.includes("application/json")) {
      return reject(new Error("Content-Type must be application/json"));
    }
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_API_BODY_BYTES) {
        req.destroy();
        reject(new Error("Request body too large"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch (e) {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".svg": "image/svg+xml"
};

function sendJson(res, status, obj) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(JSON.stringify(obj));
}

function sendConfigError(res, error) {
  const status = error instanceof GuardConfigError ? error.status : 400;
  const body = { ok: false, error: maskIpInText(error.message), state: getPublicState() };
  if (error instanceof GuardConfigError) body.code = error.code;
  broadcast("state", body.state);
  return sendJson(res, status, body);
}

const uiServer = http.createServer(async (req, res) => {
  if (!isValidLocalHostHeader(req)) {
    return sendJson(res, 403, { ok: false, error: "Forbidden Host" });
  }

  const url = new URL(req.url, `http://127.0.0.1:${UI_PORT}`);

  // Minimal readiness endpoint for macOS app bootstrap (no secrets/state exposed)
  if (url.pathname === "/health" && req.method === "GET") {
    return sendJson(res, 200, { ok: true, version: APP_VERSION });
  }

  // All /api/* endpoints strictly authenticated
  if (url.pathname.startsWith("/api/")) {
    const auth = checkApiAuth(req, url);
    if (!auth.ok) {
      return sendJson(res, auth.status, { ok: false, error: auth.error });
    }
  }

  if (url.pathname === "/api/stream" && req.method === "GET") {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive"
    });
    res.write(`event: state\ndata: ${JSON.stringify(getPublicState())}\n\n`);
    sseClients.add(res);
    req.on("close", () => sseClients.delete(res));
    return;
  }

  if (url.pathname === "/api/state" && req.method === "GET") {
    await Promise.all([
      pollMihomo(),
      refreshKernelStatus()
    ]);
    const browserPolicy = await getBrowserWebRtcPolicy();
    return sendJson(res, 200, { ...getPublicState(), browserPolicy, browserManaged: readBrowserManaged() });
  }

  if (url.pathname === "/api/proxy/sources" && req.method === "GET") {
    try {
      const sources = detectProxySources();
      const kernel = await getKernelStatus(STATE_DIR);
      if (kernel && typeof kernel === "object") cachedKernelStatus = kernel;
      return sendJson(res, 200, {
        ok: true,
        sources,
        kernel: publicKernelStatus(kernel),
        setup: { maxBodyBytes: MAX_API_BODY_BYTES },
        current: {
          proxySourceApp: config.proxySourceApp,
          residentialNodeName: config.residentialNodeName,
          singleProxy: config.singleProxy,
          bindPhysicalIfaceMode: config.bindPhysicalIfaceMode
        }
      });
    } catch (e) {
      return sendJson(res, 500, { ok: false, error: e.message });
    }
  }

  if (url.pathname === "/api/setup/preview" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      const source = typeof body?.proxySourceApp === "string" ? body.proxySourceApp.trim().toLowerCase() : "";
      if (!isSnapshotOnlySource(source)) throw new SetupError("该来源不需要预览导入");
      return sendJson(res, 200, { ok: true, nodes: previewSetupNodes(source, body.input, SETUP_RESERVED_PORTS) });
    } catch (error) {
      const safe = error instanceof SetupError || SAFE_BODY_ERRORS.has(error.message);
      return sendJson(res, 400, { ok: false, error: safe ? error.message : "无法读取输入，请检查后重试" });
    }
  }

  if (url.pathname === "/api/setup/apply" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      const setup = validateSetupBody(body);
      const outcome = await queueConfigChange(() => changeGuardSettings({
        useIsolatedCore: true,
        proxySourceApp: setup.source,
        residentialNodeName: setup.nodeName,
        singleProxy: setup.singleProxy,
        exitPolicy: { mode: setup.exitMode }
      }, { setup: { input: setup.input, verify: true }, rebindAnchor: setup.rebindAnchor }));
      broadcast("state", getPublicState());
      return sendJson(res, 200, {
        ok: true,
        status: outcome.status,
        verified: outcome.verified,
        state: getPublicState()
      });
    } catch (error) {
      let safe = error;
      if (error instanceof SetupError) safe = new GuardConfigError(error.message, 400, "invalid_setup");
      else if (SAFE_BODY_ERRORS.has(error?.message)) safe = new GuardConfigError(error.message, 400, "invalid_setup");
      else if (!(error instanceof GuardConfigError)) safe = new GuardConfigError(SETUP_APPLY_FAILED, 400, "invalid_setup");
      return sendConfigError(res, safe);
    }
  }

  if (url.pathname === "/api/config" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        throw new GuardConfigError("配置必须是 JSON 对象");
      }
      if (Object.hasOwn(body, "rebindAnchor") && typeof body.rebindAnchor !== "boolean") {
        throw new GuardConfigError("rebindAnchor 必须是布尔值");
      }
      const { rebindAnchor = false, ...patch } = body;
      const outcome = await queueConfigChange(() => changeGuardSettings(patch, { rebindAnchor }));
      broadcast("state", getPublicState());
      return sendJson(res, 200, {
        ok: true,
        status: outcome.status,
        verified: outcome.verified,
        state: getPublicState()
      });
    } catch (error) {
      return sendConfigError(res, error);
    }
  }

  if (url.pathname === "/api/pause" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      if (!body || typeof body !== "object" || Array.isArray(body) ||
          (Object.hasOwn(body, "paused") && typeof body.paused !== "boolean")) {
        throw new GuardConfigError("paused 必须是布尔值");
      }
      await queueConfigChange(() => changeGuardSettings({
        manualPaused: body.paused ?? !config.manualPaused
      }));
      broadcast("state", getPublicState());
      return sendJson(res, 200, { ok: true, paused: config.manualPaused, gate: getGateEvaluation() });
    } catch (error) {
      return sendConfigError(res, error);
    }
  }

  if (url.pathname === "/api/core/sync" && req.method === "POST") {
    try {
      const exitCheck = await queueConfigChange(() => withRoutingChange(async () => {
        configStore.prepare({});
        if (!config.useIsolatedCore) throw new GuardConfigError("请先启用独立 Mihomo 模式", 409);
        if (isSnapshotOnlySource(config.proxySourceApp)) {
          throw new GuardConfigError("导入的节点不会自动同步，请在首次设置向导中重新导入", 409);
        }
        const syncCandidate = { ...config, exitPolicy: { ...config.exitPolicy } };
        try {
          const result = await syncSnapshotWithVerification({
            core: isolatedCore,
            config,
            verifyExit: () => verifyCandidateExit({
              candidate: syncCandidate,
              getProxyCredentials: () => isolatedCore.getProxyCredentials(),
              crossVerify: crossVerifyExitViaProxy,
              probeExit: probeExitViaProxy,
              evaluateExitPolicy
            })
          });
          if (syncCandidate.exitPolicy.expectedIp !== config.exitPolicy.expectedIp ||
              syncCandidate.exitPolicy.expectedCountry !== config.exitPolicy.expectedCountry) {
            persistGuardSettings({
              exitPolicy: {
                expectedIp: syncCandidate.exitPolicy.expectedIp,
                expectedCountry: syncCandidate.exitPolicy.expectedCountry
              }
            });
          }
          runtimeConfigError = null;
          return result;
        } catch (error) {
          if (error?.code === "config_rollback_failed") runtimeConfigError = error.message;
          throw error;
        }
      }));
      await refreshKernelStatus();
      if (exitCheck?.verified) commitVerifiedExitLease(exitCheck);
      addEvent({
        action: "allowed",
        category: "system",
        source: "isolated-core",
        clientId: "system",
        client: "独立代理核心",
        protocol: "Snapshot Sync",
        target: `${isolatedCore.status.relayCount} 中转 + ${isolatedCore.getSelectedExitName()}`,
        attemptedRoute: `${isolatedCore.status.sourceApp || config.proxySourceApp || "代理来源"} → 冻结快照`,
        actualRoute: `独立 Mihomo (${isolatedCore.status.physicalInterface || "系统路由"})`,
        rule: "Core:Snapshot-Synced",
        reason: exitCheck?.status === "paused_pending"
          ? `已从代理来源（${isolatedCore.status.sourceApp || config.proxySourceApp}）保存独立节点快照（当前处于手动暂停状态，恢复后将校验出口）。`
          : `已从代理来源（${isolatedCore.status.sourceApp || config.proxySourceApp}）校验并同步独立节点快照（${isolatedCore.status.relayCount} 个中转节点 + 家宽出口），后续宿主机切订阅不再影响本守卫。`
      });
      broadcast("state", getPublicState());
      return sendJson(res, 200, {
        ok: true,
        status: exitCheck.status,
        verified: exitCheck.verified,
        isolatedCore: publicIsolatedCore(isolatedCore.status, { maskIp: config.maskSensitive, names: sensitiveNames() }),
        exitCheck: publicExitCheck(exitCheck, { maskIp: config.maskSensitive })
      });
    } catch (error) {
      if (!config.manualPaused) runExitLeaseCheck({ force: true }).catch(() => {});
      broadcast("state", getPublicState());
      return sendConfigError(res, error);
    }
  }

  if (url.pathname === "/api/core/kernel/install" && req.method === "POST") {
    try {
      let lastProgressAt = 0;
      const onProgress = (pctOrObj) => {
        const pct = typeof pctOrObj === "number"
          ? pctOrObj
          : Number(pctOrObj?.progressPct ?? pctOrObj?.pct ?? 0);
        cachedKernelStatus = {
          ...cachedKernelStatus,
          downloading: true,
          progressPct: Number.isFinite(pct) ? Math.max(0, Math.min(100, Math.round(pct))) : 0
        };
        const now = Date.now();
        if (now - lastProgressAt >= 300) {
          lastProgressAt = now;
          broadcast("state", getPublicState());
        }
      };

      const installed = typeof isolatedCore.installKernel === "function"
        ? await isolatedCore.installKernel(onProgress)
        : await installPinnedKernel(STATE_DIR, onProgress);

      const kernel = await refreshKernelStatus();

      let started = false;
      let startError = null;
      if (!isolatedCore.status.online) {
        try {
          started = await queueConfigChange(async () => {
            if (!config.useIsolatedCore || !config.residentialNodeName ||
                isConfigBlocked(configStore.status) || isolatedCore.status.online) return false;
            const status = await withRoutingChange(() => isolatedCore.start());
            if (!status.online) throw new Error(status.error || "独立核心未就绪");
            runtimeConfigError = null;
            return true;
          });
          if (started) await runExitLeaseCheck({ force: true });
        } catch (startErr) {
          startError = startErr.message;
        }
      }

      addEvent({
        action: "allowed",
        category: "system",
        source: "isolated-core",
        clientId: "system",
        client: "内置 Mihomo 内核",
        protocol: "Kernel Install",
        target: installed?.version || kernel?.version || "mihomo",
        attemptedRoute: "下载并校验内置内核",
        actualRoute: installed?.path || kernel?.path || "已就绪",
        rule: "Core:Kernel-Installed",
        reason: `已安装内置 Mihomo 内核（${installed?.version || kernel?.version || "已校验"}）${started ? "，并已自动启动独立代理核心" : ""}。`
      });
      broadcast("state", getPublicState());
      return sendJson(res, 200, {
        ok: true,
        kernel: publicKernelStatus(kernel),
        installed,
        started,
        ...(startError ? { startError } : {})
      });
    } catch (e) {
      await refreshKernelStatus().catch(() => {});
      broadcast("state", getPublicState());
      return sendJson(res, 500, { ok: false, error: publicText(e.message) });
    }
  }

  if (url.pathname === "/api/exit/reanchor" && req.method === "POST") {
    try {
      const resProbe = await runExitLeaseCheck({ force: true, rebindAnchor: true });
      broadcast("state", getPublicState());
      if (!resProbe.ok) {
        const status = resProbe.cross?.ok ? 409 : 502;
        return sendJson(res, status, {
          ok: false,
          error: maskIpInText(resProbe.error || resProbe.verdict?.reason || "双源交叉验证失败，未更改锚点"),
          cross: maskObsForPublic(resProbe.cross)
        });
      }
      if (resProbe.verdict.state !== "passed") {
        return sendJson(res, 409, {
          ok: false,
          error: maskIpInText(resProbe.verdict.reason),
          cross: maskObsForPublic(resProbe.cross)
        });
      }
      return sendJson(res, 200, {
        ok: true,
        ip: config.maskSensitive ? maskIpInText(resProbe.obs.ip) : resProbe.obs.ip,
        country: resProbe.obs.country,
        timezone: resProbe.obs.timezone,
        consistent: resProbe.cross?.consistent ?? null,
        source: resProbe.obs.source
      });
    } catch (e) {
      return sendJson(res, 500, { ok: false, error: e.message });
    }
  }

  if (url.pathname === "/api/script-flags" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      if (!body?.guardFlags || typeof body.guardFlags !== "object" || body.confirm !== true) {
        throw new GuardConfigError("修改 Clash Verge 的 Script.js 需要明确确认");
      }
      const meta = await queueConfigChange(() => updateScriptJsFlags(body.guardFlags));
      broadcast("state", getPublicState());
      return sendJson(res, 200, { ok: true, clashMeta: publicClashMeta(meta) });
    } catch (e) {
      return sendJson(res, 400, { ok: false, error: publicText(e.message) });
    }
  }

  if (url.pathname === "/api/domains" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      await queueConfigChange(() => changeGuardSettings({
        chainDomains: changeDomain(config.chainDomains, body)
      }));
      broadcast("state", getPublicState());
      return sendJson(res, 200, { ok: true, state: getPublicState() });
    } catch (error) {
      return sendConfigError(res, error);
    }
  }

  if (url.pathname === "/api/logs/clear" && req.method === "POST") {
    events = [];
    stats.totalChecked = 0;
    stats.allowedResidential = 0;
    stats.blockedBypass = 0;
    stats.blockedWebRtc = 0;
    writePrivateFile(LOGS_PATH, "[]");
    broadcast("state", getPublicState());
    return sendJson(res, 200, { ok: true });
  }

  if (url.pathname === "/api/test/diagnose" && req.method === "POST") {
    try {
      if (config.useIsolatedCore) {
        if (!isolatedCore.status.online) {
          await isolatedCore.pollHealth().catch(() => {});
        }
        if (!isolatedCore.status.online) {
          return sendJson(res, 503, {
            ok: false,
            error: `独立 Mihomo 核心当前未在线（${isolatedCore.status.error || "离线"}），无法执行连通归因诊断，请先检查核心或同步节点。`
          });
        }
      }
      const proxyOpts = getUpstreamProxyConfig();
      const block = getProxySelectionBlock(config, isolatedCore.getSelectedExitName(), proxyOpts?.port);
      if (block) return sendJson(res, 503, { ok: false, error: block.reason });
      const diag = await runConnectivityDiagnose(proxyOpts, {
        maskIp: maskIpInText
      });
      const safeDiag = publicResult(diag, sensitiveNames());
      exitLease.lastDiagnose = safeDiag;
      broadcast("state", getPublicState());
      return sendJson(res, 200, safeDiag);
    } catch (e) {
      return sendJson(res, 500, { ok: false, error: publicText(e.message) });
    }
  }

  if (url.pathname === "/api/test/audit" && req.method === "POST") {
    try {
      const audit = await runFullSecurityAudit({
        config,
        isolatedCore,
        clashApiRequest: mihomoRequest,
        gatewayPort: GUARD_PROXY_PORT,
        evaluateExitNow: runExitLeaseCheck,
        crossVerifyExit: crossVerifyConfiguredExit,
        getBrowserWebRtcPolicy,
        maskIp: maskIpInText
      });
      const safeAudit = publicResult(audit, sensitiveNames());
      exitLease.lastAudit = safeAudit;
      await refreshKernelStatus().catch(() => {});
      broadcast("state", getPublicState());
      return sendJson(res, 200, safeAudit);
    } catch (e) {
      return sendJson(res, 500, { ok: false, error: publicText(e.message) });
    }
  }

  if (url.pathname === "/api/test/exit" && req.method === "POST") {
    const resProbe = await runExitLeaseCheck({ force: true });
    broadcast("state", getPublicState());
    if (!resProbe.ok) {
      return sendJson(res, 200, {
        ok: false,
        error: maskIpInText(resProbe.error || resProbe.verdict.reason)
      });
    }
    return sendJson(res, 200, {
      ok: resProbe.verdict.state === "passed",
      latencyMs: resProbe.obs.latencyMs,
      ip: config.maskSensitive ? maskIpInText(resProbe.obs.ip) : resProbe.obs.ip,
      loc: resProbe.obs.country,
      colo: resProbe.obs.colo,
      timezone: resProbe.obs.timezone,
      source: resProbe.obs.source,
      verdict: maskIpInText(resProbe.verdict.reason),
      error: resProbe.verdict.state === "passed" ? undefined : maskIpInText(resProbe.verdict.reason)
    });
  }

  if (url.pathname === "/api/test/webrtc" && req.method === "POST") {
    try {
      const audit = await runFullSecurityAudit({
        config,
        isolatedCore,
        clashApiRequest: mihomoRequest,
        gatewayPort: GUARD_PROXY_PORT,
        evaluateExitNow: runExitLeaseCheck,
        crossVerifyExit: crossVerifyConfiguredExit,
        getBrowserWebRtcPolicy,
        maskIp: maskIpInText
      });
      exitLease.lastAudit = publicResult(audit, sensitiveNames());
      const udpItem = exitLease.lastAudit.checks.find((c) => c.id === "gateway-udp");
      const ipv6Item = exitLease.lastAudit.checks.find((c) => c.id === "core-ipv6-auth");
      broadcast("state", getPublicState());
      return sendJson(res, 200, {
        ok: udpItem?.status === "pass" && ipv6Item?.status !== "fail",
        latencyMs: audit.latencyMs,
        detail: `${udpItem?.detail || ""}；${ipv6Item?.detail || ""}`
      });
    } catch (e) {
      return sendJson(res, 500, { ok: false, error: publicText(e.message) });
    }
  }

  if (url.pathname === "/api/browser-webrtc" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      const key = body?.browser === "chrome" || body?.browser === "edge" ? body.browser : "";
      if (!key) throw new HostSettingsError("请明确选择 Edge 或 Chrome", "invalid_request");
      if (typeof body.disableNonProxiedUdp !== "boolean") {
        throw new HostSettingsError("请明确选择启用防泄露或恢复", "invalid_request");
      }
      if (body.confirm !== true) throw new HostSettingsError("修改浏览器设置需要明确确认", "confirm_required");
      await queueConfigChange(() => changeBrowserWebRtc(key, body.disableNonProxiedUdp));
      return sendJson(res, 200, { ok: true, browserPolicy: await getBrowserWebRtcPolicy(), browserManaged: readBrowserManaged() });
    } catch (e) {
      return sendHostError(res, e);
    }
  }

  if (url.pathname === "/api/launch-isolated-browser" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      const gate = getGateEvaluation();
      if (!gate.open) {
        return sendJson(res, 409, { ok: false, error: `守卫闸门未开放（${gate.reason}），已阻止启动隔离浏览器以防泄露。` });
      }
      const prefer = body.browser === "chrome" ? "chrome" : "edge";
      const browserBin = (name) => {
        const app = findApp(name);
        return app ? { name, bin: path.join(app, "Contents/MacOS", name) } : null;
      };
      const candidates = (prefer === "chrome" ? ["Google Chrome", "Microsoft Edge"] : ["Microsoft Edge", "Google Chrome"])
        .map(browserBin);
      const chosen = candidates.find((c) => c && fs.existsSync(c.bin));
      if (!chosen) {
        return sendJson(res, 404, { ok: false, error: "未检测到 Microsoft Edge 或 Google Chrome" });
      }

      fs.mkdirSync(ISOLATED_BROWSER_PROFILE_DIR, { recursive: true, mode: 0o700 });
      // Keep the profile language in line with the system language (macOS ignores --lang alone)
      try {
        const defaultDir = path.join(ISOLATED_BROWSER_PROFILE_DIR, "Default");
        fs.mkdirSync(defaultDir, { recursive: true, mode: 0o700 });
        const prefsPath = path.join(defaultDir, "Preferences");
        let prefs = {};
        if (fs.existsSync(prefsPath)) {
          prefs = JSON.parse(fs.readFileSync(prefsPath, "utf8"));
        }
        prefs.intl = {
          ...(prefs.intl || {}),
          accept_languages: LANGUAGES.accept,
          selected_languages: LANGUAGES.accept
        };
        prefs.profile = {
          ...(prefs.profile || {}),
          default_content_setting_values: {
            ...((prefs.profile && prefs.profile.default_content_setting_values) || {}),
            geolocation: 2
          }
        };
        fs.writeFileSync(prefsPath, JSON.stringify(prefs), { mode: 0o600 });
      } catch {}
      const exitTz = getSafeExitTimezone();
      const startUrl = typeof body.url === "string" && /^https?:\/\//i.test(body.url) ? body.url : "https://claude.ai";

      const child = spawn(
        chosen.bin,
        [
          `--user-data-dir=${ISOLATED_BROWSER_PROFILE_DIR}`,
          `--proxy-server=http://127.0.0.1:${GUARD_PROXY_PORT}`,
          "--proxy-bypass-list=127.0.0.1;localhost",
          "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
          "--disable-quic",
          `--lang=${LANGUAGES.tag}`,
          `--accept-lang=${LANGUAGES.accept}`,
          "--no-first-run",
          startUrl
        ],
        {
          detached: true,
          stdio: "ignore",
          env: {
            ...process.env,
            TZ: exitTz,
            LANG: LOCALE,
            LC_ALL: LOCALE
          }
        }
      );
      child.unref();

      addEvent({
        action: "allowed",
        category: "claude-tcp",
        source: "guard-launcher",
        clientId: "browser",
        client: `${chosen.name} (隔离)`,
        protocol: "Isolated Profile",
        target: startUrl,
        attemptedRoute: `127.0.0.1:${GUARD_PROXY_PORT} (${LANGUAGES.tag} / TZ=${exitTz})`,
        actualRoute: getUpstreamRouteLabel(),
        rule: "Launcher:Isolated-Browser",
        reason: `已以独立 Profile 启动 ${chosen.name}（强绑 127.0.0.1:${GUARD_PROXY_PORT}、禁用 QUIC/非代理 UDP、语言 ${LANGUAGES.tag}、时区 ${exitTz}）。`
      });

      return sendJson(res, 200, { ok: true, browser: chosen.name, timezone: exitTz, language: LANGUAGES.tag, profileDir: ISOLATED_BROWSER_PROFILE_DIR });
    } catch (e) {
      return sendJson(res, 500, { ok: false, error: e.message });
    }
  }

  if (url.pathname === "/api/launch-claude-code" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      const loginOnly = body.loginOnly === true;
      let loginLine = "";
      if (loginOnly) {
        try {
          loginLine = loginConfigLine(body.configDir ?? null);
        } catch (error) {
          return sendJson(res, 400, { ok: false, error: error.message });
        }
      }
      const gate = getGateEvaluation();
      if ((loginOnly || config.strictMode || configBlock() || !config.residentialNodeName) && !gate.open) {
        return sendJson(res, 409, {
          ok: false,
          error: `守卫闸门未开放（${gate.reason}），已阻止启动 Claude Code 以防泄露。`
        });
      }

      const claudeBin = findClaudeCliBinary();
      if (!claudeBin) {
        return sendJson(res, 404, {
          ok: false,
          error: "未检测到 Claude Code CLI（~/.local/bin/claude、/opt/homebrew/bin/claude、/usr/local/bin/claude 或 ~/.npm-global/bin/claude），请先安装后再一键启动。"
        });
      }

      let workDir = (body.workDir || config.claudeWorkDir || os.homedir()).trim();
      if (workDir.startsWith("~/")) {
        workDir = path.join(os.homedir(), workDir.slice(2));
      } else if (workDir === "~") {
        workDir = os.homedir();
      }
      if (!fs.existsSync(workDir) || !fs.statSync(workDir).isDirectory()) {
        return sendJson(res, 400, { ok: false, error: `工作目录不存在：${workDir}` });
      }

      if (body.workDir && !loginOnly) {
        await queueConfigChange(() => persistGuardSettings({ claudeWorkDir: workDir }));
      }

      const exitTz = getSafeExitTimezone();
      const banner = `[ClaudeGuard v${APP_VERSION}] 已挂载 127.0.0.1:${GUARD_PROXY_PORT} 独立链式家宽守卫${config.hardenCliEnv ? ` · 环境已加固 (TZ=${exitTz})` : ""}${config.disableNonEssentialTraffic ? " · 遥测已禁" : ""}`;
      const scriptPath = writeCliLauncherScript({ workDir, claudeBin, banner, exitTz, loginOnly, loginLine });
      const runScriptCmd = `/bin/sh ${shellSingleQuote(scriptPath)}`;
      const cdPrefix = !/[\r\n]/.test(workDir) ? `cd ${shellSingleQuote(workDir)} && ` : "";
      const candidateCmd = `${cdPrefix}${runScriptCmd}`;
      // Stay well below macOS PTY canonical input buffer limit (MAX_CANON = 1024 bytes)
      const shellCmd = Buffer.byteLength(candidateCmd, "utf8") <= 512 ? candidateCmd : runScriptCmd;
      const appleScript = [
        "on run argv",
        '  tell application "Terminal"',
        "    activate",
        "    do script (item 1 of argv)",
        "  end tell",
        "end run"
      ].join("\n");

      try {
        await execFileAsync("osascript", ["-e", appleScript, "--", shellCmd]);
      } catch (err) {
        try { fs.unlinkSync(scriptPath); } catch {}
        throw err;
      }
      addEvent({
        action: "allowed",
        category: "claude-tcp",
        source: "guard-launcher",
        clientId: "claude-code",
        client: "Claude Code CLI",
        protocol: "macOS Terminal",
        target: "本机终端会话",
        attemptedRoute: `127.0.0.1:${GUARD_PROXY_PORT} → 独立核心`,
        actualRoute: getUpstreamRouteLabel(),
        rule: "Launcher:ClaudeCode-CLI",
        reason: `已通过守卫网关 127.0.0.1:${GUARD_PROXY_PORT}（含包管理器代理${config.hardenCliEnv ? `、凭据/云变量清理与 TZ=${exitTz} 对齐` : ""}${config.disableNonEssentialTraffic ? "、禁用非必要遥测" : ""}）在终端启动 Claude Code CLI。`
      });

      return sendJson(res, 200, { ok: true, workDir, claudeBin, timezone: exitTz });
    } catch (e) {
      return sendJson(res, 500, { ok: false, error: e.message });
    }
  }

  if (url.pathname === "/api/cli-env" && req.method === "GET") {
    return sendJson(res, 200, buildCliEnvPayload());
  }

  if (url.pathname === "/api/cli-session" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      const gate = getGateEvaluation();
      if (!gate.open) {
        return sendJson(res, 409, {
          ok: false,
          error: `守卫闸门未开放（${maskIpInText(gate.reason)}），已阻止 Claude Helm 启动 CLI 会话以防泄露。`,
          gate: { ...gate, reason: maskIpInText(gate.reason) }
        });
      }
      addEvent({
        action: "allowed",
        category: "claude-tcp",
        source: "guard-launcher",
        clientId: "claude-helm",
        client: body.client,
        protocol: "stream-json",
        target: "本机终端会话",
        attemptedRoute: `127.0.0.1:${GUARD_PROXY_PORT} → 独立核心`,
        actualRoute: getUpstreamRouteLabel(),
        rule: "Launcher:ClaudeHelm",
        reason: `已通过守卫网关 127.0.0.1:${GUARD_PROXY_PORT} 为 Claude Helm 启动 CLI 会话。`
      });
      return sendJson(res, 200, buildCliEnvPayload());
    } catch (e) {
      return sendJson(res, 500, { ok: false, error: e.message });
    }
  }

  if (url.pathname === "/api/launch-claude-desktop" && req.method === "POST") {
    const gate = getGateEvaluation();
    if (config.strictMode && !gate.open) {
      return sendJson(res, 409, {
        ok: false,
        error: `守卫闸门未开放（${gate.reason}），已阻止启动 Claude Desktop 以防泄露。`
      });
    }
    const claudeApp = findApp("Claude");
    if (!claudeApp) {
      return sendJson(res, 404, { ok: false, error: "未检测到 Claude.app，请先安装 Claude Desktop（可用 CLAUDE_GUARD_APPS_DIR 指定位置）" });
    }
    try {
      const running = await execFileAsync("pgrep", ["-x", "Claude"]).then(() => true).catch(() => false);
      if (running) {
        await execFileAsync("osascript", ["-e", 'tell application "Claude" to quit']).catch(() => {});
        for (let i = 0; i < 10; i++) {
          const still = await execFileAsync("pgrep", ["-x", "Claude"]).then(() => true).catch(() => false);
          if (!still) break;
          await new Promise((r) => setTimeout(r, 200));
        }
      }
      const exitTz = getSafeExitTimezone();
      const child = spawn(
        "open",
        [
          "-na",
          claudeApp,
          "--args",
          `--proxy-server=http://127.0.0.1:${GUARD_PROXY_PORT}`,
          "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
          "--disable-quic",
          `--lang=${LANGUAGES.tag}`
        ],
        {
          detached: true,
          stdio: "ignore",
          env: { ...process.env, TZ: exitTz, LANG: LOCALE }
        }
      );
      child.unref();
      addEvent({
        action: "allowed",
        category: "claude-tcp",
        source: "guard-launcher",
        clientId: "claude-desktop",
        client: "Claude Desktop",
        protocol: "macOS App",
        target: claudeApp,
        attemptedRoute: `127.0.0.1:${GUARD_PROXY_PORT} (禁用 UDP/QUIC)`,
        actualRoute: getUpstreamRouteLabel(),
        rule: "Launcher:ClaudeDesktop",
        reason: `已以受保护参数启动 Claude Desktop（强绑 127.0.0.1:${GUARD_PROXY_PORT}，禁用非代理 UDP/QUIC，TZ=${exitTz}）。`
      });
      return sendJson(res, 200, { ok: true, restarted: running });
    } catch (e) {
      return sendJson(res, 500, { ok: false, error: e.message });
    }
  }

  if (url.pathname === "/api/install-zsh-alias" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      if (body?.confirm !== true) throw new HostSettingsError("修改 ~/.zshrc 需要明确确认", "confirm_required");
      const result = await queueConfigChange(async () => changeShellAlias(body.remove === true));
      return sendJson(res, 200, { ok: true, ...result });
    } catch (e) {
      return sendHostError(res, e);
    }
  }

  // Static UI files
  let relPath = url.pathname === "/" ? "/index.html" : url.pathname;
  const filePath = path.normalize(path.join(UI_DIR, relPath));
  if (!filePath.startsWith(UI_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404);
    res.end("Not found");
    return;
  }

  // Inject per-session API token ONLY into top-level local document HTML
  if (relPath === "/index.html") {
    if (!isAllowedOriginAndFetchSite(req)) {
      res.writeHead(403);
      res.end("Forbidden");
      return;
    }
    const html = fs.readFileSync(filePath, "utf8");
    const injected = html.replace(
      "</head>",
      `  <meta name="cg-token" content="${SESSION_TOKEN}" />\n</head>`
    );
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:;"
    });
    res.end(injected);
    return;
  }

  const ext = path.extname(filePath);
  res.writeHead(200, {
    "Content-Type": MIME[ext] || "application/octet-stream",
    "Cache-Control": "no-store"
  });
  fs.createReadStream(filePath).pipe(res);
});

// ----------------- Startup & Periodic Loops -----------------
let shuttingDown = false;
async function gracefulShutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log("[ClaudeGuard] Shutting down...");
  teardownAllActiveTunnels();
  try { guardProxyServer.close(); } catch {}
  try { uiServer.close(); } catch {}
  await isolatedCore.stop().catch(() => {});
  try { if (fs.existsSync(SESSION_TOKEN_PATH)) fs.unlinkSync(SESSION_TOKEN_PATH); } catch {}
  process.exit(0);
}

process.on("SIGTERM", gracefulShutdown);
process.on("SIGINT", gracefulShutdown);

guardProxyServer.listen(GUARD_PROXY_PORT, "127.0.0.1", () => {
  console.log(`[ClaudeGuard v${APP_VERSION}] Strict Fail-Closed Guard Proxy listening on 127.0.0.1:${GUARD_PROXY_PORT}`);
});

uiServer.listen(UI_PORT, "127.0.0.1", () => {
  console.log(`[ClaudeGuard v${APP_VERSION}] Authenticated UI & API listening on http://127.0.0.1:${UI_PORT}`);
});

async function bootstrap() {
  await refreshKernelStatus().catch(() => {});
  if (config.useIsolatedCore && config.residentialNodeName && !isConfigBlocked(configStore.status)) {
    try {
      const status = await withRoutingChange(() => isolatedCore.start());
      if (status.online) {
        console.log(
          `[ClaudeGuard v${APP_VERSION}] Isolated Mihomo started (iface=${status.physicalInterface || "auto"}, port=${ISOLATED_CORE_PORT}, relays=${status.relayCount})`
        );
      } else {
        console.warn(`[ClaudeGuard v${APP_VERSION}] Isolated Mihomo offline: ${status.error || "离线"}`);
      }
    } catch (err) {
      console.error(`[ClaudeGuard v${APP_VERSION}] Isolated Mihomo start failed:`, err.message);
    }
    await refreshKernelStatus().catch(() => {});
  }
  await pollMihomo();
  await runExitLeaseCheck({ force: true });
}

queueConfigChange(bootstrap).catch((error) => {
  console.error(`[ClaudeGuard v${APP_VERSION}] 初始化失败：${error.message}`);
});

// Watchdog loop (1.2s)
setInterval(() => {
  pollMihomo().then(() => broadcast("state", getPublicState()));
}, 1200);

// Exit policy & lease renewal loop (45s)
setInterval(() => {
  if (!config.manualPaused) {
    runExitLeaseCheck().catch(() => {});
  }
}, EXIT_PROBE_INTERVAL_MS);

// Physical NIC change watcher (15s)
setInterval(() => {
  if (config.useIsolatedCore && config.residentialNodeName && !configBlock()) {
    queueConfigChange(() => {
      if (!config.useIsolatedCore || !config.residentialNodeName || configBlock()) return false;
      return isolatedCore.checkPhysicalInterfaceChange((restart) => withRoutingChange(restart));
    }).then((changed) => {
      if (changed) runExitLeaseCheck({ force: true }).catch(() => {});
    }).catch(() => {});
  }
}, 15_000);

// Lease expiry enforcer (5s)
setInterval(() => {
  if (!config.manualPaused && exitLease.verdict.state === "passed" && exitLease.leaseExpiresAt > 0 && Date.now() > exitLease.leaseExpiresAt) {
    exitLease.verdict = { state: "unknown", reason: "出口安全租约已到期，等待复检续期" };
    teardownAllActiveTunnels("出口安全租约已到期（120秒内未完成续期），已自动切断活跃连接。");
    broadcast("state", getPublicState());
  }
}, 5000);
