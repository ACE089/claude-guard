const GUARD_FLAG_KEYS = [
  "enableClaudeGuard", "blockWebRtcUdp", "blockClaudeQuic", "forceClaudeDesktopChain", "prependDirectProcess"
];
const EVENT_KEYS = [
  "id", "timestamp", "action", "category", "source", "clientId", "client", "protocol",
  "target", "attemptedRoute", "actualRoute", "rule", "reason"
];
const SECRET_KEY_RE = /secret|password|passwd|token|credential|authorization|private[-_]?key|api[-_]?key/i;
const EVENT_NAME_KEYS = new Set(["reason", "target", "actualRoute", "attemptedRoute", "client"]);
const MACHINE_KEYS = new Set(["id", "status", "code", "action", "kind", "state", "tier"]);
const CODE_RE = /^[a-z0-9_]{1,48}$/;
const IPV6_RE = /(?<![\w:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])/gi;

function text(value) {
  return typeof value === "string" ? value : "";
}

function maskedServer(value) {
  const server = text(value);
  if (!server) return "***.***.***.***";
  return redactText(server);
}

export function publicClashMeta(meta) {
  const source = meta && typeof meta === "object" ? meta : {};
  const flags = source.guardFlags && typeof source.guardFlags === "object" ? source.guardFlags : {};
  return {
    clashYamlExists: source.clashYamlExists === true,
    scriptJsExists: source.scriptJsExists === true,
    tunEnabled: source.tunEnabled === true,
    scriptPendingApply: source.scriptPendingApply === true,
    mixedPort: Number.isInteger(source.mixedPort) ? source.mixedPort : null,
    residentialServerMasked: maskedServer(source.residentialServerMasked),
    clashAppliedAt: typeof source.clashAppliedAt === "string" ? source.clashAppliedAt : null,
    scriptUpdatedAt: typeof source.scriptUpdatedAt === "string" ? source.scriptUpdatedAt : null,
    guardFlags: Object.fromEntries(GUARD_FLAG_KEYS.map((key) => [key, flags[key] === true]))
  };
}

export function redactText(value, { maskIp = true, names = [] } = {}) {
  let out = text(value);
  const literals = [...new Set(names.filter((name) => typeof name === "string" && name.trim()).map((name) => name.trim()))]
    .sort((a, b) => b.length - a.length);
  for (const name of literals) {
    if (/^[A-Za-z0-9_-]+$/.test(name)) {
      const escaped = name.replace(/[-]/g, "\\$&");
      out = out.replace(new RegExp(`(?<![A-Za-z0-9_])${escaped}(?![A-Za-z0-9_])`, "g"), "[节点]");
    } else {
      out = out.split(name).join("[节点]");
    }
  }
  out = out
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/)[^\/\s@]+@/gi, "$1[已隐藏]@")
    .replace(/(\b[a-z][a-z0-9+.-]*:\/\/[^\s?#"']*)\?[^\s#"']*/gi, "$1?[已隐藏]")
    .replace(/\bBearer\s+[A-Za-z0-9._~+\/=-]+/gi, "Bearer [已隐藏]")
    .replace(
      /\b(password|passwd|secret|token|api[-_]?key|authorization|private[-_]?key|pre[-_]?shared[-_]?key|username)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;&]+)/gi,
      "$1=[已隐藏]"
    )
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "[UUID]")
    .replace(/(?:\/Users|\/home)\/[^\/\s"'`)）]+/g, "~");
  if (maskIp) {
    out = out
      .replace(/\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b/g, "$1.$2.*.*")
      .replace(IPV6_RE, (match) => (match.includes("::") || match.split(":").length === 8 ? "[IPv6]" : match));
  }
  return out;
}

const LAUNCHER_DIR_RE = /（目录：[^）]*）/g;
const LAUNCHER_RESUME_RE = /，恢复会话 [^）]*/g;

export function publicEvent(event, names = []) {
  if (!event || typeof event !== "object" || Array.isArray(event)) return null;
  const launcher = text(event.rule).startsWith("Launcher:");
  const out = {};
  for (const key of EVENT_KEYS) {
    if (typeof event[key] !== "string") continue;
    let value = event[key];
    if (launcher && key === "target") value = "本机终端会话";
    if (launcher && key === "reason") value = value.replace(LAUNCHER_DIR_RE, "").replace(LAUNCHER_RESUME_RE, "");
    out[key] = redactText(value, { maskIp: true, names: EVENT_NAME_KEYS.has(key) ? names : [] });
  }
  if (typeof event.hostOnly === "string" && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(event.hostOnly)) {
    out.hostOnly = event.hostOnly.toLowerCase();
  }
  return out;
}

export function publicResult(value, names = [], depth = 0, key = "") {
  if (typeof value === "string") return redactText(value, { maskIp: true, names: MACHINE_KEYS.has(key) ? [] : names });
  if (value === null || typeof value === "number" || typeof value === "boolean") return value;
  if (depth > 8) return null;
  if (Array.isArray(value)) return value.slice(0, 200).map((item) => publicResult(item, names, depth + 1, key));
  if (typeof value === "object" && value !== undefined) {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([key]) => !SECRET_KEY_RE.test(key))
        .map(([name, item]) => [name, publicResult(item, names, depth + 1, name)])
    );
  }
  return null;
}

function code(value) {
  return typeof value === "string" && CODE_RE.test(value) ? value : "unknown";
}

export function publicIsolatedCore(status, { maskIp = true, names = [] } = {}) {
  if (!status || typeof status !== "object") return null;
  const out = {
    enabled: status.enabled === true,
    online: status.online === true,
    version: text(status.version),
    pid: Number.isInteger(status.pid) ? status.pid : null,
    port: Number.isInteger(status.port) ? status.port : null,
    binaryPath: status.binaryPath ? redactText(status.binaryPath, { maskIp: false }) : null,
    kernelSource: typeof status.kernelSource === "string" ? status.kernelSource : null,
    sourceApp: typeof status.sourceApp === "string" ? status.sourceApp : null,
    physicalInterface: text(status.physicalInterface),
    physicalIp: status.physicalIp ? redactText(status.physicalIp, { maskIp }) : "",
    hardwarePort: text(status.hardwarePort),
    tunActive: status.tunActive === true,
    tunPartial: status.tunPartial === true,
    ifaceBindActive: status.ifaceBindActive === true,
    ifaceBindReason: redactText(status.ifaceBindReason, { maskIp, names }),
    lockHeldByOther: status.lockHeldByOther === true,
    snapshotImportedAt: typeof status.snapshotImportedAt === "string" ? status.snapshotImportedAt : null,
    relayCount: Number.isFinite(status.relayCount) ? status.relayCount : 0,
    relayGroupNow: text(status.relayGroupNow),
    relayHealthy: status.relayHealthy === true,
    relayRequired: status.relayRequired !== false,
    chainGroupNow: text(status.chainGroupNow),
    chainHealthy: status.chainHealthy === true,
    residentialNodeName: text(status.residentialNodeName),
    residentialServerMasked: maskedServer(status.residentialServerMasked),
    activeConnections: Number.isFinite(status.activeConnections) ? status.activeConnections : 0,
    error: status.error ? redactText(status.error, { maskIp, names }) : null
  };
  return out;
}

export function publicKernelStatus(kernel) {
  if (!kernel || typeof kernel !== "object") return null;
  return {
    ready: kernel.ready === true,
    source: typeof kernel.source === "string" ? kernel.source : null,
    path: kernel.path ? redactText(kernel.path, { maskIp: false }) : null,
    version: typeof kernel.version === "string" ? kernel.version : null,
    pinnedVersion: typeof kernel.pinnedVersion === "string" ? kernel.pinnedVersion : null,
    downloading: kernel.downloading === true,
    progressPct: Number.isFinite(kernel.progressPct) ? kernel.progressPct : 0,
    error: kernel.error ? redactText(kernel.error, { maskIp: true }) : null
  };
}

export function publicSystemHealth(raw, { maskIp = true } = {}) {
  const source = raw && typeof raw === "object" ? raw : {};
  const tun = source.tun && typeof source.tun === "object"
    ? {
        ...source.tun,
        ip: source.tun.ip ? redactText(source.tun.ip, { maskIp }) : source.tun.ip,
        publicRoute: source.tun.publicRoute ? redactText(source.tun.publicRoute, { maskIp }) : source.tun.publicRoute,
        reason: source.tun.reason ? redactText(source.tun.reason, { maskIp }) : source.tun.reason
      }
    : null;
  const desktop = source.desktop && typeof source.desktop === "object"
    ? {
        installed: source.desktop.installed === true,
        appPath: source.desktop.appPath ? redactText(source.desktop.appPath, { maskIp: false }) : null,
        running: source.desktop.running === true,
        hasSafeStorage: source.desktop.hasSafeStorage === true,
        supportDir: source.desktop.supportDir ? redactText(source.desktop.supportDir, { maskIp: false }) : null,
        exists: source.desktop.exists === true,
        sizeBytes: Number.isFinite(source.desktop.sizeBytes) ? source.desktop.sizeBytes : 0,
        lastActiveAt: typeof source.desktop.lastActiveAt === "string" ? source.desktop.lastActiveAt : null,
        signedIn: typeof source.desktop.signedIn === "string" ? source.desktop.signedIn : "none",
        checkedAt: typeof source.desktop.checkedAt === "string" ? source.desktop.checkedAt : null
      }
    : null;
  return {
    tun,
    udpLeaks: source.udpLeaks && typeof source.udpLeaks === "object" ? source.udpLeaks : null,
    desktop,
    kernel: publicKernelStatus(source.kernel)
  };
}

function publicObsEntry(entry, maskIp) {
  if (!entry || typeof entry !== "object") return null;
  return {
    ok: entry.ok === true,
    ip: entry.ip ? redactText(entry.ip, { maskIp }) : "",
    country: text(entry.country),
    colo: text(entry.colo),
    timezone: text(entry.timezone),
    source: text(entry.source),
    latencyMs: Number.isFinite(entry.latencyMs) ? entry.latencyMs : null,
    error: entry.error ? redactText(entry.error, { maskIp }) : null
  };
}

export function publicExitObservation(obs, { maskIp = true } = {}) {
  if (!obs || typeof obs !== "object") return null;
  const out = {
    ok: obs.ok === true,
    ip: obs.ip ? redactText(obs.ip, { maskIp }) : "",
    country: text(obs.country),
    colo: text(obs.colo),
    timezone: text(obs.timezone),
    source: text(obs.source),
    latencyMs: Number.isFinite(obs.latencyMs) ? obs.latencyMs : null,
    checkedAt: typeof obs.checkedAt === "string" ? obs.checkedAt : null
  };
  if (typeof obs.consistent === "boolean") out.consistent = obs.consistent;
  if (obs.reason) out.reason = redactText(obs.reason, { maskIp });
  if (obs.error) out.error = redactText(obs.error, { maskIp });
  if (obs.primary) out.primary = publicObsEntry(obs.primary, maskIp);
  if (obs.secondary) out.secondary = publicObsEntry(obs.secondary, maskIp);
  return out;
}

export function publicExitCheck(result, { maskIp = true } = {}) {
  if (!result || typeof result !== "object") return null;
  return {
    ok: result.ok === true,
    status: typeof result.status === "string" ? result.status : (result.ok ? "ready" : "failed"),
    verified: result.verified === true,
    obs: publicExitObservation(result.obs, { maskIp }),
    verdict: result.verdict && typeof result.verdict === "object"
      ? {
          state: code(result.verdict.state),
          reason: redactText(result.verdict.reason, { maskIp })
        }
      : null,
    error: result.error ? redactText(result.error, { maskIp }) : null
  };
}

export function diagnosticSummary(state) {
  const source = state && typeof state === "object" ? state : {};
  const core = source.isolatedCore || {};
  const version = typeof source.version === "string" && /^[\w.+-]{1,32}$/.test(source.version) ? source.version : "unknown";
  return {
    version,
    gate: { code: code(source.gate?.code), open: source.gate?.open === true },
    configStatus: { code: code(source.configStatus?.code) },
    core: {
      online: core.online === true,
      chainHealthy: core.chainHealthy === true,
      relayHealthy: core.relayHealthy === true
    },
    lease: { verdict: code(source.exitLease?.verdict?.state) }
  };
}
