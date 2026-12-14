import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFile, execFileSync, spawnSync } from "node:child_process";

const FAKE_IP_PREFIXES = ["198.18.", "198.19.", "172.19."];

const EXCLUDED_IFACE_PREFIXES = [
  "utun", "bridge", "vmnet", "vmen", "tap", "lima",
  "awdl", "llw", "p2p", "gif", "stf", "anpi", "ap",
  "lo", "ipsec", "ppp", "feth", "vnic"
];

const STUN_PORTS = new Set([3478, 3479, 5349, 19302, 19305, 19307, 19309]);

const TUN_TTL_MS = 15_000;
const UDP_TTL_MS = 30_000;
const DESKTOP_TTL_MS = 30_000;

let tunCache = { value: null, at: 0 };
let udpCache = { value: null, at: 0 };
let desktopCache = { value: null, at: 0 };

function shSync(cmd, args, timeout = 3000) {
  try {
    return execFileSync(cmd, args, {
      encoding: "utf8",
      timeout,
      maxBuffer: 4 * 1024 * 1024
    });
  } catch {
    return "";
  }
}

function execFileAsync(cmd, args, timeout = 5000) {
  return new Promise((resolve) => {
    execFile(cmd, args, { encoding: "utf8", timeout, maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => {
      if (err) return resolve("");
      resolve(String(stdout || ""));
    });
  });
}

function isExcludedInterface(name) {
  const n = String(name || "").trim().toLowerCase();
  return !n || EXCLUDED_IFACE_PREFIXES.some((prefix) => n.startsWith(prefix));
}

function shortHexId(id) {
  if (!id || typeof id !== "string") return "";
  const s = id.trim();
  if (s.length <= 12) return s;
  return `${s.slice(0, 8)}…${s.slice(-4)}`;
}

// ─────────────────────────────────────────── 1. TUN mode probe

function parseUtunInterfaces() {
  const out = shSync("ifconfig", [], 3000);
  const fakeIpUtuns = [];
  const otherIpv4Utuns = [];
  if (!out) return { fakeIpUtuns, otherIpv4Utuns };

  let cur = null;
  for (const line of out.split("\n")) {
    const header = line.match(/^([a-zA-Z0-9_]+):/);
    if (header) {
      cur = /^utun\d+$/.test(header[1]) ? header[1] : null;
      continue;
    }
    if (!cur) continue;
    const inet = line.match(/\binet\s+(\d+\.\d+\.\d+\.\d+)/);
    if (!inet) continue;
    const ip = inet[1];
    if (FAKE_IP_PREFIXES.some((p) => ip.startsWith(p))) {
      fakeIpUtuns.push({ iface: cur, ip });
    } else if (!ip.startsWith("127.") && !ip.startsWith("169.254.")) {
      otherIpv4Utuns.push({ iface: cur, ip });
    }
  }
  return { fakeIpUtuns, otherIpv4Utuns };
}

function routeToPublic() {
  const out = shSync("route", ["-n", "get", "1.1.1.1"], 3000);
  const iface = out.match(/^\s*interface:\s*(\S+)/m)?.[1] ?? null;
  const gateway = out.match(/^\s*gateway:\s*(\S+)/m)?.[1] ?? null;
  return { iface, gateway };
}

function shardedRoutesVia(iface) {
  if (!iface) return 0;
  const out = shSync("netstat", ["-rn", "-f", "inet"], 3000);
  if (!out) return 0;
  let count = 0;
  for (const line of out.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const cols = trimmed.split(/\s+/);
    if (cols.length < 4) continue;
    const [dest, , flags, netif] = cols;
    if (netif !== iface) continue;
    if (/^UGSc/.test(flags) && /^(?:default|\d+(?:\.\d+)*(?:\/\d+)?)$/.test(dest)) {
      count++;
    }
  }
  return count;
}

/**
 * Passive macOS TUN detection (15s TTL cache).
 * Distinguishes active fake-ip proxy TUN (Clash/mihomo/Surge) from partial/ordinary VPN utun.
 */
export function probeTunMode({ force = false } = {}) {
  const now = Date.now();
  if (!force && tunCache.value && now - tunCache.at < TUN_TTL_MS) {
    return tunCache.value;
  }

  const { fakeIpUtuns, otherIpv4Utuns } = parseUtunInterfaces();
  const pub = routeToPublic();

  let active = false;
  let partial = false;
  let iface = null;
  let ip = null;
  let shards = 0;
  let reason = null;

  if (fakeIpUtuns.length > 0) {
    const chosen = fakeIpUtuns.find((u) => u.iface === pub.iface) || fakeIpUtuns[0];
    iface = chosen.iface;
    ip = chosen.ip;
    shards = shardedRoutesVia(chosen.iface);
    const captured = pub.iface === chosen.iface || shards > 0;
    if (captured) {
      active = true;
      reason = `整机流量正被假 IP TUN 接口 ${iface} (${ip}) 接管（分片路由 ${shards} 条），独立核心将直绑物理网卡以绕过双层转发。`;
    } else {
      partial = true;
      reason = `检测到假 IP 接口 ${iface} (${ip})，但公网路由当前走 ${pub.iface || "未知"}，未形成整机接管。`;
    }
  } else if (otherIpv4Utuns.length > 0) {
    const chosen =
      otherIpv4Utuns.find((u) => u.iface === pub.iface) ||
      otherIpv4Utuns.find((u) => shardedRoutesVia(u.iface) > 0) ||
      otherIpv4Utuns[0];
    iface = chosen.iface;
    ip = chosen.ip;
    shards = shardedRoutesVia(chosen.iface);
    partial = true;
    reason = `检测到常规隧道接口 ${iface} (${ip})（可能为企业或 WireGuard/Tailscale VPN），未识别为假 IP 代理 TUN。`;
  }

  const result = {
    active,
    partial,
    iface,
    ip,
    publicRoute: pub.iface,
    shards,
    reason,
    checkedAt: new Date(now).toISOString()
  };

  tunCache = { value: result, at: now };
  return result;
}

// ─────────────────────────────────────────── 2. Physical interface detection

function parseScutilNwiOrder(nwiOut) {
  const ordered = [];
  const seen = new Set();
  const push = (dev) => {
    const name = String(dev || "").trim();
    if (!name || isExcludedInterface(name) || seen.has(name)) return;
    seen.add(name);
    ordered.push(name);
  };

  const tail = nwiOut.match(/Network interfaces:\s*([^\r\n]+)/);
  if (tail) {
    for (const token of tail[1].split(/[\s,]+/)) {
      push(token);
    }
  }

  const ipv4Seg = nwiOut.split(/IPv4 network interface information/)[1]?.split(/IPv6 network interface information/)[0] || "";
  for (const line of ipv4Seg.split(/\r?\n/)) {
    const m = line.match(/^\s{2,}([a-zA-Z]+\d+)\s*:/);
    if (m) push(m[1]);
  }

  return ordered;
}

function getActiveIpv4ByIface() {
  const ifaces = os.networkInterfaces();
  const map = new Map();
  for (const [dev, addrs] of Object.entries(ifaces)) {
    if (isExcludedInterface(dev)) continue;
    const v4 = (addrs || []).find(
      (a) => a && a.family === "IPv4" && !a.internal && a.address && !a.address.startsWith("169.254.")
    );
    if (v4) map.set(dev, v4.address);
  }
  return map;
}

/**
 * Detects the active physical network interface on macOS.
 * Combines `scutil --nwi` priority order + `networksetup -listallhardwareports` + `os.networkInterfaces()`,
 * falling back to `route -n get default` and active hardware interfaces.
 */
export async function detectPhysicalInterface() {
  const [nwiOut, hwOut, routeOut] = await Promise.all([
    execFileAsync("scutil", ["--nwi"], 4000),
    execFileAsync("networksetup", ["-listallhardwareports"], 5000),
    execFileAsync("route", ["-n", "get", "default"], 4000)
  ]);

  const hardwareMap = new Map();
  let currentPort = "";
  for (const line of hwOut.split(/\r?\n/)) {
    const pm = line.match(/^Hardware Port:\s*(.+)$/);
    if (pm) currentPort = pm[1].trim();
    const dm = line.match(/^Device:\s*(\S+)$/);
    if (dm) {
      const dev = dm[1].trim();
      if (!isExcludedInterface(dev)) {
        hardwareMap.set(dev, currentPort || dev);
      }
    }
  }

  const defaultDev = (routeOut.match(/^\s*interface:\s*(\S+)/m)?.[1] || "").trim();
  const ipv4Map = getActiveIpv4ByIface();
  const nwiOrder = parseScutilNwiOrder(nwiOut);

  const candidates = [];
  const seen = new Set();
  const addCandidate = (dev, priorityRank) => {
    if (!dev || seen.has(dev) || isExcludedInterface(dev)) return;
    const ip = ipv4Map.get(dev);
    if (!ip) return;
    seen.add(dev);
    candidates.push({
      iface: dev,
      ip,
      hardwarePort: hardwareMap.get(dev) || dev,
      isDefault: dev === defaultDev || (priorityRank === 0 && !defaultDev),
      _rank: priorityRank
    });
  };

  // 1. scutil --nwi priority order
  let source = "none";
  for (let i = 0; i < nwiOrder.length; i++) {
    const before = candidates.length;
    addCandidate(nwiOrder[i], i);
    if (candidates.length > before && source === "none") {
      source = "scutil-nwi";
    }
  }

  // 2. Fallback to route -n get default
  if (defaultDev && !isExcludedInterface(defaultDev)) {
    const before = candidates.length;
    addCandidate(defaultDev, 100);
    if (candidates.length > before && source === "none") {
      source = "route-default";
    }
  }

  // 3. Remaining active IPv4 hardware interfaces
  const remaining = [...ipv4Map.keys()]
    .filter((dev) => !seen.has(dev) && (hardwareMap.size === 0 || hardwareMap.has(dev)))
    .sort((a, b) => a.localeCompare(b));
  for (const dev of remaining) {
    const before = candidates.length;
    addCandidate(dev, 200);
    if (candidates.length > before && source === "none") {
      source = "os-interfaces";
    }
  }

  // If hardwareMap filtered everything out (unusual virtualized macOS), accept any non-excluded active IPv4
  if (candidates.length === 0) {
    for (const dev of [...ipv4Map.keys()].sort((a, b) => a.localeCompare(b))) {
      addCandidate(dev, 300);
      if (candidates.length > 0 && source === "none") {
        source = "os-interfaces";
      }
    }
  }

  candidates.sort((a, b) => a._rank - b._rank || Number(b.isDefault) - Number(a.isDefault) || a.iface.localeCompare(b.iface));

  const cleanCandidates = candidates.map(({ _rank, ...rest }) => rest);
  if (cleanCandidates.length === 0) {
    return {
      iface: null,
      ip: "",
      hardwarePort: "",
      isDefault: false,
      source: "none",
      candidates: []
    };
  }

  const primary = cleanCandidates[0];
  return {
    iface: primary.iface,
    ip: primary.ip,
    hardwarePort: primary.hardwarePort,
    isDefault: primary.isDefault,
    source,
    candidates: cleanCandidates
  };
}

// ─────────────────────────────────────────── 3. Passive UDP / STUN leak probe

const UDP_LEAK_TARGETS = [
  { key: "desktop", label: "Claude Desktop", matchers: ["/Claude.app/"] },
  { key: "browsers", label: "宿主机浏览器", matchers: ["/Google Chrome.app/", "/Microsoft Edge.app/"] }
];

function listProcessesPidComm() {
  const out = shSync("ps", ["-Ao", "pid=,comm="], 3000);
  const list = [];
  for (const line of out.split("\n")) {
    const m = line.match(/^\s*(\d+)\s+(.*)$/);
    if (!m) continue;
    list.push({ pid: Number(m[1]), comm: m[2].trim() });
  }
  return list;
}

function queryUdpFlowsForPids(pids) {
  if (!pids.length) return [];
  let out = "";
  try {
    out = execFileSync("lsof", ["-nP", "-iUDP", "-a", "-p", pids.join(",")], {
      encoding: "utf8",
      timeout: 5000,
      maxBuffer: 4 * 1024 * 1024
    });
  } catch (err) {
    // lsof exits 1 when matching processes have no open UDP sockets
    out = err?.stdout ? String(err.stdout) : "";
  }

  const flows = [];
  for (const line of out.split("\n")) {
    const m = line.match(/^(\S+)\s+(\d+)\s+.*\sUDP\s+(\S+->\S+)$/);
    if (!m) continue;
    const [, command, pidStr, pair] = m;
    const arrow = pair.split("->");
    if (arrow.length !== 2) continue;
    const [local, remote] = arrow;
    const external = !/^(127\.|::1|\[::1\]|0\.0\.0\.0|\[::\]|localhost\b)/.test(remote);
    if (!external) continue;
    const lastColon = remote.lastIndexOf(":");
    const port = lastColon >= 0 ? Number(remote.slice(lastColon + 1)) : 0;
    flows.push({
      command,
      pid: Number(pidStr),
      local,
      remote,
      port: Number.isFinite(port) ? port : 0,
      stun: STUN_PORTS.has(port),
      external: true
    });
  }
  return flows;
}

/**
 * Passive zero-packet UDP/STUN socket inspection for Claude Desktop and host browsers (30s TTL cache).
 */
export function probeUdpLeaks({ force = false } = {}) {
  const now = Date.now();
  if (!force && udpCache.value && now - udpCache.at < UDP_TTL_MS) {
    return udpCache.value;
  }

  const procs = listProcessesPidComm();
  const targets = UDP_LEAK_TARGETS.map((t) => {
    const pids = procs
      .filter((p) => t.matchers.some((substr) => p.comm.includes(substr)))
      .map((p) => p.pid);
    const flows = queryUdpFlowsForPids(pids);
    const stun = flows.filter((f) => f.stun);
    return {
      key: t.key,
      label: t.label,
      running: pids.length > 0,
      pids,
      flows,
      stun
    };
  });

  const result = {
    stunDetected: targets.some((t) => t.stun.length > 0),
    udpDetected: targets.some((t) => t.flows.length > 0),
    targets,
    checkedAt: new Date(now).toISOString()
  };

  udpCache = { value: result, at: now };
  return result;
}

// ─────────────────────────────────────────── 4. Claude Desktop passive probe

function computeDirSizeBounded(rootDir, maxEntries = 10000) {
  let totalBytes = 0;
  let seen = 0;
  const stack = [rootDir];
  while (stack.length > 0 && seen < maxEntries) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (seen >= maxEntries) break;
      seen++;
      const full = path.join(dir, ent.name);
      try {
        if (ent.isSymbolicLink()) continue;
        if (ent.isDirectory()) {
          stack.push(full);
        } else if (ent.isFile()) {
          totalBytes += fs.statSync(full).size;
        }
      } catch {
        // ignore transient or permission-denied files
      }
    }
  }
  return totalBytes;
}

function findDesktopLastActiveMs(supportDir) {
  const probes = [
    "Cookies",
    "Preferences",
    path.join("Local Storage", "leveldb"),
    "Session Storage",
    "Network Persistent State"
  ];
  let newest = 0;
  for (const rel of probes) {
    try {
      const st = fs.statSync(path.join(supportDir, rel));
      if (st.mtimeMs > newest) newest = st.mtimeMs;
    } catch {}
  }
  return newest;
}

function hasClaudeSafeStorage() {
  // Strictly omit -w so macOS Keychain never triggers an authorization dialog.
  const r = spawnSync("security", ["find-generic-password", "-s", "Claude Safe Storage"], {
    encoding: "utf8",
    timeout: 4000
  });
  return r.status === 0;
}

function isClaudeDesktopRunning() {
  const out = shSync("ps", ["-Ao", "comm="], 3000);
  if (!out) return false;
  return out.split("\n").some((line) => /\/Claude\.app\/Contents\/MacOS\/Claude$/.test(line.trim()));
}

/**
 * Passive local probe for Claude Desktop presence, running state, and Keychain Safe Storage (30s TTL cache).
 */
export function probeClaudeDesktop({ force = false } = {}) {
  const now = Date.now();
  if (!force && desktopCache.value && now - desktopCache.at < DESKTOP_TTL_MS) {
    return desktopCache.value;
  }

  const home = os.homedir();
  const appCandidates = [
    "/Applications/Claude.app",
    path.join(home, "Applications", "Claude.app")
  ];
  const appPath = appCandidates.find((p) => fs.existsSync(p)) || null;
  const supportDir = path.join(home, "Library", "Application Support", "Claude");
  const exists = fs.existsSync(supportDir);
  const running = isClaudeDesktopRunning();
  const hasSafeStorage = hasClaudeSafeStorage();
  const lastActiveMs = exists ? findDesktopLastActiveMs(supportDir) : 0;

  let signedIn = "none";
  if (running && hasSafeStorage) signedIn = "running";
  else if (running) signedIn = "running-no-key";
  else if (!hasSafeStorage) signedIn = lastActiveMs ? "maybe" : "none";
  else signedIn = lastActiveMs && now - lastActiveMs < 30 * 86400_000 ? "likely" : "stale";

  const result = {
    installed: Boolean(appPath),
    appPath,
    running,
    hasSafeStorage,
    supportDir,
    exists,
    sizeBytes: exists ? computeDirSizeBounded(supportDir) : 0,
    lastActiveAt: lastActiveMs ? new Date(lastActiveMs).toISOString() : null,
    signedIn,
    checkedAt: new Date(now).toISOString()
  };

  desktopCache = { value: result, at: now };
  return result;
}

// ─────────────────────────────────────────── 5. Device identity probe & rotation

function isClaudeCliRunning() {
  const out = shSync("ps", ["-Ao", "comm="], 3000);
  if (!out) return false;
  return out.split("\n").some((line) => {
    const trimmed = line.trim();
    // Exact lowercase `claude` binary name; never matches Claude.app or ClaudeGuard
    return /(?:^|\/)claude$/.test(trimmed);
  });
}

function claudeJsonPath() {
  return path.join(os.homedir(), ".claude.json");
}

/**
 * Reads default ~/.claude.json device identifiers and CLI running state. Never throws on missing/malformed files.
 */
export function probeDeviceIdentity() {
  const filePath = claudeJsonPath();
  const claudeRunning = isClaudeCliRunning();
  let exists = false;
  let userID = null;
  let machineID = null;
  let hasOauthAccount = false;
  let email = "";

  try {
    if (fs.existsSync(filePath)) {
      exists = true;
      const raw = fs.readFileSync(filePath, "utf8");
      const data = JSON.parse(raw);
      if (data && typeof data === "object") {
        if (typeof data.userID === "string" && data.userID.trim()) {
          userID = data.userID.trim();
        }
        if (typeof data.machineID === "string" && data.machineID.trim()) {
          machineID = data.machineID.trim();
        }
        if (data.oauthAccount && typeof data.oauthAccount === "object") {
          hasOauthAccount = Boolean(data.oauthAccount.accountUuid || data.oauthAccount.emailAddress);
          email = typeof data.oauthAccount.emailAddress === "string" ? data.oauthAccount.emailAddress : "";
        }
      }
    }
  } catch {
    // Malformed or unreadable file: return safe defaults
  }

  return {
    exists,
    path: filePath,
    userID,
    machineID,
    userIdShort: shortHexId(userID),
    machineIdShort: shortHexId(machineID),
    hasOauthAccount,
    email,
    claudeRunning
  };
}

/**
 * Safely rotates userID & machineID in ~/.claude.json without touching oauthAccount.
 * Refuses if Claude Code CLI is currently running; backs up first and writes atomically (mode 0o600).
 */
export function rotateDeviceIdentity() {
  if (isClaudeCliRunning()) {
    return {
      ok: false,
      error: "检测到 Claude Code 正在运行，请先退出所有 CLI 会话后再轮换设备码"
    };
  }

  const filePath = claudeJsonPath();
  const existed = fs.existsSync(filePath);
  let data = {};
  let rawOriginal = null;

  if (existed) {
    try {
      rawOriginal = fs.readFileSync(filePath, "utf8");
      const parsed = JSON.parse(rawOriginal);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return {
          ok: false,
          error: "~/.claude.json 格式异常（非 JSON 对象），已中止轮换以保护现有配置"
        };
      }
      data = parsed;
    } catch (err) {
      return {
        ok: false,
        error: `读取或解析 ~/.claude.json 失败（${err.message}），已中止轮换以保护登录配置`
      };
    }
  }

  let backupPath = null;
  if (existed && rawOriginal !== null) {
    backupPath = `${filePath}.bak-${Date.now()}`;
    try {
      fs.writeFileSync(backupPath, rawOriginal, { mode: 0o600 });
      fs.chmodSync(backupPath, 0o600);
    } catch (err) {
      return {
        ok: false,
        error: `备份 ~/.claude.json 失败（${err.message}），已中止轮换`
      };
    }
  }

  const previousUserIdShort = shortHexId(typeof data.userID === "string" ? data.userID : "");
  const newUserID = crypto.randomBytes(32).toString("hex");
  const newMachineID = crypto.randomBytes(32).toString("hex");

  // Replace ONLY device identifiers; preserve oauthAccount and all other settings untouched
  data.userID = newUserID;
  data.machineID = newMachineID;
  delete data.summonSidKey;
  delete data.remoteControlMachineId;

  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  try {
    fs.writeFileSync(tmpPath, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, filePath);
    fs.chmodSync(filePath, 0o600);
  } catch (err) {
    try { fs.unlinkSync(tmpPath); } catch {}
    return {
      ok: false,
      error: `写入 ~/.claude.json 失败：${err.message}`
    };
  }

  return {
    ok: true,
    backupPath,
    previousUserIdShort,
    newUserIdShort: shortHexId(newUserID),
    newMachineIdShort: shortHexId(newMachineID)
  };
}
