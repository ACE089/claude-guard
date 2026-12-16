import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import { execFile, spawn } from "node:child_process";

import { detectPhysicalInterface, probeTunMode } from "./system-probes.mjs";
import { findBestMihomoBinary, getKernelStatus, installPinnedKernel } from "./mihomo-kernel.mjs";
import { importNodesFromSource, maskServerHost } from "./proxy-sources.mjs";
import {
  getIsolatedGroupNames, getSnapshotExitName, isSnapshotOnlySource, routeHealth, SELECT_EXIT_REASON, SetupError,
  snapshotSourceMatches
} from "./proxy-selection.mjs";
import { RELAY_UPDATE_DOMAINS, writePrivateFile } from "./config-store.mjs";

export { detectPhysicalInterface };

function defaultClashVergeYamlPath() {
  return path.join(
    os.homedir(),
    "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"
  );
}

const VALID_BIND_MODES = new Set(["auto", "always", "off"]);

function execFileAsync(cmd, args, timeout = 12000) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) return reject(new Error((stderr || err.message || "").trim()));
      resolve({ stdout: stdout.trim(), stderr: stderr.trim() });
    });
  });
}

function isPidAlive(pid) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 1) return false;
  try {
    process.kill(n, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

export function findMihomoBinary(stateDir = null) {
  return findBestMihomoBinary(stateDir)?.path || null;
}

export async function importNodesFromClash({
  clashYamlPath,
  scriptJsPath,
  residentialNodeName,
  existingSnapshot = null,
  appId = "auto"
} = {}) {
  return importNodesFromSource({
    appId,
    configPath: clashYamlPath,
    scriptJsPath,
    residentialNodeName,
    existingSnapshot
  });
}

export class IsolatedMihomoManager {
  constructor({
    stateDir,
    clashYamlPath,
    scriptJsPath,
    corePort = 17898,
    chainGroupName,
    relayGroupName,
    residentialNodeName = "",
    proxySourceApp = "auto",
    singleProxy = false,
    relayUpdateDownloads = true,
    bindPhysicalIfaceMode = "auto",
    onEvent = () => {}
  }) {
    this.stateDir = stateDir;
    this.coreDir = path.join(stateDir, "isolated-core");
    const portSuffix = corePort === 17898 ? "" : `-${corePort}`;
    this.snapshotPath = path.join(this.coreDir, "nodes.json");
    this.configPath = path.join(this.coreDir, `config${portSuffix}.yaml`);
    this.pidPath = path.join(this.coreDir, `mihomo${portSuffix}.pid`);
    this.lockPath = path.join(this.coreDir, `instance${portSuffix}.lock`);
    this.logPath = path.join(this.coreDir, `mihomo${portSuffix}.log`);
    this.sockDir = path.join("/tmp", `claudeguard-${process.getuid()}`);
    this.sockPath = path.join(this.sockDir, `mihomo${portSuffix}.sock`);

    this.clashYamlPath = clashYamlPath;
    this.scriptJsPath = scriptJsPath;
    this.corePort = corePort;
    const groups = getIsolatedGroupNames({ chainGroupName, relayGroupName });
    this.chainGroupName = groups.chainGroupName;
    this.relayGroupName = groups.relayGroupName;
    this.residentialNodeName = residentialNodeName.trim();
    this.proxySourceApp = typeof proxySourceApp === "string" && proxySourceApp.trim()
      ? proxySourceApp.trim().toLowerCase()
      : "auto";
    this.singleProxy = singleProxy === true;
    this.relayUpdateDownloads = relayUpdateDownloads !== false;
    this.bindPhysicalIfaceMode = VALID_BIND_MODES.has(bindPhysicalIfaceMode)
      ? bindPhysicalIfaceMode
      : "auto";
    this.onEvent = onEvent;

    this.proxyUser = "guard";
    this.proxyPass = crypto.randomBytes(32).toString("hex");
    this.apiSecret = crypto.randomBytes(32).toString("hex");

    this.child = null;
    this.snapshot = null;
    this.snapshotRevision = 0;
    this.physicalIface = null;
    this.boundIface = null;
    this.binaryPath = null;
    this.restarting = false;
    this.stopping = false;

    this.status = {
      enabled: true,
      online: false,
      version: "",
      pid: null,
      port: corePort,
      binaryPath: null,
      kernelSource: null,
      sourceApp: null,
      physicalInterface: "",
      physicalIp: "",
      hardwarePort: "",
      tunActive: false,
      tunPartial: false,
      ifaceBindActive: false,
      ifaceBindReason: "",
      lockHeldByOther: false,
      snapshotImportedAt: null,
      relayCount: 0,
      relayGroupNow: "",
      relayHealthy: false,
      relayRequired: !this.singleProxy,
      chainGroupNow: "",
      chainHealthy: false,
      residentialNodeName: this.residentialNodeName,
      residentialServerMasked: "***.***.***.***",
      activeConnections: 0,
      error: null
    };
  }

  ensureDirs() {
    fs.mkdirSync(this.coreDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(this.coreDir, 0o700);
    fs.mkdirSync(this.sockDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(this.sockDir, 0o700);
  }

  updateOptions({ proxySourceApp, residentialNodeName, singleProxy, relayUpdateDownloads, bindPhysicalIfaceMode } = {}) {
    if (typeof proxySourceApp === "string" && proxySourceApp.trim()) {
      this.proxySourceApp = proxySourceApp.trim().toLowerCase();
    }
    if (typeof residentialNodeName === "string") {
      this.residentialNodeName = residentialNodeName.trim();
      this.status.residentialNodeName = this.getSelectedExitName();
    }
    if (typeof singleProxy === "boolean") {
      this.singleProxy = singleProxy;
      this.status.relayRequired = !singleProxy;
    }
    if (typeof relayUpdateDownloads === "boolean") {
      this.relayUpdateDownloads = relayUpdateDownloads;
    }
    if (typeof bindPhysicalIfaceMode === "string" && VALID_BIND_MODES.has(bindPhysicalIfaceMode)) {
      this.bindPhysicalIfaceMode = bindPhysicalIfaceMode;
    }
    return {
      proxySourceApp: this.proxySourceApp,
      residentialNodeName: this.residentialNodeName,
      singleProxy: this.singleProxy,
      relayUpdateDownloads: this.relayUpdateDownloads,
      bindPhysicalIfaceMode: this.bindPhysicalIfaceMode
    };
  }

  async getKernelStatus() {
    return getKernelStatus(this.stateDir);
  }

  async installKernel(onProgress) {
    await installPinnedKernel(this.stateDir, onProgress);
    const best = findBestMihomoBinary(this.stateDir);
    if (best) {
      this.binaryPath = best.path;
      this.status.binaryPath = best.path;
      this.status.kernelSource = best.source;
    }
    return getKernelStatus(this.stateDir);
  }

  // ─────────────────────────────────────────── Cross-process instance.lock

  _readLock() {
    try {
      if (!fs.existsSync(this.lockPath)) return null;
      const parsed = JSON.parse(fs.readFileSync(this.lockPath, "utf8"));
      return parsed && typeof parsed === "object" ? parsed : null;
    } catch {
      return null;
    }
  }

  _writeLock(childPid) {
    try {
      this.ensureDirs();
      const payload = {
        owner: process.pid,
        pid: childPid,
        port: this.corePort,
        startedAt: new Date().toISOString()
      };
      const tmp = `${this.lockPath}.tmp-${process.pid}`;
      fs.writeFileSync(tmp, `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o600 });
      fs.chmodSync(tmp, 0o600);
      fs.renameSync(tmp, this.lockPath);
      this.status.lockHeldByOther = false;
    } catch {}
  }

  _clearOwnLock() {
    try {
      const held = this._readLock();
      if (!held || held.owner === process.pid) {
        if (fs.existsSync(this.lockPath)) fs.unlinkSync(this.lockPath);
      }
    } catch {}
  }

  /**
   * Acquires cross-process instance.lock before spawning.
   * Refuses cleanly if another live ClaudeGuard process holds the lock;
   * reaps orphan child PID if the previous owner crashed.
   */
  _acquireLock() {
    this.ensureDirs();
    const held = this._readLock();
    if (!held) {
      this.status.lockHeldByOther = false;
      return;
    }

    const ownerPid = Number(held.owner);
    if (ownerPid && ownerPid !== process.pid && isPidAlive(ownerPid)) {
      this.status.lockHeldByOther = true;
      this.status.online = false;
      const msg = `独立代理核心锁正被另一个 ClaudeGuard 实例持有（owner PID ${ownerPid}，端口 ${held.port || this.corePort}），请先退出另一实例`;
      this.status.error = msg;
      throw new Error(msg);
    }

    // Owner is dead (or stale self-lock): reap orphan mihomo child if still running
    const orphanPid = Number(held.pid);
    if (ownerPid !== process.pid && orphanPid > 1 && orphanPid !== process.pid && isPidAlive(orphanPid)) {
      try {
        process.kill(orphanPid, "SIGTERM");
      } catch {}
    }

    try {
      if (fs.existsSync(this.lockPath)) fs.unlinkSync(this.lockPath);
    } catch {}
    this.status.lockHeldByOther = false;
  }

  // ─────────────────────────────────────────── Snapshot & multi-source import

  getSelectedExitName() {
    return this.residentialNodeName;
  }

  matchesSnapshot(snapshot) {
    const name = this.getSelectedExitName();
    return Boolean(name && getSnapshotExitName(snapshot, name, this.singleProxy) && snapshotSourceMatches(snapshot, this.proxySourceApp));
  }

  loadSnapshot() {
    try {
      const data = JSON.parse(fs.readFileSync(this.snapshotPath, "utf8"));
      return this.matchesSnapshot(data) ? data : null;
    } catch {
      return null;
    }
  }

  rememberSnapshot(snapshot) {
    this.snapshot = snapshot;
    this.status.residentialNodeName = this.getSelectedExitName();
    this.status.snapshotImportedAt = snapshot?.importedAt || null;
    this.status.sourceApp = snapshot ? snapshot.sourceApp || "clash-verge" : null;
    this.status.relayCount = snapshot?.relayNodes.length || 0;
    this.status.residentialServerMasked = snapshot
      ? snapshot.residentialServerMasked || maskServerHost(snapshot.residentialNode.server)
      : "***.***.***.***";
  }

  saveSnapshot(snapshot) {
    writePrivateFile(this.snapshotPath, JSON.stringify(snapshot, null, 2));
    this.snapshotRevision++;
    this.rememberSnapshot(snapshot);
  }

  captureConfigChange() {
    let bytes = null;
    try {
      bytes = fs.readFileSync(this.snapshotPath);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    let configBytes = null;
    try {
      configBytes = fs.readFileSync(this.configPath);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    return {
      bytes, configBytes, snapshot: this.snapshot, snapshotRevision: this.snapshotRevision,
      child: this.child, binaryPath: this.binaryPath, status: { ...this.status }
    };
  }

  async restoreConfigChange(previous, options) {
    const snapshotChanged = this.snapshotRevision !== previous.snapshotRevision;
    this.updateOptions(options);
    this.binaryPath = previous.binaryPath;
    let restoredRunningCore = false;
    try {
      if (previous.child && this.child !== previous.child) {
        if (!previous.snapshot) throw new Error("找不到此前运行的节点快照");
        const restored = await this._spawnWithSnapshot(previous.snapshot);
        if (!restored.online || !restored.chainHealthy || !restored.relayHealthy) throw new Error("旧代理核心未能恢复");
        restoredRunningCore = true;
      } else if (!previous.child && this.child) {
        await this.stop();
      }
    } finally {
      try {
        if (!restoredRunningCore) {
          if (previous.configBytes === null) {
            fs.rmSync(this.configPath, { force: true });
          } else if (this.child !== previous.child && previous.configBytes !== undefined) {
            writePrivateFile(this.configPath, previous.configBytes);
          }
        }
      } finally {
        try {
          if (snapshotChanged) {
            if (previous.bytes === null) fs.rmSync(this.snapshotPath, { force: true });
            else writePrivateFile(this.snapshotPath, previous.bytes);
            this.snapshotRevision = previous.snapshotRevision;
          }
        } finally {
          this.rememberSnapshot(previous.snapshot);
        }
      }
    }
    if (this.child === previous.child) this.status = previous.status;
  }

  _importSnapshot(existingSnapshot = null, setupInput = undefined) {
    if (isSnapshotOnlySource(this.proxySourceApp)) {
      if (setupInput === undefined) {
        throw new SetupError("未找到与当前选择匹配的已导入节点，请在首次设置向导中重新导入");
      }
      return importNodesFromSource({
        appId: this.proxySourceApp,
        residentialNodeName: this.residentialNodeName,
        existingSnapshot,
        singleProxy: this.singleProxy,
        setupInput
      });
    }
    const isCustomClashPath =
      Boolean(this.clashYamlPath) &&
      path.resolve(this.clashYamlPath) !== path.resolve(defaultClashVergeYamlPath()) &&
      fs.existsSync(this.clashYamlPath);

    let configPath;
    if ((this.proxySourceApp === "clash-verge" || this.proxySourceApp === "auto") && isCustomClashPath) {
      configPath = this.clashYamlPath;
    }

    return importNodesFromSource({
      appId: this.proxySourceApp,
      configPath,
      scriptJsPath: this.scriptJsPath,
      residentialNodeName: this.residentialNodeName,
      existingSnapshot,
      singleProxy: this.singleProxy
    });
  }

  // ─────────────────────────────────────────── TUN-aware physical interface binding

  async _resolveInterfaceBinding({ forceTun = true } = {}) {
    const tun = probeTunMode({ force: forceTun });
    const ifaceInfo = await detectPhysicalInterface();

    this.physicalIface = ifaceInfo?.iface ? ifaceInfo : null;
    this.status.physicalInterface = ifaceInfo?.iface || "";
    this.status.physicalIp = ifaceInfo?.ip || "";
    this.status.hardwarePort = ifaceInfo?.hardwarePort || "";
    this.status.tunActive = Boolean(tun.active);
    this.status.tunPartial = Boolean(tun.partial);

    let bindIface = null;
    let ifaceBindActive = false;
    let ifaceBindReason = "";

    if (this.bindPhysicalIfaceMode === "always") {
      if (!ifaceInfo?.iface) {
        throw new Error("未检测到可用的物理网卡 IPv4 接口（当前物理网卡绑定模式为 always）");
      }
      bindIface = ifaceInfo.iface;
      ifaceBindActive = true;
      ifaceBindReason = `强制绑定物理网卡 ${ifaceInfo.iface}（${ifaceInfo.hardwarePort}）`;
    } else if (this.bindPhysicalIfaceMode === "off") {
      bindIface = null;
      ifaceBindActive = false;
      ifaceBindReason = "已手动关闭物理网卡绑定，跟随系统默认路由";
    } else {
      // mode === "auto"
      if (tun.active) {
        if (ifaceInfo?.iface) {
          bindIface = ifaceInfo.iface;
          ifaceBindActive = true;
          ifaceBindReason = `检测到假 IP 代理 TUN（${tun.iface}），已绑定物理网卡 ${ifaceInfo.iface} 绕过双层代理`;
        } else {
          bindIface = null;
          ifaceBindActive = false;
          ifaceBindReason = `检测到假 IP TUN（${tun.iface}），但未找到可用物理网卡，已回退不绑定`;
        }
      } else if (tun.partial) {
        bindIface = null;
        ifaceBindActive = false;
        ifaceBindReason = `检测到常规隧道（${tun.iface || "VPN"}），自动跳过物理网卡绑定以避免破坏企业 VPN`;
      } else if (ifaceInfo?.iface) {
        bindIface = ifaceInfo.iface;
        ifaceBindActive = true;
        ifaceBindReason = `已绑定物理网卡 ${ifaceInfo.iface}（${ifaceInfo.hardwarePort}）`;
      } else {
        bindIface = null;
        ifaceBindActive = false;
        ifaceBindReason = "未检测到可用物理网卡，已回退默认系统路由";
      }
    }

    this.status.ifaceBindActive = ifaceBindActive;
    this.status.ifaceBindReason = ifaceBindReason;

    return { bindIface, ifaceBindActive, ifaceBindReason, ifaceInfo, tun };
  }

  buildRuntimeConfig(snapshot, ifaceName = null, credentials = this) {
    const selectedExitName = this.getSelectedExitName();
    if (!selectedExitName) throw new Error(SELECT_EXIT_REASON);
    if (!this.matchesSnapshot(snapshot)) {
      throw new Error(`独立快照中没有当前选择的出口节点「${selectedExitName}」`);
    }

    const residential = {
      ...snapshot.residentialNode,
      name: selectedExitName,
      ...(this.singleProxy ? {} : { "dialer-proxy": this.relayGroupName }),
      udp: false
    };
    const proxies = this.singleProxy ? [residential] : [...snapshot.relayNodes, residential];
    const relayNames = snapshot.relayNodes.map((p) => p.name);
    const relayGroups = this.singleProxy ? [] : [{
      name: this.relayGroupName,
      type: "url-test",
      url: "https://www.gstatic.com/generate_204",
      interval: 300,
      tolerance: 50,
      proxies: relayNames
    }];

    const defaultBootstrapDns = ["223.5.5.5", "119.29.29.29", "1.1.1.1"];
    const proxyServerDns = ["https://223.5.5.5/dns-query", "https://1.1.1.1/dns-query"];

    const relayUpdateRules = (!this.singleProxy && this.relayUpdateDownloads)
      ? RELAY_UPDATE_DOMAINS.map(
        (domain) => `AND,((IN-USER,${this.proxyUser}),(DOMAIN,${domain})),${this.relayGroupName}`
      )
      : [];

    // JSON is valid YAML 1.2 and avoids all YAML quoting/escaping pitfalls.
    const cfg = {
      "mixed-port": this.corePort,
      "bind-address": "127.0.0.1",
      "allow-lan": false,
      authentication: [`${this.proxyUser}:${credentials.proxyPass}`],
      "skip-auth-prefixes": [],
      mode: "rule",
      ipv6: false,
      "log-level": "warning",
      "find-process-mode": "off",
      "unified-delay": true,
      "tcp-concurrent": true,
      "geo-auto-update": false,
      "external-controller": "",
      "external-controller-unix": this.sockPath,
      secret: credentials.apiSecret,
      tun: { enable: false },
      profile: { "store-selected": false },
      dns: {
        enable: true,
        ipv6: false,
        "use-hosts": false,
        "use-system-hosts": false,
        "default-nameserver": defaultBootstrapDns,
        "proxy-server-nameserver": proxyServerDns,
        nameserver: [
          `https://1.1.1.1/dns-query#${this.chainGroupName}`,
          `https://8.8.8.8/dns-query#${this.chainGroupName}`
        ]
      },
      proxies,
      "proxy-groups": [
        ...relayGroups,
        {
          name: this.chainGroupName,
          type: "select",
          proxies: [selectedExitName]
        }
      ],
      rules: [
        "NETWORK,UDP,REJECT-DROP",
        "IP-CIDR6,::/0,REJECT-DROP,no-resolve",
        ...relayUpdateRules,
        `IN-USER,${this.proxyUser},${this.chainGroupName}`,
        "MATCH,REJECT-DROP"
      ]
    };

    if (ifaceName) {
      cfg["interface-name"] = ifaceName;
    }

    return cfg;
  }

  async validateConfig(binaryPath, configObj) {
    this.ensureDirs();
    const tmpPath = path.join(this.coreDir, `validate-${crypto.randomUUID()}.yaml`);
    fs.writeFileSync(tmpPath, JSON.stringify(configObj, null, 2), { mode: 0o600 });
    try {
      await execFileAsync(binaryPath, ["-t", "-d", this.coreDir, "-f", tmpPath], 15000);
    } catch (err) {
      throw new Error(`独立 Mihomo 配置校验失败：${err.message}`);
    } finally {
      try { fs.unlinkSync(tmpPath); } catch {}
    }
  }

  killStalePid() {
    try {
      if (fs.existsSync(this.pidPath)) {
        const pid = Number(fs.readFileSync(this.pidPath, "utf8").trim());
        if (pid > 1 && pid !== process.pid) {
          try { process.kill(pid, "SIGTERM"); } catch {}
        }
        fs.unlinkSync(this.pidPath);
      }
    } catch {}
    try {
      if (fs.existsSync(this.sockPath)) fs.unlinkSync(this.sockPath);
    } catch {}
  }

  apiRequest(method, apiPath, timeout = 2500) {
    return new Promise((resolve, reject) => {
      if (!fs.existsSync(this.sockPath)) {
        return reject(new Error("独立 Mihomo socket 未就绪"));
      }
      const req = http.request(
        {
          socketPath: this.sockPath,
          path: apiPath,
          method,
          headers: { Authorization: `Bearer ${this.apiSecret}` },
          timeout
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
            try { resolve(JSON.parse(body)); } catch { resolve({ raw: body }); }
          });
        }
      );
      req.on("error", reject);
      req.on("timeout", () => req.destroy(new Error("独立 Mihomo API 超时")));
      req.end();
    });
  }

  async waitForReady(timeoutMs = 8000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (!this.child || this.child.exitCode !== null) {
        throw new Error("独立 Mihomo 进程提前退出，请查看 mihomo.log");
      }
      try {
        const ver = await this.apiRequest("GET", "/version", 1000);
        if (ver && ver.version) return ver;
      } catch {}
      await new Promise((r) => setTimeout(r, 150));
    }
    throw new Error("等待独立 Mihomo 就绪超时");
  }

  async start() {
    this.stopping = false;
    if (!this.getSelectedExitName()) {
      this.status.online = false;
      this.status.error = SELECT_EXIT_REASON;
      return this.status;
    }

    this.ensureDirs();
    try {
      this._acquireLock();
    } catch {
      return this.status;
    }
    const best = findBestMihomoBinary(this.stateDir);
    this.binaryPath = best?.path || null;
    this.status.binaryPath = this.binaryPath;
    this.status.kernelSource = best?.source || null;
    if (!best) {
      this.status.online = false;
      this.status.error = "未找到可用的 Mihomo 内核，请在配置页点击「下载内置内核」或安装 Clash Verge";
      return this.status;
    }

    const frozen = this.loadSnapshot();
    const snapshot = frozen || this._importSnapshot(null);
    const status = await this._spawnWithSnapshot(snapshot);
    if (!status.online || !status.chainHealthy || !status.relayHealthy) throw new Error(status.error || "独立核心未能采用所选出口");
    if (frozen) this.rememberSnapshot(frozen);
    else this.saveSnapshot(snapshot);
    return status;
  }

  async _spawnWithSnapshot(snap) {
    this._acquireLock();

    const binding = await this._resolveInterfaceBinding({ forceTun: true });

    // Validate fresh credentials without changing the running core's credentials.
    const credentials = {
      proxyPass: crypto.randomBytes(32).toString("hex"),
      apiSecret: crypto.randomBytes(32).toString("hex")
    };
    const runtimeCfg = this.buildRuntimeConfig(snap, binding.bindIface, credentials);
    await this.validateConfig(this.binaryPath, runtimeCfg);

    await this.stop();
    this.stopping = false;
    this.killStalePid();
    this.proxyPass = credentials.proxyPass;
    this.apiSecret = credentials.apiSecret;

    writePrivateFile(this.configPath, JSON.stringify(runtimeCfg, null, 2));
    const logFd = fs.openSync(this.logPath, "a", 0o600);
    let child;
    try {
      child = spawn(this.binaryPath, ["-d", this.coreDir, "-f", this.configPath], {
        stdio: ["ignore", logFd, logFd],
        env: {
          PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
          HOME: this.coreDir
        }
      });
    } finally {
      fs.closeSync(logFd);
    }
    this.child = child;
    this.boundIface = binding.bindIface;
    const spawned = new Promise((resolve, reject) => {
      child.once("spawn", resolve);
      child.once("error", reject);
    });
    child.on("exit", (code, signal) => {
      if (this.child === child) {
        this.child = null;
        this.status.online = false;
        this.status.chainHealthy = false;
        this.status.relayHealthy = false;
        if (!this.stopping && !this.restarting) {
          this.status.error = `独立 Mihomo 异常退出 (code=${code}, signal=${signal})`;
        }
      }
    });

    try {
      await spawned;
      writePrivateFile(this.pidPath, String(child.pid));
      this.status.pid = child.pid;
      const ver = await this.waitForReady(8000);
      this._writeLock(child.pid);
      this.status.online = true;
      this.status.version = ver.version || "";
      this.status.error = null;
      await this.pollHealth();
      return this.status;
    } catch (err) {
      await this.stop();
      this.status.online = false;
      this.status.error = err.message;
      throw err;
    }
  }

  async restart() {
    if (!this.binaryPath) {
      const best = findBestMihomoBinary(this.stateDir);
      this.binaryPath = best?.path || null;
      this.status.binaryPath = this.binaryPath;
      this.status.kernelSource = best?.source || null;
    }
    const snap = this.snapshot || this.loadSnapshot();
    if (!this.matchesSnapshot(snap) || !this.binaryPath) {
      return this.start();
    }
    this.restarting = true;
    try {
      return await this._spawnWithSnapshot(snap);
    } finally {
      this.restarting = false;
    }
  }

  async syncFromClashAndRestart(setupInput = undefined, { verifyExit = null } = {}) {
    const existingSnapshot = this.snapshot || this.loadSnapshot();
    if (!this.getSelectedExitName()) throw new Error(SELECT_EXIT_REASON);
    this._acquireLock();

    const best = findBestMihomoBinary(this.stateDir);
    this.binaryPath = best?.path || null;
    this.status.binaryPath = this.binaryPath;
    this.status.kernelSource = best?.source || null;
    if (!this.binaryPath) {
      throw new SetupError("未找到可用的 Mihomo 内核，请先下载内置内核或安装 Clash Verge");
    }

    const newSnap = this._importSnapshot(existingSnapshot, setupInput);
    this.restarting = true;
    try {
      const status = await this._spawnWithSnapshot(newSnap);
      if (!status.online || !status.chainHealthy || !status.relayHealthy) throw new Error(status.error || "独立核心未能采用所选出口");
      if (typeof verifyExit === "function") {
        await verifyExit(newSnap, status);
      }
      this.saveSnapshot(newSnap);
      return status;
    } finally {
      this.restarting = false;
    }
  }

  async checkPhysicalInterfaceChange(withRoutingChange) {
    if (!this.matchesSnapshot(this.snapshot) || !this.binaryPath || this.restarting || this.stopping || this.status.lockHeldByOther) {
      return false;
    }
    try {
      const prevBound = this.boundIface;
      const prevIface = this.physicalIface?.iface || "";
      const binding = await this._resolveInterfaceBinding({ forceTun: false });
      const nextBound = binding.bindIface;

      if (nextBound !== prevBound) {
        this.restarting = true;
        try {
          await withRoutingChange(() => this._spawnWithSnapshot(this.snapshot));
          const fromDesc = prevBound || prevIface || "系统路由";
          const toDesc = nextBound || "系统路由（未绑定物理口）";
          this.onEvent({
            action: "allowed",
            category: "system",
            source: "isolated-core",
            clientId: "system",
            client: "独立代理核心",
            protocol: "NIC Rebind",
            target: `${fromDesc} → ${toDesc}`,
            attemptedRoute: binding.ifaceInfo?.hardwarePort
              ? `出站绑定切换 (${binding.ifaceInfo.hardwarePort})`
              : "出站绑定切换",
            actualRoute: nextBound ? `独立 Mihomo 已重绑 ${nextBound}` : "独立 Mihomo 跟随系统路由",
            rule: "Core:Interface-Rebind",
            reason: `${binding.ifaceBindReason}（此前绑定：${fromDesc}）。`
          });
          return true;
        } finally {
          this.restarting = false;
        }
      }
    } catch {}
    return false;
  }

  async pollHealth() {
    try {
      const tun = probeTunMode();
      this.status.tunActive = Boolean(tun.active);
      this.status.tunPartial = Boolean(tun.partial);
    } catch {}

    if (!this.child || this.child.exitCode !== null) {
      this.status.online = false;
      this.status.chainHealthy = false;
      this.status.relayHealthy = false;
      return this.status;
    }
    try {
      const [ver, proxiesResp, connsResp] = await Promise.all([
        this.apiRequest("GET", "/version", 1500),
        this.apiRequest("GET", "/proxies", 1500),
        this.apiRequest("GET", "/connections", 1500).catch(() => ({ connections: [] }))
      ]);
      const proxies = proxiesResp.proxies || {};
      const selectedExitName = this.getSelectedExitName();
      const chainGroup = proxies[this.chainGroupName] || {};
      const { chainValid, relayValid, relayNow, relayRequired } = routeHealth(
        proxies, selectedExitName, this.chainGroupName, this.relayGroupName, this.singleProxy
      );

      this.status = {
        ...this.status,
        online: true,
        version: ver.version || this.status.version,
        chainGroupNow: chainGroup.now || "",
        chainHealthy: chainValid,
        relayGroupNow: relayNow,
        relayHealthy: relayValid,
        relayRequired,
        activeConnections: Array.isArray(connsResp.connections) ? connsResp.connections.length : 0,
        error: null
      };
    } catch (err) {
      this.status = {
        ...this.status,
        online: false,
        chainHealthy: false,
        relayHealthy: false,
        error: err.message
      };
    }
    return this.status;
  }

  async killAllConnections() {
    try {
      await this.apiRequest("DELETE", "/connections", 1500);
    } catch {}
  }

  getProxyCredentials() {
    return {
      host: "127.0.0.1",
      port: this.corePort,
      username: this.proxyUser,
      password: this.proxyPass
    };
  }

  async stop() {
    this.stopping = true;
    const proc = this.child;
    this.child = null;
    if (proc?.pid && proc.exitCode === null && proc.signalCode === null) {
      await new Promise((resolve) => {
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          resolve();
        };
        const timer = setTimeout(() => {
          try { proc.kill("SIGKILL"); } catch {}
          finish();
        }, 2500);
        proc.once("exit", () => {
          clearTimeout(timer);
          finish();
        });
        try { proc.kill("SIGTERM"); } catch {
          clearTimeout(timer);
          finish();
        }
      });
    }
    const held = this._readLock();
    const ownedByOther = Boolean(held && held.owner && held.owner !== process.pid && isPidAlive(held.owner));
    if (!ownedByOther) {
      try { if (fs.existsSync(this.pidPath)) fs.unlinkSync(this.pidPath); } catch {}
      try { if (fs.existsSync(this.sockPath)) fs.unlinkSync(this.sockPath); } catch {}
      this._clearOwnLock();
    }
    this.status.online = false;
    this.status.chainHealthy = false;
    this.status.relayHealthy = false;
  }
}
