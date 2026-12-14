import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";
import os from "node:os";
import path from "node:path";

import { evaluateExitPolicy } from "./exit-policy.mjs";
import {
  probeTunMode,
  probeUdpLeaks,
  probeClaudeDesktop,
  probeDeviceIdentity
} from "./system-probes.mjs";

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function testSocks5UdpReject(gatewayPort) {
  return new Promise((resolve) => {
    const start = Date.now();
    if (!gatewayPort) {
      return resolve({ ok: false, latencyMs: 0, detail: "未配置网关端口" });
    }
    let done = false;
    let sock = null;
    const finish = (res) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock?.destroy(); } catch {}
      resolve({ ...res, latencyMs: Date.now() - start });
    };
    const timer = setTimeout(() => finish({ ok: false, detail: "连接超时" }), 3500);

    let stage = 0;
    let buf = Buffer.alloc(0);
    sock = net.connect({ host: "127.0.0.1", port: gatewayPort }, () => {
      sock.write(Buffer.from([0x05, 0x01, 0x00]));
    });
    sock.on("data", (chunk) => {
      if (done) return;
      buf = Buffer.concat([buf, chunk]);
      if (stage === 0) {
        if (buf.length < 2) return;
        const ver = buf[0];
        const method = buf[1];
        if (ver !== 0x05) {
          return finish({ ok: false, detail: `非 SOCKS5 响应 (0x${ver.toString(16).padStart(2, "0")})` });
        }
        if (method === 0xff) {
          return finish({ ok: false, detail: "SOCKS5 认证协商被拒绝 (0xff)" });
        }
        buf = buf.subarray(2);
        stage = 1;
        sock.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      }
      if (stage === 1 && buf.length >= 2) {
        const ver = buf[0];
        const rep = buf[1];
        if (ver !== 0x05) {
          return finish({ ok: false, detail: `SOCKS5 回复版本异常: 0x${ver.toString(16).padStart(2, "0")}` });
        }
        return finish({
          ok: rep === 0x07,
          detail: rep === 0x07
            ? "网关返回 0x07 拒绝 SOCKS5 UDP Associate"
            : `返回码异常: ${rep}`
        });
      }
    });
    sock.on("end", () => finish({ ok: false, detail: "连接被对端关闭" }));
    sock.on("close", () => finish({ ok: false, detail: "连接被对端关闭" }));
    sock.on("error", (e) => finish({ ok: false, detail: e.message }));
  });
}

function testProxyTunnelDenied({ port, target, authHeader = "" }) {
  return new Promise((resolve) => {
    const start = Date.now();
    const sock = net.connect({ host: "127.0.0.1", port }, () => {
      sock.write(
        `CONNECT ${target} HTTP/1.1\r\n` +
        `Host: ${target}\r\n` +
        (authHeader ? `Proxy-Authorization: ${authHeader}\r\n` : "") +
        `\r\n`
      );
    });
    let buf = Buffer.alloc(0);
    let done = false;
    let tlsSock = null;
    const finish = (res) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { tlsSock?.destroy(); } catch {}
      try { sock.destroy(); } catch {}
      resolve({ ...res, latencyMs: Date.now() - start });
    };
    const timer = setTimeout(() => finish({ denied: true, detail: "丢弃/超时 (REJECT-DROP)" }), 3500);

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      sock.removeListener("data", onData);
      const statusLine = buf.slice(0, idx).toString("utf8").split("\r\n")[0] || "";
      const codeMatch = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/);
      const code = codeMatch ? Number(codeMatch[1]) : 0;
      if (code !== 200) {
        return finish({ denied: true, detail: `HTTP ${code || statusLine}` });
      }
      // Mihomo mixed-port replies 200 before evaluating REJECT-DROP; attempt real TLS handshake
      tlsSock = tls.connect({ socket: sock, rejectUnauthorized: false });
      tlsSock.on("secureConnect", () => finish({ denied: false, detail: "意外建立 TLS 连接" }));
      tlsSock.on("error", () => finish({ denied: true, detail: "隧道被内核立即切断 (REJECT-DROP)" }));
      tlsSock.on("end", () => finish({ denied: true, detail: "隧道被内核关闭 (REJECT-DROP)" }));
      tlsSock.on("close", () => finish({ denied: true, detail: "隧道被内核关闭 (REJECT-DROP)" }));
    };
    sock.on("data", onData);
    sock.on("end", () => {
      if (!tlsSock) finish({ denied: true, detail: "隧道被内核关闭 (REJECT-DROP)" });
    });
    sock.on("close", () => {
      if (!tlsSock) finish({ denied: true, detail: "连接关闭" });
    });
    sock.on("error", () => finish({ denied: true, detail: "连接拒绝" }));
  });
}

function checkHostLocaleSignals(exitCountry) {
  const hostTz = Intl.DateTimeFormat().resolvedOptions().timeZone || "unknown";
  let claudeLang = "";
  let claudeLocale = "";
  try {
    const p = path.join(os.homedir(), ".claude/settings.json");
    if (fs.existsSync(p)) {
      const cfg = JSON.parse(fs.readFileSync(p, "utf8"));
      claudeLang = cfg.language || "";
      claudeLocale = cfg.locale || "";
    }
  } catch {}

  const cnTz = hostTz.startsWith("Asia/Shanghai") || hostTz.startsWith("Asia/Chongqing") || hostTz.startsWith("Asia/Harbin");
  const cnLocale = /zh|chinese/i.test(`${claudeLang} ${claudeLocale}`);
  if ((cnTz || cnLocale) && exitCountry && exitCountry !== "CN") {
    return {
      id: "host-signals",
      name: "宿主机时区/语言一致性",
      status: "warn",
      tier: "actionable",
      detail: `宿主机时区 ${hostTz}${claudeLocale ? ` / Claude 配置 ${claudeLocale}` : ""}，与出口国家 ${exitCountry} 不一致。网页端建议使用「隔离浏览器」，CLI 建议开启环境变量时区对齐。`,
      action: null
    };
  }
  return {
    id: "host-signals",
    name: "宿主机时区/语言一致性",
    status: "pass",
    tier: "hardened",
    detail: `时区 ${hostTz}，出口国家 ${exitCountry || "-"}`,
    action: null
  };
}

function makeCheck({ id, name, status, tier, detail, action = null }) {
  return { id, name, status, tier, detail, action };
}

export async function runFullSecurityAudit({
  config = {},
  isolatedCore,
  clashApiRequest,
  gatewayPort,
  evaluateExitNow,
  crossVerifyExit,
  getBrowserWebRtcPolicy,
  maskIp = (s) => s
}) {
  const started = Date.now();
  const safeMask = typeof maskIp === "function" ? (v) => maskIp(v) : (v) => v;
  const checks = [];

  // Passive local probes (fast, zero packets)
  let tun = { active: false, partial: false, iface: "", ip: "", publicRoute: "", shards: 0, reason: "" };
  try {
    tun = probeTunMode({ force: true }) || tun;
  } catch {}

  const tunLabel = tun.active
    ? `TUN 活跃 (${tun.iface || "utun"})`
    : tun.partial
      ? `普通 VPN/部分 TUN (${tun.iface || "utun"})`
      : "无代理 TUN";

  // 1. Isolated Mihomo core & physical interface decoupling (incl. TUN compatibility)
  let coreStatus = { online: false, error: "核心未初始化" };
  try {
    if (isolatedCore?.pollHealth) {
      coreStatus = await isolatedCore.pollHealth();
    }
  } catch (err) {
    coreStatus = { online: false, error: err?.message || String(err) };
  }

  if (config.useIsolatedCore) {
    const errText = String(coreStatus.error || "");
    const kernelMissing = !coreStatus.online &&
      !coreStatus.lockHeldByOther &&
      (/未找到.*mihomo|找不到.*mihomo|内核.*缺失|内核.*未就绪|ENOENT|binary/i.test(errText) ||
        (!coreStatus.version && !coreStatus.kernelSource && !coreStatus.pid && /mihomo|内核/i.test(errText)));

    if (coreStatus.lockHeldByOther) {
      checks.push(makeCheck({
        id: "isolated-core",
        name: "独立 Mihomo 核心与物理网卡解耦",
        status: "fail",
        tier: "actionable",
        detail: `核心端口锁已被其他 ClaudeGuard 进程占用：${errText || "请关闭重复实例后重试"}`,
        action: null
      }));
    } else if (!coreStatus.online) {
      checks.push(makeCheck({
        id: "isolated-core",
        name: "独立 Mihomo 核心与物理网卡解耦",
        status: "fail",
        tier: "actionable",
        detail: `独立核心未在线：${errText || "核心进程未启动"}（${tunLabel}）`,
        action: kernelMissing
          ? { kind: "install-kernel", label: "下载内核" }
          : { kind: "sync-core", label: "同步节点" }
      }));
    } else if (!coreStatus.chainHealthy || !coreStatus.relayHealthy) {
      checks.push(makeCheck({
        id: "isolated-core",
        name: "独立 Mihomo 核心与物理网卡解耦",
        status: "fail",
        tier: "actionable",
        detail: `独立核心链路异常：chain=${coreStatus.chainHealthy}, relay=${coreStatus.relayHealthy}（${errText || "请重新同步节点快照"}）`,
        action: { kind: "sync-core", label: "同步节点" }
      }));
    } else {
      const ifaceBound = coreStatus.ifaceBindActive === undefined
        ? Boolean(coreStatus.physicalInterface)
        : Boolean(coreStatus.ifaceBindActive);
      const kernelTag = coreStatus.kernelSource ? ` · ${coreStatus.kernelSource}` : "";

      if (ifaceBound && coreStatus.physicalInterface) {
        checks.push(makeCheck({
          id: "isolated-core",
          name: "独立 Mihomo 核心与物理网卡解耦",
          status: "pass",
          tier: "hardened",
          detail: `核心在线 (${coreStatus.version || "mihomo"}${kernelTag})，直绑物理口 ${coreStatus.physicalInterface}${coreStatus.hardwarePort ? ` (${coreStatus.hardwarePort})` : ""}，${tunLabel}，链式 ${coreStatus.chainGroupNow} ← 中转 ${coreStatus.relayGroupNow}`
        }));
      } else if (!ifaceBound && tun.active) {
        checks.push(makeCheck({
          id: "isolated-core",
          name: "独立 Mihomo 核心与物理网卡解耦",
          status: "warn",
          tier: "actionable",
          detail: `核心在线 (${coreStatus.version || "mihomo"}${kernelTag})，但检测到 ${tunLabel} 且未绑定物理网卡（${coreStatus.ifaceBindReason || `模式=${config.bindPhysicalIfaceMode || "off"}`}），建议开启自动/始终绑定物理口以绕过宿主 TUN`,
          action: { kind: "sync-core", label: "同步节点" }
        }));
      } else if (!ifaceBound && tun.partial) {
        checks.push(makeCheck({
          id: "isolated-core",
          name: "独立 Mihomo 核心与物理网卡解耦",
          status: "pass",
          tier: "hardened",
          detail: `核心在线 (${coreStatus.version || "mihomo"}${kernelTag})，检测到 ${tunLabel}，已按兼容策略放开物理口绑定（${coreStatus.ifaceBindReason || "避免破坏普通 VPN 路由"}），链式 ${coreStatus.chainGroupNow} ← 中转 ${coreStatus.relayGroupNow}`
        }));
      } else if (!ifaceBound && config.bindPhysicalIfaceMode === "off") {
        checks.push(makeCheck({
          id: "isolated-core",
          name: "独立 Mihomo 核心与物理网卡解耦",
          status: "pass",
          tier: "hardened",
          detail: `核心在线 (${coreStatus.version || "mihomo"}${kernelTag})，物理网卡绑定已手动关闭（${tunLabel}），链式 ${coreStatus.chainGroupNow} ← 中转 ${coreStatus.relayGroupNow}`
        }));
      } else {
        checks.push(makeCheck({
          id: "isolated-core",
          name: "独立 Mihomo 核心与物理网卡解耦",
          status: "fail",
          tier: "actionable",
          detail: `独立核心在线但未能绑定物理网卡（${coreStatus.ifaceBindReason || errText || "未检测到物理接口"}，${tunLabel}）`,
          action: { kind: "sync-core", label: "同步节点" }
        }));
      }
    }
  } else {
    checks.push(makeCheck({
      id: "isolated-core",
      name: "独立 Mihomo 核心与物理网卡解耦",
      status: "warn",
      tier: "actionable",
      detail: `当前已关闭独立核心模式，回退依赖宿主机代理客户端（${tunLabel}）`,
      action: null
    }));
  }

  // 2. Dual-source cross-verified exit IP + non-CN + static anchor
  let exitCountry = "";
  if (typeof crossVerifyExit === "function") {
    let cross = null;
    try {
      cross = await crossVerifyExit();
    } catch (err) {
      cross = { ok: false, consistent: null, reason: err?.message || String(err) };
    }

    if (!cross || !cross.ok) {
      checks.push(makeCheck({
        id: "exit-anchor",
        name: "双源交叉出口 IP 锚定与大陆网段校验",
        status: "fail",
        tier: "actionable",
        detail: `双源出口核验失败：${safeMask(cross?.reason || cross?.error || "无法连接外部核验服务")}`,
        action: { kind: "reanchor", label: "重新锚定" }
      }));
    } else {
      exitCountry = cross.country || "";
      const verdict = evaluateExitPolicy(config.exitPolicy, cross);
      const ipShown = cross.ip ? safeMask(cross.ip) : "-";
      const meta = `${ipShown} (${cross.country || "-"} / ${cross.timezone || "-"} · ${cross.source || "dual"})`;

      if (cross.consistent === false) {
        const rawReason = safeMask(cross.reason || `${meta} 两个独立来源返回冲突`);
        checks.push(makeCheck({
          id: "exit-anchor",
          name: "双源交叉出口 IP 锚定与大陆网段校验",
          status: "fail",
          tier: "actionable",
          detail: /^双源/.test(rawReason) ? rawReason : `双源交叉核验不一致：${rawReason}`,
          action: { kind: "reanchor", label: "重新锚定" }
        }));
      } else if (verdict.state === "failed") {
        checks.push(makeCheck({
          id: "exit-anchor",
          name: "双源交叉出口 IP 锚定与大陆网段校验",
          status: "fail",
          tier: "actionable",
          detail: `${meta} — ${safeMask(verdict.reason)}`,
          action: { kind: "reanchor", label: "重新锚定" }
        }));
      } else if (verdict.state === "unknown") {
        checks.push(makeCheck({
          id: "exit-anchor",
          name: "双源交叉出口 IP 锚定与大陆网段校验",
          status: "warn",
          tier: "actionable",
          detail: `${meta} — ${safeMask(verdict.reason)}`,
          action: { kind: "reanchor", label: "重新锚定" }
        }));
      } else if (cross.consistent !== true) {
        checks.push(makeCheck({
          id: "exit-anchor",
          name: "双源交叉出口 IP 锚定与大陆网段校验",
          status: "warn",
          tier: "actionable",
          detail: `${meta} 通过单源非大陆与锚定校验，但未达成双源交叉一致（${safeMask(cross.reason || "仅单一来源返回")}）`,
          action: { kind: "reanchor", label: "重新锚定" }
        }));
      } else {
        checks.push(makeCheck({
          id: "exit-anchor",
          name: "双源交叉出口 IP 锚定与大陆网段校验",
          status: "pass",
          tier: "hardened",
          detail: `${meta} · 双源一致 — ${safeMask(verdict.reason)}`
        }));
      }
    }
  } else if (typeof evaluateExitNow === "function") {
    let exitRes = { ok: false, verdict: { state: "failed", reason: "探测异常" } };
    try {
      exitRes = await evaluateExitNow({ force: true });
    } catch (err) {
      exitRes = { ok: false, error: err?.message || String(err), verdict: { state: "failed", reason: err?.message || "探测异常" } };
    }
    exitCountry = exitRes.obs?.country || "";
    const ipShown = exitRes.obs?.ip ? safeMask(exitRes.obs.ip) : "-";
    const st = exitRes.verdict?.state === "passed" ? "pass" : exitRes.verdict?.state === "unknown" ? "warn" : "fail";
    checks.push(makeCheck({
      id: "exit-anchor",
      name: "双源交叉出口 IP 锚定与大陆网段校验",
      status: st,
      tier: st === "pass" ? "hardened" : "actionable",
      detail: exitRes.ok
        ? `${ipShown} (${exitRes.obs.country || "-"} / ${exitRes.obs.timezone || "-"} · ${exitRes.obs.source}) — ${safeMask(exitRes.verdict.reason)}`
        : `出口探测失败：${safeMask(exitRes.error || exitRes.verdict?.reason || "未知错误")}`,
      action: st === "pass" ? null : { kind: "reanchor", label: "重新锚定" }
    }));
  } else {
    checks.push(makeCheck({
      id: "exit-anchor",
      name: "双源交叉出口 IP 锚定与大陆网段校验",
      status: "warn",
      tier: "actionable",
      detail: "未配置出口核验回调",
      action: { kind: "reanchor", label: "重新锚定" }
    }));
  }

  // 3. Gateway SOCKS5 UDP reject
  const udpRes = await testSocks5UdpReject(gatewayPort);
  checks.push(makeCheck({
    id: "gateway-udp",
    name: "守卫网关 SOCKS5 UDP 阻断",
    status: udpRes.ok ? "pass" : "fail",
    tier: udpRes.ok ? "hardened" : "actionable",
    detail: `${udpRes.detail} (${udpRes.latencyMs}ms)`
  }));

  // 4. Isolated core proxy auth (407) & IPv6 block live probe
  if (config.useIsolatedCore && coreStatus.online && isolatedCore?.getProxyCredentials) {
    const creds = isolatedCore.getProxyCredentials();
    const unauth = await testProxyTunnelDenied({ port: creds.port, target: "1.1.1.1:443" });
    const authHdr = `Basic ${Buffer.from(`${creds.username}:${creds.password}`).toString("base64")}`;
    const ipv6Try = await testProxyTunnelDenied({
      port: creds.port,
      target: "[2606:4700:4700::1111]:443",
      authHeader: authHdr
    });
    const authBlocked = unauth.denied && unauth.detail.includes("407");
    const ipv6Blocked = ipv6Try.denied;
    const passed = authBlocked && ipv6Blocked;
    checks.push(makeCheck({
      id: "core-ipv6-auth",
      name: "独立核心鉴权 (407) 与 IPv6 阻断实测",
      status: passed ? "pass" : "fail",
      tier: passed ? "hardened" : "actionable",
      detail: `未认证访问返回 ${unauth.detail}（预期 407）；IPv6 直连实测：${ipv6Try.detail}`,
      action: passed ? null : { kind: "sync-core", label: "同步节点" }
    }));
  } else {
    checks.push(makeCheck({
      id: "core-ipv6-auth",
      name: "独立核心鉴权 (407) 与 IPv6 阻断实测",
      status: "warn",
      tier: "actionable",
      detail: "独立核心未运行，跳过内核鉴权与 IPv6 探测",
      action: config.useIsolatedCore ? { kind: "sync-core", label: "同步节点" } : null
    }));
  }

  // 5. CLI environment hardening & non-essential telemetry status
  const hardenCliEnv = Boolean(config.hardenCliEnv);
  const disableTelemetry = Boolean(config.disableNonEssentialTraffic);
  if (hardenCliEnv && disableTelemetry) {
    checks.push(makeCheck({
      id: "cli-env-hardening",
      name: "CLI 环境变量与非必要遥测加固",
      status: "pass",
      tier: "hardened",
      detail: "已开启 CLI 环境清洗（剔除串号/云凭据/OTEL 变量 + 出口时区与 en_US 对齐）并启用 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"
    }));
  } else {
    const missingItems = [];
    if (!hardenCliEnv) missingItems.push("CLI 环境变量清洗与时区对齐未开启");
    if (!disableTelemetry) missingItems.push("非必要遥测禁用 (CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC) 未开启");
    checks.push(makeCheck({
      id: "cli-env-hardening",
      name: "CLI 环境变量与非必要遥测加固",
      status: "warn",
      tier: "actionable",
      detail: `${missingItems.join("；")}，建议在「配置 → 网关与环境加固」中开启`,
      action: null
    }));
  }

  // 6. Passive UDP / STUN leak monitoring (zero packets via ps + lsof)
  let udpLeaks = { stunDetected: false, udpDetected: false, targets: [] };
  try {
    udpLeaks = probeUdpLeaks({ force: true }) || udpLeaks;
  } catch {}

  if (udpLeaks.stunDetected) {
    const offending = (udpLeaks.targets || [])
      .filter((t) => Array.isArray(t.stun) && t.stun.length > 0)
      .map((t) => {
        const remotes = Array.from(new Set(t.stun.map((f) => safeMask(f.remote || "")).filter(Boolean))).slice(0, 3);
        return `${t.label}(${t.stun.length} 条${remotes.length ? `: ${remotes.join(", ")}` : ""})`;
      });
    checks.push(makeCheck({
      id: "udp-stun-leaks",
      name: "被动 UDP/STUN 进程外连监测",
      status: "fail",
      tier: "actionable",
      detail: `检测到活跃 STUN UDP 外连（可能暴露宿主机真实公网 IP）：${offending.join("；") || "发现 STUN 端口通信"}`,
      action: { kind: "lock-webrtc", label: "锁定 WebRTC" }
    }));
  } else if (udpLeaks.udpDetected) {
    const activeLabels = (udpLeaks.targets || [])
      .filter((t) => Array.isArray(t.flows) && t.flows.length > 0)
      .map((t) => `${t.label}(${t.flows.length})`);
    checks.push(makeCheck({
      id: "udp-stun-leaks",
      name: "被动 UDP/STUN 进程外连监测",
      status: "pass",
      tier: "hardened",
      detail: `未检测到 STUN 探测外连（常规非 STUN UDP 活动：${activeLabels.join("、") || "无"}）`
    }));
  } else {
    checks.push(makeCheck({
      id: "udp-stun-leaks",
      name: "被动 UDP/STUN 进程外连监测",
      status: "pass",
      tier: "hardened",
      detail: "被动套接字扫描正常，Claude Desktop 与宿主机浏览器均无活跃外部 UDP / STUN 连接"
    }));
  }

  // 7. Host Clash Verge rules drift & Browser WebRTC policy
  try {
    const [rulesResp, browserPolicy] = await Promise.all([
      typeof clashApiRequest === "function" ? clashApiRequest("GET", "/rules").catch(() => null) : Promise.resolve(null),
      typeof getBrowserWebRtcPolicy === "function"
        ? getBrowserWebRtcPolicy().catch(() => ({ edge: "unknown", chrome: "unknown" }))
        : Promise.resolve({ edge: "unknown", chrome: "unknown" })
    ]);

    const edgeInstalled = fs.existsSync("/Applications/Microsoft Edge.app");
    const chromeInstalled = fs.existsSync("/Applications/Google Chrome.app");
    const edgeLocked = browserPolicy?.edge === "disable_non_proxied_udp";
    const chromeLocked = browserPolicy?.chrome === "disable_non_proxied_udp";

    const edgeNeedsLock = edgeInstalled ? !edgeLocked : (!chromeInstalled && !edgeLocked);
    const chromeNeedsLock = chromeInstalled && !chromeLocked;
    const needsWebRtcLock = edgeNeedsLock || chromeNeedsLock;

    if (!rulesResp) {
      if (config.useIsolatedCore && !needsWebRtcLock) {
        checks.push(makeCheck({
          id: "clash-rules",
          name: "宿主机 Clash 规则漂移与浏览器 WebRTC 策略",
          status: "pass",
          tier: "hardened",
          detail: `独立核心独立接管（未连接宿主机 Clash Verge）；浏览器 WebRTC 防泄露已锁定（Edge=${browserPolicy.edge}，Chrome=${browserPolicy.chrome}）`
        }));
      } else {
        const notes = [];
        notes.push(config.useIsolatedCore ? "Clash Verge 未连接（独立核心不受影响）" : "Clash Verge 未连接");
        if (edgeNeedsLock) notes.push(`Edge WebRTC=${browserPolicy.edge}`);
        if (chromeNeedsLock) notes.push(`Chrome WebRTC=${browserPolicy.chrome}`);
        if (!needsWebRtcLock) notes.push(`Edge=${browserPolicy.edge}，Chrome=${browserPolicy.chrome}`);
        checks.push(makeCheck({
          id: "clash-rules",
          name: "宿主机 Clash 规则漂移与浏览器 WebRTC 策略",
          status: "warn",
          tier: "actionable",
          detail: notes.join("；"),
          action: needsWebRtcLock ? { kind: "lock-webrtc", label: "锁定 WebRTC" } : null
        }));
      }
    } else {
      const rules = rulesResp.rules || [];
      const hasClaudeChain = Boolean(config.chainGroupName) && rules.some(
        (r) => r.payload && r.payload.includes("claude.ai") && r.proxy === config.chainGroupName
      );
      const hasStunDomainDrop = rules.some(
        (r) => (r.proxy === "REJECT-DROP" || r.proxy === "REJECT") && r.payload && /stun/i.test(r.payload)
      );
      const hasCliProc = Boolean(config.chainGroupName) && rules.some(
        (r) => r.proxy === config.chainGroupName && r.payload && /\(\?i\)\^claude|^claude$/i.test(r.payload)
      );
      const missing = [];
      if (!config.chainGroupName) {
        missing.push("未配置宿主机 Clash 链式代理组（chainGroupName）");
      } else {
        if (!hasClaudeChain) missing.push("claude.ai 未指向链式代理（可能已切换订阅）");
        if (!hasCliProc) missing.push("缺少小写 claude 进程规则");
      }
      if (!hasStunDomainDrop) missing.push("缺少非标准端口 STUN 域名 UDP 拦截");
      if (edgeNeedsLock) missing.push("Edge 未锁定 disable_non_proxied_udp");
      if (chromeNeedsLock) missing.push("Chrome 未锁定 disable_non_proxied_udp");

      const st = missing.length === 0 ? "pass" : hasClaudeChain ? "warn" : "fail";
      checks.push(makeCheck({
        id: "clash-rules",
        name: "宿主机 Clash 规则漂移与浏览器 WebRTC 策略",
        status: st,
        tier: st === "pass" ? "hardened" : "actionable",
        detail: missing.length === 0
          ? "Clash 规则完整生效（含全端口 STUN 与大小写不敏感 Claude 进程），宿主机浏览器 WebRTC 已锁定"
          : `需注意：${missing.join("；")}`,
        action: needsWebRtcLock ? { kind: "lock-webrtc", label: "锁定 WebRTC" } : null
      }));
    }
  } catch (err) {
    checks.push(makeCheck({
      id: "clash-rules",
      name: "宿主机 Clash 规则漂移与浏览器 WebRTC 策略",
      status: "warn",
      tier: "actionable",
      detail: err?.message || String(err),
      action: null
    }));
  }

  // 8. Host timezone / locale consistency
  checks.push(checkHostLocaleSignals(exitCountry));

  // ── Tier: boundary (Honest, non-fixable / machine-wide disclosures) ──

  // 9. Boundary 1: Claude Desktop machine-wide storage
  let desktop = {
    installed: false,
    appPath: null,
    running: false,
    hasSafeStorage: false,
    supportDir: "",
    exists: false,
    sizeBytes: 0,
    lastActiveAt: 0,
    signedIn: "none"
  };
  try {
    desktop = probeClaudeDesktop({ force: true }) || desktop;
  } catch {}

  const desktopFlagged = Boolean(desktop.running || desktop.hasSafeStorage);
  let desktopDetail;
  if (desktop.running) {
    desktopDetail = `检测到 Claude Desktop 正在运行${desktop.hasSafeStorage ? "且存在钥匙串 Safe Storage 密钥" : ""}（数据目录 ${formatBytes(desktop.sizeBytes)}）。Desktop 的 Cookies 与 Safe Storage 为整机共享存储，不属于隔离网关可控边界，请勿在未挂守卫代理时切换账号。`;
  } else if (desktop.hasSafeStorage) {
    desktopDetail = `检测到钥匙串存在 Claude Safe Storage 密钥（目录 ${desktop.exists ? formatBytes(desktop.sizeBytes) : "未建目录"}，状态 ${desktop.signedIn || "likely"}）。Desktop Cookies 与 Safe Storage 属整机级状态，无法按会话隔离。`;
  } else if (desktop.installed) {
    desktopDetail = "已安装 Claude Desktop，当前未运行且未检测到 Safe Storage 密钥；提示：Desktop 登录后的 Cookies 与 Safe Storage 均为整机共享存储。";
  } else {
    desktopDetail = "未安装 Claude Desktop，当前无 Desktop 整机 Cookies / Safe Storage 关联面。";
  }

  checks.push(makeCheck({
    id: "boundary-claude-desktop",
    name: "Claude Desktop 整机存储边界",
    status: desktopFlagged ? "warn" : "info",
    tier: "boundary",
    detail: desktopDetail,
    action: null
  }));

  // 10. Boundary 2: Device identity state (~/.claude.json)
  let identity = {
    exists: false,
    path: path.join(os.homedir(), ".claude.json"),
    userID: null,
    machineID: null,
    userIdShort: null,
    machineIdShort: null,
    hasOauthAccount: false,
    email: null,
    claudeRunning: false
  };
  try {
    identity = probeDeviceIdentity() || identity;
  } catch {}

  const canRotateIdentity = Boolean(identity.exists && !identity.claudeRunning);
  let identityDetail;
  if (!identity.exists) {
    identityDetail = "未检测到 ~/.claude.json，本机尚无 Claude Code 持久化设备标识（userID / machineID）。";
  } else {
    const idSummary = `userID=${identity.userIdShort || "无"} · machineID=${identity.machineIdShort || "无"}`;
    const oauthSummary = identity.hasOauthAccount ? "已绑定 OAuth 账号（轮换时自动保留）" : "未绑定 OAuth 账号";
    const runNote = identity.claudeRunning
      ? "检测到 Claude Code 正在运行，请先退出全部 CLI 会话后再轮换设备码。"
      : "可按需安全轮换（仅重置 userID/machineID 并备份原文件）。";
    identityDetail = `~/.claude.json：${idSummary}，${oauthSummary}。${runNote}`;
  }

  checks.push(makeCheck({
    id: "boundary-device-identity",
    name: "设备身份码状态 (~/.claude.json)",
    status: "info",
    tier: "boundary",
    detail: identityDetail,
    action: canRotateIdentity ? { kind: "rotate-identity", label: "轮换设备码" } : null
  }));

  // 11. Boundary 3: OS kernel profile & account primary key boundary
  checks.push(makeCheck({
    id: "boundary-kernel-account",
    name: "内核画像与账号主键边界",
    status: "info",
    tier: "boundary",
    detail: `操作系统内核画像（${os.platform()}/${os.arch()} ${os.release()}）与服务端账号 UUID / 支付账单主键均无法在客户端修改；ClaudeGuard 仅负责出口隔离、防泄露与环境清洗，不制造虚假安全感。`,
    action: null
  }));

  const tiers = {
    actionable: checks.filter((c) => c.tier === "actionable"),
    hardened: checks.filter((c) => c.tier === "hardened"),
    boundary: checks.filter((c) => c.tier === "boundary")
  };

  const failedCount = checks.filter((c) => c.status === "fail").length;
  const warnCount = checks.filter((c) => c.status === "warn").length;

  return {
    ok: failedCount === 0,
    failedCount,
    warnCount,
    latencyMs: Date.now() - started,
    checkedAt: new Date().toISOString(),
    checks,
    tiers
  };
}
