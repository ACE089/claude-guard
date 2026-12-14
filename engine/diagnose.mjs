/**
 * 403 / 连通性四层归因模块（严格经由指定 HTTP CONNECT 代理探测，零宿主机直连）。
 *
 * 四层归因：
 *   1. network   网络出口信誉（ipwho.is + proxycheck.io，全程经代理）
 *   2. challenge Bot 挑战与 UA 对照实验（cloudflare 对照 + claude.ai / bootstrap 双 UA 对照 + oauth / api）
 *   3. account   账号层状态（account_on_hold / account_disabled 检测）
 *   4. quota     用量额度（429 / rate_limit_error / usage limit 检测）
 *
 * 原则：
 *   - 所有外部请求强制通过 httpsRequestViaHttpProxy 走指定代理，绝不直连宿主机网络。
 *   - 单层或单端点失败永不拖垮整体诊断。
 *   - 明确区分实测事实与未验证边界（unverified）。
 */

import { httpsRequestViaHttpProxy } from "./exit-policy.mjs";

const BROWSER_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const CLI_UA = "claude-cli/2.1.309 (external, cli)";

const PROBE_HEADERS_BASE = {
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
  "Accept-Encoding": "identity"
};

const JSON_HEADERS = {
  "User-Agent": "ClaudeGuard-Diagnose/2.1",
  Accept: "application/json",
  "Accept-Encoding": "identity"
};

const UNVERIFIED_BOUNDARIES = [
  "本诊断仅对照 User-Agent 与 HTTP 响应，不测量 JA3/JA4 TLS 指纹，也无法判定服务端是否启用 TLS 指纹拦截。",
  "无法探测服务端是否采集 Canvas / WebGL / 字体 / 鼠标轨迹等浏览器指纹。",
  "服务端内部风控模型与账号评分逻辑不可见，仅能依据 HTTP 响应头与错误体反推。",
  "本模块通过 Node.js TLS 栈发包，与真实 Chrome / Edge 浏览器存在差异，结果不等同于真实浏览器判定。"
];

async function probeHttpsViaProxy(proxyOpts, { targetHost, targetPath = "/", ua = BROWSER_UA, timeoutMs = 10000 }) {
  try {
    const res = await httpsRequestViaHttpProxy({
      ...proxyOpts,
      targetHost,
      targetPort: 443,
      targetPath,
      method: "GET",
      sni: targetHost,
      headers: {
        ...PROBE_HEADERS_BASE,
        "User-Agent": ua
      },
      timeoutMs,
      maxBodyBytes: 65536
    });
    const headers = res?.headers && typeof res.headers === "object" ? res.headers : {};
    return {
      ok: true,
      status: Number(res?.statusCode || 0),
      headers,
      body: String(res?.body || "").slice(0, 8192)
    };
  } catch (err) {
    return {
      ok: false,
      status: null,
      headers: {},
      body: "",
      error: err?.message || String(err)
    };
  }
}

async function lookupExitReputationViaProxy(proxyOpts) {
  let ipInfo = null;
  let ipError = "";

  try {
    const res = await httpsRequestViaHttpProxy({
      ...proxyOpts,
      targetHost: "ipwho.is",
      targetPort: 443,
      targetPath: "/",
      method: "GET",
      sni: "ipwho.is",
      headers: JSON_HEADERS,
      timeoutMs: 9000,
      maxBodyBytes: 65536
    });
    if (res.statusCode !== 200) {
      ipError = `ipwho.is HTTP ${res.statusCode}`;
    } else {
      const parsed = JSON.parse(res.body || "{}");
      if (parsed && parsed.success !== false && typeof parsed.ip === "string" && parsed.ip.trim()) {
        const rawAsn = parsed.connection?.asn;
        const asnStr = rawAsn ? `AS${String(rawAsn).replace(/^AS/i, "").trim()}` : "";
        ipInfo = {
          ip: parsed.ip.trim(),
          country: String(parsed.country_code || "").trim().toUpperCase(),
          countryName: String(parsed.country || "").trim(),
          region: String(parsed.region || "").trim(),
          city: String(parsed.city || "").trim(),
          asn: asnStr,
          isp: String(parsed.connection?.isp || "").trim(),
          org: String(parsed.connection?.org || "").trim(),
          type: String(parsed.type || "").trim()
        };
      } else {
        ipError = String(parsed?.message || "ipwho.is 返回无效数据");
      }
    }
  } catch (err) {
    ipError = err?.message || String(err);
  }

  if (!ipInfo) {
    return { ok: false, ipInfo: null, risk: null, error: ipError || "出口归属查询失败" };
  }

  let risk = null;
  try {
    const encodedIp = encodeURIComponent(ipInfo.ip);
    const riskRes = await httpsRequestViaHttpProxy({
      ...proxyOpts,
      targetHost: "proxycheck.io",
      targetPort: 443,
      targetPath: `/v2/${encodedIp}?vpn=1&risk=1&asn=1`,
      method: "GET",
      sni: "proxycheck.io",
      headers: JSON_HEADERS,
      timeoutMs: 9000,
      maxBodyBytes: 65536
    });
    if (riskRes.statusCode === 200) {
      const parsed = JSON.parse(riskRes.body || "{}");
      const entry = parsed?.[ipInfo.ip];
      if (entry && typeof entry === "object") {
        const riskScore = Number(entry.risk ?? 0);
        risk = {
          type: String(entry.type || "").trim(),
          risk: Number.isFinite(riskScore) ? riskScore : 0,
          proxy: String(entry.proxy || "").trim().toLowerCase() === "yes",
          asn: String(entry.asn || "").trim(),
          provider: String(entry.provider || "").trim(),
          organisation: String(entry.organisation || "").trim()
        };
      }
    }
  } catch {
    risk = null;
  }

  return { ok: true, ipInfo, risk, error: "" };
}

function isCloudflareChallenge(r) {
  if (!r || !r.ok) return false;
  const cfMitigated = String(r.headers?.["cf-mitigated"] || "").trim().toLowerCase();
  if (cfMitigated === "challenge") return true;
  const body = r.body || "";
  return body.includes("Just a moment") || body.includes("Performing security verification");
}

function detectAccountHold(r) {
  if (!r || !r.ok) return null;
  const body = String(r.body || "").toLowerCase();
  if (body.includes("account_on_hold")) return "account_on_hold";
  if (body.includes("your account is on hold")) return "account_on_hold";
  if (body.includes("on hold and can't use claude code")) return "account_on_hold";
  if (body.includes("account_disabled") || body.includes("has been disabled")) return "account_disabled";
  return null;
}

function detectRateLimit(r) {
  if (!r || !r.ok) return null;
  const body = String(r.body || "").toLowerCase();
  if (r.status === 429) return "rate_limit";
  if (body.includes("rate_limit_error")) return "rate_limit";
  if (body.includes("usage limit")) return "usage_limit";
  return null;
}

/**
 * 经由指定代理运行四层连通性与 403 归因诊断。
 *
 * @param {object} proxyOpts 代理配置 ({ host, port, username?, password? })
 * @param {{ maskIp?: (s: string) => string }} [opts]
 */
export async function runConnectivityDiagnose(proxyOpts, { maskIp = (s) => s } = {}) {
  const started = Date.now();
  const safeMask = typeof maskIp === "function" ? (v) => maskIp(v) : (v) => v;
  const proxy = proxyOpts && typeof proxyOpts === "object" ? proxyOpts : {};

  // 四层探测全并行执行，互不阻塞
  const [
    netLookup,
    control,
    claude,
    bootstrapBrowser,
    bootstrapCli,
    authorize,
    token,
    api
  ] = await Promise.all([
    lookupExitReputationViaProxy(proxy),
    probeHttpsViaProxy(proxy, { targetHost: "www.cloudflare.com", targetPath: "/cdn-cgi/trace", ua: BROWSER_UA }),
    probeHttpsViaProxy(proxy, { targetHost: "claude.ai", targetPath: "/", ua: BROWSER_UA }),
    probeHttpsViaProxy(proxy, { targetHost: "claude.ai", targetPath: "/api/bootstrap", ua: BROWSER_UA }),
    probeHttpsViaProxy(proxy, { targetHost: "claude.ai", targetPath: "/api/bootstrap", ua: CLI_UA }),
    probeHttpsViaProxy(proxy, { targetHost: "platform.claude.com", targetPath: "/oauth/authorize", ua: BROWSER_UA }),
    probeHttpsViaProxy(proxy, { targetHost: "platform.claude.com", targetPath: "/v1/oauth/token", ua: BROWSER_UA }),
    probeHttpsViaProxy(proxy, { targetHost: "api.anthropic.com", targetPath: "/v1/messages", ua: BROWSER_UA })
  ]);

  const layers = [];

  /* ── Layer 1: 网络出口信誉 ── */
  const ipOk = Boolean(netLookup.ok && netLookup.ipInfo);
  const ipInfo = netLookup.ipInfo;
  const risk = netLookup.risk;
  const flaggedProxy = Boolean(ipOk && risk?.proxy === true);
  const flaggedHosting = Boolean(ipOk && /hosting|business|data ?cent/i.test(risk?.type || ""));
  const networkStatus = !ipOk ? "unknown" : flaggedProxy ? "fail" : flaggedHosting ? "warn" : "ok";

  const maskedIp = ipOk ? safeMask(ipInfo.ip) : "";
  const asnDisplay = ipOk ? (ipInfo.asn || risk?.asn || "") : "";
  const ispDisplay = ipOk ? (ipInfo.isp || ipInfo.org || risk?.provider || "") : "";

  const exitIp = ipOk
    ? {
        ip: maskedIp,
        country: ipInfo.country,
        region: ipInfo.region,
        city: ipInfo.city,
        asn: asnDisplay,
        isp: ispDisplay,
        org: ipInfo.org || risk?.organisation || "",
        type: risk?.type || ipInfo.type || "",
        riskScore: risk ? risk.risk : null,
        proxy: risk ? risk.proxy : null,
        hosting: flaggedHosting
      }
    : null;

  layers.push({
    id: "network",
    label: "网络出口信誉",
    status: networkStatus,
    detail: ipOk
      ? [
          maskedIp,
          [asnDisplay, ispDisplay].filter(Boolean).join(" ") || "未知 ASN",
          [ipInfo.city, ipInfo.country].filter(Boolean).join(" "),
          risk
            ? `proxycheck：${risk.type || "未知类型"} · 风险 ${risk.risk}/100${risk.proxy ? " · 标记为代理" : ""}`
            : "proxycheck：未返回"
        ]
          .filter(Boolean)
          .join(" · ")
      : `无法查得代理出口归属（${safeMask(netLookup.error || "请求失败")}）`,
    note: !ipOk
      ? "经代理查询出口 IP 失败，请先确认独立核心或上游代理链路连通。"
      : flaggedProxy
        ? "proxycheck 将当前出口 IP 标记为代理 / VPN，风控评分较差。"
        : flaggedHosting
          ? `proxycheck 将当前出口归类为 ${risk?.type || "机房/商用"} 线路，容易触发风控挑战。`
          : risk
            ? `proxycheck 未标记为代理或机房（${risk.type || "住宅/常规"} · 风险 ${risk.risk}/100）。`
            : "已识别出口归属，但 proxycheck 暂未返回风险评分。"
  });

  /* ── Layer 2: Bot 挑战与 UA 对照实验 ── */
  const controlChallenge = isCloudflareChallenge(control);
  const claudeChallenge = isCloudflareChallenge(claude);
  const bootBrowserChallenge = isCloudflareChallenge(bootstrapBrowser);
  const bootCliChallenge = isCloudflareChallenge(bootstrapCli);
  const authChallenge = isCloudflareChallenge(authorize);
  const tokenChallenge = isCloudflareChallenge(token);

  const uaTested = Boolean(bootstrapBrowser.ok && bootstrapCli.ok);
  const uaDecidesResult = Boolean(bootstrapBrowser.ok && !bootBrowserChallenge && bootCliChallenge);

  let uaSummary;
  if (!uaTested) {
    uaSummary = "未能完成 UA 对照实验（/api/bootstrap 探测未全部返回响应）。";
  } else if (uaDecidesResult) {
    uaSummary = "同一代理出口同一请求，浏览器 UA 放行而 CLI UA 触发挑战 —— 拦截点确认在 User-Agent。";
  } else if (bootBrowserChallenge && bootCliChallenge) {
    uaSummary = "浏览器 UA 与 CLI UA 均触发 Cloudflare 挑战，拦截并非仅由 UA 引起（可能涉及出口信誉或 TLS 栈）。";
  } else if (!bootBrowserChallenge && !bootCliChallenge) {
    uaSummary = "浏览器 UA 与 CLI UA 均未触发 Cloudflare 挑战。";
  } else {
    uaSummary = "未能证明 UA 是决定因素（浏览器 UA 触发挑战，CLI UA 未触发挑战）。";
  }

  const uaVerdict = {
    tested: uaTested,
    uaDecidesResult,
    browserStatus: bootstrapBrowser.ok ? bootstrapBrowser.status : null,
    cliStatus: bootstrapCli.ok ? bootstrapCli.status : null,
    browserChallenged: bootBrowserChallenge,
    cliChallenged: bootCliChallenge,
    summary: uaSummary
  };

  let challengeStatus = "ok";
  let challengeNote = "对照组与 Claude 各核心域名均未观察到 Cloudflare Bot 挑战页。";

  if (!control.ok) {
    challengeStatus = "unknown";
    challengeNote = `对照组请求失败（${safeMask(control.error || "未知错误")}），无法区分全网不通还是单站拦截。`;
  } else if (controlChallenge) {
    challengeStatus = "fail";
    challengeNote = "连 Cloudflare 对照站都被挑战，说明整个代理出口在网络/Bot 边缘层已被判为高危。";
  } else if (uaDecidesResult) {
    challengeStatus = "warn";
    challengeNote =
      "确认拦截挂在 User-Agent 上：同一出口同一 TLS 栈，浏览器 UA 正常放行，claude-cli UA 触发挑战，与账号本身无关。";
  } else if (claudeChallenge || bootBrowserChallenge || authChallenge || tokenChallenge) {
    challengeStatus = "warn";
    challengeNote =
      "对照组正常，但 Claude 域名返回了 Cloudflare 挑战页，通常由出口 IP 信誉或客户端指纹触发，可用隔离浏览器对照确认。";
  } else if (!claude.ok && !bootstrapBrowser.ok) {
    challengeStatus = "unknown";
    challengeNote = `对照组可达，但 claude.ai 探测失败（${safeMask(claude.error || bootstrapBrowser.error || "未知错误")}）。`;
  }

  const fmtProbe = (label, r, challenged) =>
    `${label} ${r.ok ? r.status : "-"}${challenged ? "(挑战)" : ""}`;

  layers.push({
    id: "challenge",
    label: "Bot 挑战与 UA 对照",
    status: challengeStatus,
    detail: [
      fmtProbe("对照", control, controlChallenge),
      fmtProbe("主站", claude, claudeChallenge),
      fmtProbe("bootstrap[浏览器UA]", bootstrapBrowser, bootBrowserChallenge),
      fmtProbe("bootstrap[CLI UA]", bootstrapCli, bootCliChallenge),
      fmtProbe("oauth", authorize, authChallenge),
      fmtProbe("token", token, tokenChallenge)
    ].join(" · "),
    note: challengeNote
  });

  /* ── Layer 3: 账号状态 ── */
  const hold = detectAccountHold(api) || detectAccountHold(token);
  const accountReachable = Boolean(api.ok || token.ok);
  const accountStatus = hold ? "fail" : accountReachable ? "ok" : "unknown";

  layers.push({
    id: "account",
    label: "账号状态",
    status: accountStatus,
    detail: hold
      ? `命中 ${hold}`
      : api.ok
        ? `推理端点返回 ${api.status}${token.ok ? ` · token ${token.status}` : ""}`
        : token.ok
          ? `token 端点返回 ${token.status}（推理端点不可达）`
          : `推理与鉴权端点均不可达（${safeMask(api.error || token.error || "未知错误")}）`,
    note: hold
      ? `检测到账号层限制（${hold}）。换 IP、换浏览器或换指纹均无效，需在账号侧处理或申诉。`
      : api.ok && (api.status === 401 || api.status === 403)
        ? "推理端点需要鉴权，未携带凭据时返回 401/403 属于预期行为，不代表账号被封禁或受限。"
        : accountReachable
          ? "未观察到账号冻结或禁用响应。"
          : "推理端点未返回响应，无法判定账号层状态。"
  });

  /* ── Layer 4: 用量额度 ── */
  const rateLimit = detectRateLimit(api) || detectRateLimit(token);
  const quotaStatus = rateLimit ? "warn" : accountReachable ? "ok" : "unknown";

  layers.push({
    id: "quota",
    label: "用量额度",
    status: quotaStatus,
    detail: rateLimit
      ? `命中 ${rateLimit}`
      : accountReachable
        ? "未观察到 429 或额度限流响应"
        : "端点不可达，未测得用量限流状态",
    note: rateLimit
      ? "命中时间窗口或频率限额，等待额度窗口重置即可，不属于封号。"
      : accountReachable
        ? "未观察到频率或用量窗口限流。"
        : "接口未响应，无法评估用量限流层。"
  });

  /* ── 总结论与主因优先级 ──
   * fail 永远最优先；同为 warn 时按 challenge > account > quota > network 排序。 */
  const WARN_ORDER = { challenge: 0, account: 1, quota: 2, network: 3 };
  const failedLayers = layers.filter((l) => l.status === "fail");
  const warnedLayers = layers
    .filter((l) => l.status === "warn")
    .sort((a, b) => (WARN_ORDER[a.id] ?? 9) - (WARN_ORDER[b.id] ?? 9));

  const blockerLayer = failedLayers[0] || warnedLayers[0] || null;
  const blocker = blockerLayer ? blockerLayer.id : null;

  let headline;
  if (!blocker) {
    if (layers.every((l) => l.status === "ok")) {
      headline = "四层探测均正常，当前代理出口可顺利访问 Claude";
    } else {
      headline = "部分探测层级未返回结果，请确认代理链路畅通后重试";
    }
  } else if (blocker === "challenge") {
    if (uaDecidesResult) {
      headline = "主因是 User-Agent 判定：CLI UA 触发 Cloudflare 挑战，浏览器 UA 正常放行";
    } else if (controlChallenge) {
      headline = "主因在网络与挑战层：连 Cloudflare 对照站也被挑战，需更换出口节点";
    } else {
      headline = "主因在 Bot 挑战层：Claude 域名返回挑战页，建议对照隔离浏览器排查";
    }
  } else if (blocker === "account") {
    headline = "主因在账号层：检测到账号限制标识，换 IP 或指纹均无效，需账号侧处理";
  } else if (blocker === "quota") {
    headline = "主因在用量层：触发频率或时间窗口限额，等待窗口重置即可";
  } else if (flaggedProxy) {
    headline = "主因在网络出口：当前出口被标为代理/VPN，建议更换纯净住宅出口";
  } else {
    headline = "主因在网络出口：当前出口归类为机房/商用线路，建议切换住宅家宽节点";
  }

  return {
    ok: true,
    checkedAt: new Date().toISOString(),
    latencyMs: Date.now() - started,
    exitIp,
    blocker,
    headline,
    uaVerdict,
    layers,
    unverified: [...UNVERIFIED_BOUNDARIES]
  };
}
