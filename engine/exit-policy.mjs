import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";
import zlib from "node:zlib";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MAINLAND_LIST_PATH = path.join(__dirname, "data/mainland-ipv4.txt");

let mainlandStarts = new Uint32Array(0);
let mainlandEnds = new Uint32Array(0);
let mainlandLoaded = false;
let mainlandLoadError = null;

export function parseIpv4ToUint32(ip) {
  if (!ip || typeof ip !== "string") return null;
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    val = (val * 256) + n;
  }
  return val >>> 0;
}

export function isReservedOrPrivateIpv4(ip) {
  const n = parseIpv4ToUint32(ip);
  if (n === null) return true;
  const a = (n >>> 24) & 255;
  const b = (n >>> 16) & 255;
  const c = (n >>> 8) & 255;
  if (a === 0) return true;                         // 0.0.0.0/8
  if (a === 10) return true;                        // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true;// 100.64.0.0/10 CGNAT / Tailscale
  if (a === 127) return true;                       // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true;          // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24
  if (a === 192 && b === 168) return true;          // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 fake-ip / benchmark
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;                        // multicast & reserved 240/4
  return false;
}

export function isPublicIpv4(ip) {
  const n = parseIpv4ToUint32(ip);
  return n !== null && !isReservedOrPrivateIpv4(ip);
}

function loadMainlandCidrs() {
  try {
    const raw = fs.readFileSync(MAINLAND_LIST_PATH, "utf8");
    const intervals = [];
    for (const line of raw.split(/\r?\n/)) {
      const s = line.trim();
      if (!s || s.startsWith("#")) continue;
      const [ipStr, bitsStr] = s.split("/");
      const base = parseIpv4ToUint32(ipStr);
      const bits = Number(bitsStr);
      if (base === null || !Number.isInteger(bits) || bits < 8 || bits > 32) continue;
      const mask = bits === 32 ? 0xffffffff : ((0xffffffff << (32 - bits)) >>> 0);
      const start = (base & mask) >>> 0;
      const end = (start | (~mask >>> 0)) >>> 0;
      intervals.push([start, end]);
    }
    intervals.sort((x, y) => x[0] - y[0] || x[1] - y[1]);
    const merged = [];
    for (const [s, e] of intervals) {
      if (merged.length && s <= merged[merged.length - 1][1] + 1) {
        if (e > merged[merged.length - 1][1]) merged[merged.length - 1][1] = e;
      } else {
        merged.push([s, e]);
      }
    }
    mainlandStarts = new Uint32Array(merged.length);
    mainlandEnds = new Uint32Array(merged.length);
    for (let i = 0; i < merged.length; i++) {
      mainlandStarts[i] = merged[i][0];
      mainlandEnds[i] = merged[i][1];
    }
    mainlandLoaded = merged.length > 0;
    mainlandLoadError = mainlandLoaded ? null : "大陆网段库为空";
  } catch (err) {
    mainlandLoaded = false;
    mainlandLoadError = err.message;
  }
}

loadMainlandCidrs();

export function getMainlandCidrInfo() {
  return {
    loaded: mainlandLoaded,
    rangesCount: mainlandStarts.length,
    error: mainlandLoadError
  };
}

export function isMainlandChinaIp(ip) {
  if (!mainlandLoaded) return null; // unknown -> fail closed
  const target = parseIpv4ToUint32(ip);
  if (target === null) return null;
  let lo = 0;
  let hi = mainlandStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (target < mainlandStarts[mid]) {
      hi = mid - 1;
    } else if (target > mainlandEnds[mid]) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

export function normalizeExitPolicy(raw = {}) {
  const mode = raw.mode === "dynamic" ? "dynamic" : "static";
  const expectedIp = typeof raw.expectedIp === "string" ? raw.expectedIp.trim() : "";
  const expectedCountry = typeof raw.expectedCountry === "string"
    ? raw.expectedCountry.trim().toUpperCase()
    : "";
  return {
    mode,
    expectedIp: isPublicIpv4(expectedIp) ? expectedIp : "",
    expectedCountry: /^[A-Z]{2}$/.test(expectedCountry) && expectedCountry !== "CN" ? expectedCountry : ""
  };
}

/**
 * Mandatory exit policy verification (Fail-Closed):
 * 1. Must be valid public IPv4.
 * 2. Mainland China CIDR library must be loaded and IP must NOT be in CN CIDR.
 * 3. Country code must be valid 2-letter ISO and must NOT be CN.
 * 4. Static mode requires exact IP match (never silently drifts); dynamic mode enforces country if bound.
 */
export function evaluateExitPolicy(policyRaw, obs) {
  const policy = normalizeExitPolicy(policyRaw);
  if (!obs || !obs.ip || !isPublicIpv4(obs.ip)) {
    return { state: "unknown", reason: "尚未取得有效公网 IPv4 出口地址，网关保持关闭" };
  }
  const inMainland = isMainlandChinaIp(obs.ip);
  if (inMainland === null) {
    return { state: "unknown", reason: "中国大陆网段库未就绪，按 Fail-Closed 策略阻止放行" };
  }
  if (inMainland) {
    return { state: "failed", reason: `出口 IP (${obs.ip}) 命中中国大陆 IPv4 网段，强制禁止放行！` };
  }
  const cc = (obs.country || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc) || cc === "XX" || cc === "ZZ") {
    return { state: "unknown", reason: `无法确认出口 ${obs.ip} 所属国家/地区，按 Fail-Closed 策略拒绝放行` };
  }
  if (cc === "CN") {
    return { state: "failed", reason: `出口 ${obs.ip} 归属地为中国大陆 (CN)，强制禁止放行！` };
  }

  if (policy.mode === "static") {
    if (!policy.expectedIp) {
      return {
        state: "unknown",
        needsBinding: true,
        reason: `尚未锚定静态家宽 IP（当前检测到 ${obs.ip} / ${cc}）`
      };
    }
    if (policy.expectedIp !== obs.ip) {
      return {
        state: "failed",
        reason: `出口 IP 发生漂移！当前 ${obs.ip} (${cc}) 与锚定静态 IP ${policy.expectedIp} 不一致，网关已自动熔断`
      };
    }
    return {
      state: "passed",
      reason: `出口 IP (${obs.ip} / ${cc}) 与静态家宽锚点一致，且通过非大陆校验`
    };
  }

  // dynamic mode
  if (policy.expectedCountry && policy.expectedCountry !== cc) {
    return {
      state: "failed",
      reason: `出口国家 (${cc}) 偏离允许国家 (${policy.expectedCountry})，网关已自动熔断`
    };
  }
  return {
    state: "passed",
    reason: `动态出口 ${obs.ip} (${cc}) 位于允许的非大陆区域`
  };
}

function sanitizeHeaderToken(value) {
  return String(value ?? "").replace(/[\r\n]+/g, " ").trim();
}

function parseHttpHeaders(head) {
  const headers = {};
  const lines = head.split("\r\n");
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (!key) continue;
    if (Object.prototype.hasOwnProperty.call(headers, key)) {
      headers[key] = `${headers[key]}, ${val}`;
    } else {
      headers[key] = val;
    }
  }
  return headers;
}

function decodeChunkedBuffer(rawBuf) {
  const parts = [];
  let pos = 0;
  while (pos < rawBuf.length) {
    const rn = rawBuf.indexOf("\r\n", pos);
    if (rn === -1) break;
    const sizeLine = rawBuf.subarray(pos, rn).toString("ascii");
    const sizeHex = sizeLine.split(";")[0].trim();
    const size = parseInt(sizeHex, 16);
    if (!Number.isFinite(size) || size < 0) break;
    if (size === 0) break;
    const dataStart = rn + 2;
    const dataEnd = Math.min(dataStart + size, rawBuf.length);
    parts.push(rawBuf.subarray(dataStart, dataEnd));
    pos = dataStart + size + 2;
    if (dataEnd < dataStart + size) break;
  }
  return Buffer.concat(parts);
}

function maybeDecompressBody(buf, encodingHeader) {
  const enc = String(encodingHeader || "").trim().toLowerCase();
  if (!enc || enc === "identity" || buf.length === 0) return buf;
  try {
    if (enc.includes("gzip")) return zlib.gunzipSync(buf);
    if (enc.includes("br")) return zlib.brotliDecompressSync(buf);
    if (enc.includes("deflate")) return zlib.inflateSync(buf);
  } catch {
    // If response was truncated at maxBodyBytes, fall back to raw bytes safely
  }
  return buf;
}

/**
 * Performs an HTTPS request strictly through an explicit HTTP CONNECT proxy
 * (zero host fallback, no redirect following, lowercased response headers).
 */
export function httpsRequestViaHttpProxy({
  host,
  port,
  username,
  password,
  proxyHost = host || "127.0.0.1",
  proxyPort = port,
  proxyUsername = username || "",
  proxyPassword = password || "",
  targetHost,
  targetPort = 443,
  targetPath = "/",
  method = "GET",
  sni = targetHost,
  headers = {},
  timeoutMs = 8000,
  maxBodyBytes = 65536
} = {}) {
  return new Promise((resolve, reject) => {
    const pPort = Number(proxyPort);
    const tPort = Number(targetPort || 443);
    if (!proxyHost || !Number.isInteger(pPort) || pPort <= 0 || pPort > 65535) {
      return reject(new Error(`invalid proxy endpoint (${proxyHost}:${proxyPort})`));
    }
    if (!targetHost || typeof targetHost !== "string") {
      return reject(new Error("missing targetHost"));
    }

    const safeMethod = String(method || "GET").toUpperCase().replace(/[^A-Z]/g, "") || "GET";
    const safeHost = sanitizeHeaderToken(targetHost);
    const safePath = sanitizeHeaderToken(targetPath || "/") || "/";
    const bodyCap = Math.max(0, Number.isFinite(Number(maxBodyBytes)) ? Number(maxBodyBytes) : 65536);
    const MAX_HEADER_BYTES = 32768;

    let settled = false;
    let rawSock = null;
    let tlsSock = null;

    const finish = (err, data) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { tlsSock?.destroy(); } catch {}
      try { rawSock?.destroy(); } catch {}
      if (err) reject(err);
      else resolve(data);
    };

    const timer = setTimeout(() => {
      finish(new Error(`proxy request timeout (${safeHost})`));
    }, timeoutMs);

    const connectAuthority = net.isIPv6(safeHost) ? `[${safeHost}]:${tPort}` : `${safeHost}:${tPort}`;
    const defaultHostHeader = net.isIPv6(safeHost)
      ? (tPort === 443 ? `[${safeHost}]` : `[${safeHost}]:${tPort}`)
      : (tPort === 443 ? safeHost : `${safeHost}:${tPort}`);

    rawSock = net.connect({ host: proxyHost, port: pPort });
    rawSock.on("error", (err) => finish(new Error(`proxy connect failed: ${err.message}`)));

    rawSock.on("connect", () => {
      const authHeader = proxyUsername || proxyPassword
        ? `Proxy-Authorization: Basic ${Buffer.from(`${proxyUsername}:${proxyPassword}`).toString("base64")}\r\n`
        : "";
      rawSock.write(
        `CONNECT ${connectAuthority} HTTP/1.1\r\n` +
        `Host: ${connectAuthority}\r\n` +
        authHeader +
        `\r\n`
      );
    });

    let connectBuf = Buffer.alloc(0);
    const onConnectData = (chunk) => {
      connectBuf = Buffer.concat([connectBuf, chunk]);
      if (connectBuf.length > 16384) {
        return finish(new Error("CONNECT response too large"));
      }
      const idx = connectBuf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      rawSock.removeListener("data", onConnectData);
      const statusLine = connectBuf.subarray(0, idx).toString("utf8").split("\r\n")[0] || "";
      if (!/HTTP\/1\.[01]\s+200\b/.test(statusLine)) {
        return finish(new Error(`proxy CONNECT rejected: ${statusLine}`));
      }
      if (idx + 4 < connectBuf.length) {
        rawSock.unshift(connectBuf.subarray(idx + 4));
      }

      const sniName = sanitizeHeaderToken(sni || safeHost);
      tlsSock = tls.connect({
        socket: rawSock,
        servername: net.isIP(sniName) ? undefined : sniName,
        rejectUnauthorized: true
      });
      tlsSock.on("error", (err) => finish(new Error(`TLS error (${safeHost}): ${err.message}`)));
      tlsSock.on("secureConnect", () => {
        const reqHeaders = new Map([
          ["host", ["Host", defaultHostHeader]],
          ["user-agent", ["User-Agent", "ClaudeGuard-Probe/2.1"]],
          ["accept", ["Accept", "*/*"]],
          ["accept-encoding", ["Accept-Encoding", "identity"]],
          ["connection", ["Connection", "close"]]
        ]);
        if (headers && typeof headers === "object") {
          for (const [k, v] of Object.entries(headers)) {
            if (v === undefined || v === null) continue;
            const cleanKey = String(k).replace(/[\r\n:]+/g, "").trim();
            if (!cleanKey) continue;
            reqHeaders.set(cleanKey.toLowerCase(), [cleanKey, sanitizeHeaderToken(v)]);
          }
        }
        let headerBlock = `${safeMethod} ${safePath} HTTP/1.1\r\n`;
        for (const [name, val] of reqHeaders.values()) {
          headerBlock += `${name}: ${val}\r\n`;
        }
        headerBlock += "\r\n";
        tlsSock.write(headerBlock);
      });

      let headParsed = false;
      let headBuf = Buffer.alloc(0);
      let head = "";
      let statusCode = 0;
      let parsedHeaders = {};
      let isChunked = false;
      let contentLength = null;
      const bodyChunks = [];
      let bodyBytes = 0;

      const finalizeResponse = () => {
        if (!headParsed) {
          return finish(new Error("malformed HTTP response"));
        }
        let rawBody = Buffer.concat(bodyChunks);
        if (isChunked) {
          rawBody = decodeChunkedBuffer(rawBody);
        }
        rawBody = maybeDecompressBody(rawBody, parsedHeaders["content-encoding"]);
        if (rawBody.length > bodyCap) {
          rawBody = rawBody.subarray(0, bodyCap);
        }
        finish(null, {
          statusCode,
          headers: parsedHeaders,
          head,
          body: rawBody.toString("utf8")
        });
      };

      const appendBody = (slice) => {
        if (slice.length > 0 && bodyBytes < bodyCap) {
          const remaining = bodyCap - bodyBytes;
          const keep = slice.length > remaining ? slice.subarray(0, remaining) : slice;
          bodyChunks.push(keep);
          bodyBytes += keep.length;
        }
        if (safeMethod === "HEAD" || statusCode === 204 || statusCode === 304) {
          return finalizeResponse();
        }
        if (!isChunked && contentLength !== null && bodyBytes >= Math.min(contentLength, bodyCap)) {
          return finalizeResponse();
        }
        if (bodyBytes >= bodyCap) {
          return finalizeResponse();
        }
      };

      tlsSock.on("data", (d) => {
        if (settled) return;
        if (!headParsed) {
          headBuf = Buffer.concat([headBuf, d]);
          const sep = headBuf.indexOf("\r\n\r\n");
          if (sep === -1) {
            if (headBuf.length > MAX_HEADER_BYTES) {
              return finish(new Error("HTTP response headers too large"));
            }
            return;
          }
          headParsed = true;
          head = headBuf.subarray(0, sep).toString("utf8");
          const statusMatch = head.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);
          statusCode = statusMatch ? Number(statusMatch[1]) : 0;
          parsedHeaders = parseHttpHeaders(head);
          isChunked = /\bchunked\b/i.test(parsedHeaders["transfer-encoding"] || "");
          if (parsedHeaders["content-length"] && /^\d+$/.test(parsedHeaders["content-length"].trim())) {
            contentLength = Number(parsedHeaders["content-length"].trim());
          }
          const initialBody = headBuf.subarray(sep + 4);
          headBuf = Buffer.alloc(0);
          appendBody(initialBody);
          return;
        }
        appendBody(d);
      });

      tlsSock.on("end", () => {
        if (!settled) finalizeResponse();
      });

      tlsSock.on("close", () => {
        if (!settled) {
          if (headParsed) finalizeResponse();
          else finish(new Error(`connection closed before HTTP response (${safeHost})`));
        }
      });
    };

    rawSock.on("data", onConnectData);
    rawSock.on("close", () => {
      if (!settled && !tlsSock) {
        finish(new Error(`proxy closed during CONNECT (${safeHost})`));
      }
    });
  });
}

/**
 * Performs an HTTPS GET request strictly through an explicit HTTP CONNECT proxy
 * (no host DNS, no system proxy fallback, no cookies).
 */
export function httpsGetViaHttpProxy({
  host,
  port,
  username,
  password,
  proxyHost = host || "127.0.0.1",
  proxyPort = port,
  proxyUsername = username || "",
  proxyPassword = password || "",
  targetHost,
  targetPort = 443,
  targetPath = "/",
  sni = targetHost,
  headers = {},
  timeoutMs = 7000,
  maxBodyBytes = 65536
}) {
  return httpsRequestViaHttpProxy({
    host,
    port,
    username,
    password,
    proxyHost,
    proxyPort,
    proxyUsername,
    proxyPassword,
    targetHost,
    targetPort,
    targetPath,
    method: "GET",
    sni,
    headers,
    timeoutMs,
    maxBodyBytes
  });
}

const geoCache = new Map(); // ip -> { country, region, city, timezone, at }

function isValidIsoCountry(cc) {
  return /^[A-Z]{2}$/.test(cc) && cc !== "XX" && cc !== "ZZ";
}

const EXIT_SERVICES = [
  {
    id: "cf-1111",
    host: "1.1.1.1",
    path: "/cdn-cgi/trace",
    parse(body) {
      const ip = (body.match(/^ip=([^\r\n]+)/m) || [])[1]?.trim() || "";
      const loc = (body.match(/^loc=([^\r\n]+)/m) || [])[1]?.trim().toUpperCase() || "";
      const colo = (body.match(/^colo=([^\r\n]+)/m) || [])[1]?.trim() || "";
      if (!isPublicIpv4(ip)) return null;
      return { ip, country: loc, colo };
    }
  },
  {
    id: "geojs",
    host: "ipv4.geojs.io",
    path: "/v1/ip/geo.json",
    parse(body) {
      const j = JSON.parse(body);
      const ip = String(j.ip || "").trim();
      if (!isPublicIpv4(ip)) return null;
      return {
        ip,
        country: String(j.country_code || "").trim().toUpperCase(),
        region: String(j.region || "").trim(),
        city: String(j.city || "").trim(),
        timezone: String(j.timezone || "").trim()
      };
    }
  },
  {
    id: "cf-claude",
    host: "claude.ai",
    path: "/cdn-cgi/trace",
    parse(body) {
      const ip = (body.match(/^ip=([^\r\n]+)/m) || [])[1]?.trim() || "";
      const loc = (body.match(/^loc=([^\r\n]+)/m) || [])[1]?.trim().toUpperCase() || "";
      const colo = (body.match(/^colo=([^\r\n]+)/m) || [])[1]?.trim() || "";
      if (!isPublicIpv4(ip)) return null;
      return { ip, country: loc, colo };
    }
  },
  {
    id: "ipwhois",
    host: "ipwho.is",
    path: "/",
    parse(body) {
      const j = JSON.parse(body);
      if (j.success === false) return null;
      const ip = String(j.ip || "").trim();
      if (!isPublicIpv4(ip)) return null;
      return {
        ip,
        country: String(j.country_code || "").trim().toUpperCase(),
        region: String(j.region || "").trim(),
        city: String(j.city || "").trim(),
        timezone: String(j.timezone?.id || "").trim(),
        isp: String(j.connection?.isp || j.connection?.org || "").trim()
      };
    }
  }
];

const CROSS_VERIFY_PROVIDERS = {
  ipwhois: {
    id: "ipwhois",
    host: "ipwho.is",
    path: "/",
    parse(body) {
      const j = JSON.parse(body);
      if (j.success === false) return null;
      const ip = String(j.ip || "").trim();
      if (!isPublicIpv4(ip)) return null;
      return {
        source: "ipwhois",
        ip,
        country: String(j.country_code || "").trim().toUpperCase(),
        region: String(j.region || "").trim(),
        city: String(j.city || "").trim(),
        timezone: String(j.timezone?.id || "").trim(),
        colo: "",
        isp: String(j.connection?.isp || j.connection?.org || "").trim()
      };
    }
  },
  ipinfo: {
    id: "ipinfo",
    host: "ipinfo.io",
    path: "/json",
    parse(body) {
      const j = JSON.parse(body);
      if (j.bogon || j.error) return null;
      const ip = String(j.ip || "").trim();
      if (!isPublicIpv4(ip)) return null;
      return {
        source: "ipinfo",
        ip,
        country: String(j.country || "").trim().toUpperCase(),
        region: String(j.region || "").trim(),
        city: String(j.city || "").trim(),
        timezone: String(j.timezone || "").trim(),
        colo: "",
        isp: String(j.org || "").trim()
      };
    }
  },
  cf1111: {
    id: "cf-1111",
    host: "1.1.1.1",
    path: "/cdn-cgi/trace",
    parse(body) {
      const ip = (body.match(/^ip=([^\r\n]+)/m) || [])[1]?.trim() || "";
      const loc = (body.match(/^loc=([^\r\n]+)/m) || [])[1]?.trim().toUpperCase() || "";
      const colo = (body.match(/^colo=([^\r\n]+)/m) || [])[1]?.trim() || "";
      if (!isPublicIpv4(ip)) return null;
      return {
        source: "cf-1111",
        ip,
        country: loc,
        region: "",
        city: "",
        timezone: "",
        colo,
        isp: ""
      };
    }
  },
  geojs: {
    id: "geojs",
    host: "ipv4.geojs.io",
    path: "/v1/ip/geo.json",
    parse(body) {
      const j = JSON.parse(body);
      const ip = String(j.ip || "").trim();
      if (!isPublicIpv4(ip)) return null;
      return {
        source: "geojs",
        ip,
        country: String(j.country_code || "").trim().toUpperCase(),
        region: String(j.region || "").trim(),
        city: String(j.city || "").trim(),
        timezone: String(j.timezone || "").trim(),
        colo: "",
        isp: String(j.organization_name || j.organization || "").trim()
      };
    }
  }
};

async function queryCrossProvider(proxyOpts, provider, errors) {
  try {
    const res = await httpsRequestViaHttpProxy({
      ...proxyOpts,
      targetHost: provider.host,
      targetPath: provider.path,
      timeoutMs: 8000,
      maxBodyBytes: 32768
    });
    if (res.statusCode !== 200) {
      errors.push(`${provider.id}: HTTP ${res.statusCode}`);
      return null;
    }
    const parsed = provider.parse(res.body);
    if (!parsed || !isPublicIpv4(parsed.ip)) {
      errors.push(`${provider.id}: 无有效公网 IPv4`);
      return null;
    }
    return parsed;
  } catch (err) {
    errors.push(`${provider.id}: ${err.message}`);
    return null;
  }
}

/**
 * Dual-source HTTPS cross-verification strictly via proxy (zero host fallback, never curl).
 * Concurrently queries ipwho.is and ipinfo.io, falling back to 1.1.1.1/cdn-cgi/trace
 * (and ipv4.geojs.io if still short of 2) so 2 independent providers are compared whenever possible.
 */
export async function crossVerifyExitViaProxy(proxyOpts) {
  const started = Date.now();
  const errors = [];

  const [r1, r2] = await Promise.all([
    queryCrossProvider(proxyOpts, CROSS_VERIFY_PROVIDERS.ipwhois, errors),
    queryCrossProvider(proxyOpts, CROSS_VERIFY_PROVIDERS.ipinfo, errors)
  ]);

  const results = [];
  if (r1) results.push(r1);
  if (r2) results.push(r2);

  if (results.length < 2) {
    const cf = await queryCrossProvider(proxyOpts, CROSS_VERIFY_PROVIDERS.cf1111, errors);
    if (cf) results.push(cf);
  }
  if (results.length < 2) {
    const geo = await queryCrossProvider(proxyOpts, CROSS_VERIFY_PROVIDERS.geojs, errors);
    if (geo) results.push(geo);
  }

  const checkedAt = new Date().toISOString();

  if (results.length === 0) {
    return {
      ok: false,
      consistent: null,
      ip: "",
      country: "",
      region: "",
      city: "",
      timezone: "",
      colo: "",
      source: "",
      primary: null,
      secondary: null,
      reason: `两个独立出口源均未返回有效结果（${errors.slice(0, 3).join("；") || "连接失败"}）`,
      latencyMs: Date.now() - started,
      checkedAt
    };
  }

  if (results.length === 1) {
    const primary = results[0];
    return {
      ok: true,
      consistent: null,
      ip: primary.ip,
      country: isValidIsoCountry(primary.country) ? primary.country : "",
      region: primary.region || "",
      city: primary.city || "",
      timezone: primary.timezone || "",
      colo: primary.colo || "",
      source: primary.source,
      primary,
      secondary: null,
      reason: `仅单个出口源（${primary.source}: ${primary.ip} / ${primary.country || "未知"}）返回结果，无法完成双源交叉核验`,
      latencyMs: Date.now() - started,
      checkedAt
    };
  }

  const [primary, secondary] = results;
  const sameIp = isPublicIpv4(primary.ip) && primary.ip === secondary.ip;
  const bothCountriesValid = isValidIsoCountry(primary.country) && isValidIsoCountry(secondary.country);
  const sameCountry = bothCountriesValid && primary.country === secondary.country;
  const consistent = Boolean(sameIp && sameCountry);

  let timezone = primary.timezone || secondary.timezone || "";
  let region = primary.region || secondary.region || "";
  let city = primary.city || secondary.city || "";
  const colo = primary.colo || secondary.colo || "";

  if (consistent) {
    if (!timezone) {
      const geo = await enrichGeoTimezone(proxyOpts, primary.ip);
      if (geo) {
        timezone = geo.timezone || timezone;
        region = region || geo.region || "";
        city = city || geo.city || "";
      }
    } else {
      geoCache.set(primary.ip, {
        country: primary.country,
        region,
        city,
        timezone,
        at: Date.now()
      });
    }
  }

  return {
    ok: true,
    consistent,
    ip: primary.ip,
    country: isValidIsoCountry(primary.country) ? primary.country : "",
    region,
    city,
    timezone,
    colo,
    source: `${primary.source}+${secondary.source}`,
    primary,
    secondary,
    reason: consistent
      ? null
      : `双源出口核验不一致：${primary.source} 报 ${primary.ip} (${primary.country || "未知"})，${secondary.source} 报 ${secondary.ip} (${secondary.country || "未知"})`,
    latencyMs: Date.now() - started,
    checkedAt
  };
}

async function enrichGeoTimezone(proxyOpts, ip) {
  const cached = geoCache.get(ip);
  if (cached && Date.now() - cached.at < 3600_000) return cached;
  try {
    const res = await httpsGetViaHttpProxy({
      ...proxyOpts,
      targetHost: "ipv4.geojs.io",
      targetPath: "/v1/ip/geo.json",
      timeoutMs: 6000
    });
    if (res.statusCode === 200) {
      const j = JSON.parse(res.body);
      if (j.ip === ip || isPublicIpv4(j.ip)) {
        const entry = {
          country: String(j.country_code || "").trim().toUpperCase(),
          region: String(j.region || "").trim(),
          city: String(j.city || "").trim(),
          timezone: String(j.timezone || "").trim(),
          at: Date.now()
        };
        geoCache.set(ip, entry);
        return entry;
      }
    }
  } catch {}
  return null;
}

/**
 * Staggered multi-provider IPv4 exit probe strictly through the specified proxy.
 */
export async function probeExitViaProxy(proxyOpts) {
  const started = Date.now();
  const errors = [];

  const runService = async (svc) => {
    const res = await httpsGetViaHttpProxy({
      ...proxyOpts,
      targetHost: svc.host,
      targetPath: svc.path,
      timeoutMs: 7000
    });
    if (res.statusCode !== 200) {
      throw new Error(`${svc.id} HTTP ${res.statusCode}`);
    }
    const parsed = svc.parse(res.body);
    if (!parsed || !parsed.ip) {
      throw new Error(`${svc.id} 无有效公网 IPv4`);
    }
    return { ...parsed, source: svc.id };
  };

  let winner = null;
  await new Promise((resolve) => {
    let finished = false;
    let startedCount = 0;
    let pending = 0;
    let staggerTimer = null;

    const launchNext = () => {
      if (finished || startedCount >= EXIT_SERVICES.length) return;
      const svc = EXIT_SERVICES[startedCount++];
      pending++;
      runService(svc)
        .then((data) => {
          if (!finished) {
            finished = true;
            winner = data;
            clearTimeout(staggerTimer);
            resolve();
          }
        })
        .catch((err) => {
          errors.push(`${svc.id}: ${err.message}`);
          pending--;
          if (!finished) {
            if (startedCount < EXIT_SERVICES.length) {
              clearTimeout(staggerTimer);
              launchNext();
              if (startedCount < EXIT_SERVICES.length) {
                staggerTimer = setTimeout(launchNext, 1400);
              }
            } else if (pending === 0) {
              finished = true;
              clearTimeout(staggerTimer);
              resolve();
            }
          }
        });
    };

    launchNext();
    staggerTimer = setTimeout(launchNext, 1400);
  });

  if (!winner) {
    return {
      ok: false,
      latencyMs: Date.now() - started,
      error: errors.slice(0, 3).join("；") || "出口检测全部失败"
    };
  }

  let timezone = winner.timezone || "";
  let region = winner.region || "";
  let city = winner.city || "";
  let country = winner.country || "";

  if (!timezone) {
    const geo = await enrichGeoTimezone(proxyOpts, winner.ip);
    if (geo) {
      timezone = geo.timezone || timezone;
      region = geo.region || region;
      city = geo.city || city;
      country = country || geo.country;
    }
  } else {
    geoCache.set(winner.ip, { country, region, city, timezone, at: Date.now() });
  }

  return {
    ok: true,
    ip: winner.ip,
    country,
    colo: winner.colo || "",
    region,
    city,
    timezone,
    source: winner.source,
    latencyMs: Date.now() - started,
    checkedAt: new Date().toISOString()
  };
}
