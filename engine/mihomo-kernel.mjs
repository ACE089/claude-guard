import fs from "node:fs";
import fsp from "node:fs/promises";
import net from "node:net";
import tls from "node:tls";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import zlib from "node:zlib";
import { createHash, randomUUID } from "node:crypto";
import { execFile, execFileSync } from "node:child_process";

export const PINNED_VERSION = "v1.19.33";

const GITHUB_REPO = "MetaCubeX/mihomo";
const MIN_BINARY_BYTES = 1024 * 1024;
const MAX_DOWNLOAD_BYTES = 80 * 1024 * 1024;

const installState = {
  downloading: false,
  progressPct: 0,
  error: null,
  activePromise: null
};

function isExecutableFile(filePath) {
  if (!filePath || typeof filePath !== "string") return false;
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return false;
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function getBundledKernelPath(stateDir) {
  if (!stateDir) return null;
  return path.join(stateDir, "kernel", "mihomo");
}

// SHA-256 digests of the compressed GitHub release assets for PINNED_VERSION
// (MetaCubeX/mihomo release metadata for v1.19.33).
const KERNEL_SHA256 = {
  "mihomo-darwin-arm64-v1.19.33.gz": "060b64b0f2c9a310831db0fe4adb2878de67bfa606c311813c1f13966aa504b6",
  "mihomo-darwin-amd64-v1.19.33.gz": "551ae54ef8d77a5e21f7a8185a59b441fb13a0fb0514fcdef5ca2816f6f50015"
};

export function getAssetName(platform = process.platform, arch = process.arch) {
  if (platform !== "darwin" || (arch !== "arm64" && arch !== "x64")) {
    throw new Error(`不支持的平台或架构（${platform}/${arch}），无法安装内置内核`);
  }
  return `mihomo-darwin-${arch === "arm64" ? "arm64" : "amd64"}-${PINNED_VERSION}.gz`;
}

export function verifyKernelArchive(bytes, asset, digests = KERNEL_SHA256) {
  if (!Object.hasOwn(digests, asset)) throw new Error(`没有 ${asset} 的受信校验值`);
  const digest = createHash("sha256").update(bytes).digest("hex");
  if (digest !== digests[asset]) throw new Error("内核压缩包校验失败，已拒绝安装");
  return true;
}

export async function installKernelCandidate(destPath, binBuf, probe = probeBinaryVersion) {
  const part = `${destPath}.${randomUUID()}.part`;
  let written = false;
  try {
    await fsp.writeFile(part, binBuf, { mode: 0o700, flag: "wx" });
    written = true;
    const probed = await probe(part);
    if (!probed?.ok) throw new Error(`内核校验失败：${probed?.error || "无法执行"}`);
    if (!String(probed.version || "").split(/\s+/).includes(PINNED_VERSION)) {
      throw new Error(`内核版本与固定版本 ${PINNED_VERSION} 不一致，已拒绝安装`);
    }
    await fsp.chmod(part, 0o755);
    await fsp.rename(part, destPath);
    return probed;
  } catch (error) {
    if (written) await fsp.rm(part, { force: true }).catch(() => {});
    throw error;
  }
}

function getDownloadUrl() {
  return `https://github.com/${GITHUB_REPO}/releases/download/${PINNED_VERSION}/${getAssetName()}`;
}

/**
 * Finds the best available Mihomo binary in priority order:
 * 1. CLAUDE_GUARD_MIHOMO_BIN
 * 2. stateDir/kernel/mihomo (bundled)
 * 3. Clash Verge verge-mihomo / verge-mihomo-alpha
 * 4. Homebrew / system mihomo
 */
export function findBestMihomoBinary(stateDir) {
  const candidates = [
    { path: path.isAbsolute(process.env.CLAUDE_GUARD_MIHOMO_BIN || "") ? process.env.CLAUDE_GUARD_MIHOMO_BIN : null, source: "env" },
    { path: getBundledKernelPath(stateDir), source: "bundled" },
    { path: "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo", source: "clash-verge" },
    { path: "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha", source: "clash-verge-alpha" },
    { path: "/opt/homebrew/bin/mihomo", source: "homebrew" },
    { path: "/usr/local/bin/mihomo", source: "system" }
  ];

  for (const item of candidates) {
    if (item.path && isExecutableFile(item.path)) {
      return { path: item.path, source: item.source };
    }
  }
  return null;
}

function probeBinaryVersion(binPath) {
  return new Promise((resolve) => {
    if (!isExecutableFile(binPath)) {
      return resolve({ ok: false, version: null, error: "文件不存在或无执行权限" });
    }
    execFile(binPath, ["-v"], { timeout: 6000, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        return resolve({
          ok: false,
          version: null,
          error: (stderr || err.message || "执行失败").trim()
        });
      }
      const text = `${stdout || ""}\n${stderr || ""}`.trim();
      const m = text.match(/v\d+\.\d+\.\d+(?:[-+.\w]+)?/i);
      const version = m ? m[0] : (text.split(/\r?\n/)[0] || "unknown").trim();
      resolve({ ok: true, version, error: null });
    });
  });
}

/**
 * Probes the best Mihomo binary and reports readiness, version, and download progress.
 */
export async function getKernelStatus(stateDir) {
  const found = findBestMihomoBinary(stateDir);
  if (!found) {
    return {
      ready: false,
      source: null,
      path: getBundledKernelPath(stateDir),
      version: null,
      pinnedVersion: PINNED_VERSION,
      downloading: installState.downloading,
      progressPct: installState.progressPct,
      error: installState.error || "未找到可用的 Mihomo 内核二进制"
    };
  }

  const probed = await probeBinaryVersion(found.path);
  return {
    ready: probed.ok,
    source: found.source,
    path: found.path,
    version: probed.version,
    pinnedVersion: PINNED_VERSION,
    downloading: installState.downloading,
    progressPct: installState.progressPct,
    error: probed.ok ? installState.error : (probed.error || "内核版本探测失败")
  };
}

/**
 * Reads macOS system proxy via `scutil --proxy` (or env HTTPS_PROXY as fallback).
 */
function detectSystemHttpProxy() {
  try {
    const out = execFileSync("scutil", ["--proxy"], { encoding: "utf8", timeout: 3000 });
    const httpsEnable = /HTTPSEnable\s*:\s*1\b/.test(out);
    const httpsHost = out.match(/HTTPSProxy\s*:\s*(\S+)/)?.[1];
    const httpsPort = Number(out.match(/HTTPSPort\s*:\s*(\d+)/)?.[1] || 0);
    if (httpsEnable && httpsHost && httpsPort > 0 && httpsPort <= 65535) {
      return { host: httpsHost, port: httpsPort, auth: "" };
    }
    const httpEnable = /HTTPEnable\s*:\s*1\b/.test(out);
    const httpHost = out.match(/HTTPProxy\s*:\s*(\S+)/)?.[1];
    const httpPort = Number(out.match(/HTTPPort\s*:\s*(\d+)/)?.[1] || 0);
    if (httpEnable && httpHost && httpPort > 0 && httpPort <= 65535) {
      return { host: httpHost, port: httpPort, auth: "" };
    }
  } catch {}

  const envUrl = process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy;
  if (envUrl) {
    try {
      const u = new URL(envUrl);
      if ((u.protocol === "http:" || u.protocol === "https:") && u.hostname && u.port) {
        const auth = u.username || u.password
          ? `${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`
          : "";
        return { host: u.hostname, port: Number(u.port), auth };
      }
    } catch {}
  }
  return null;
}

function openConnectTlsSocket(proxy, targetHost, targetPort, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let rawSock = null;
    let tlsSock = null;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { tlsSock?.destroy(); } catch {}
      try { rawSock?.destroy(); } catch {}
      reject(err);
    };

    const timer = setTimeout(() => fail(new Error("代理隧道建立超时")), timeoutMs);

    rawSock = net.connect({ host: proxy.host, port: proxy.port });
    rawSock.on("error", (err) => fail(new Error(`连接系统代理失败: ${err.message}`)));

    rawSock.on("connect", () => {
      const authHeader = proxy.auth
        ? `Proxy-Authorization: Basic ${Buffer.from(proxy.auth).toString("base64")}\r\n`
        : "";
      rawSock.write(
        `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\n` +
        `Host: ${targetHost}:${targetPort}\r\n` +
        authHeader +
        `\r\n`
      );
    });

    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > 16384) return fail(new Error("代理 CONNECT 响应过大"));
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      rawSock.removeListener("data", onData);
      const statusLine = buf.subarray(0, idx).toString("utf8").split("\r\n")[0] || "";
      if (!/HTTP\/1\.[01]\s+200\b/.test(statusLine)) {
        return fail(new Error(`系统代理拒绝 CONNECT: ${statusLine}`));
      }
      if (idx + 4 < buf.length) {
        rawSock.unshift(buf.subarray(idx + 4));
      }
      tlsSock = tls.connect({
        socket: rawSock,
        servername: net.isIP(targetHost) ? undefined : targetHost,
        rejectUnauthorized: true
      });
      tlsSock.once("error", (err) => fail(new Error(`TLS 握手失败: ${err.message}`)));
      tlsSock.once("secureConnect", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(tlsSock);
      });
    };

    rawSock.on("data", onData);
    rawSock.on("close", () => {
      if (!settled && !tlsSock) fail(new Error("系统代理提前关闭连接"));
    });
  });
}

async function downloadBuffer(urlStr, { proxy = null, onProgress = null, redirects = 0 } = {}) {
  if (redirects > 8) throw new Error("下载重定向次数过多");
  const u = new URL(urlStr);
  if (u.protocol !== "https:") {
    throw new Error(`仅允许通过 HTTPS 下载内核（收到 ${u.protocol}）`);
  }

  const targetHost = u.hostname;
  const targetPort = u.port ? Number(u.port) : 443;
  const targetPath = `${u.pathname}${u.search}`;

  let tlsSock = null;
  if (proxy) {
    tlsSock = await openConnectTlsSocket(proxy, targetHost, targetPort, 15000);
  }

  return new Promise((resolve, reject) => {
    const reqHeaders = {
      "User-Agent": "ClaudeGuard/2.1",
      Accept: "application/octet-stream, */*",
      Host: u.port ? `${targetHost}:${targetPort}` : targetHost
    };

    const onResponse = (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        const nextUrl = new URL(res.headers.location, urlStr).toString();
        return resolve(downloadBuffer(nextUrl, { proxy, onProgress, redirects: redirects + 1 }));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`内核下载失败：HTTP ${res.statusCode}`));
      }
      const totalBytes = Number(res.headers["content-length"] || 0);
      const chunks = [];
      let receivedBytes = 0;

      res.on("data", (chunk) => {
        receivedBytes += chunk.length;
        if (receivedBytes > MAX_DOWNLOAD_BYTES) {
          res.destroy(new Error("下载体积超过安全上限"));
          return;
        }
        chunks.push(chunk);
        if (totalBytes > 0) {
          const pct = Math.min(99, Math.round((receivedBytes / totalBytes) * 100));
          installState.progressPct = pct;
          onProgress?.({ receivedBytes, totalBytes, progressPct: pct });
        }
      });
      res.on("end", () => resolve(Buffer.concat(chunks)));
      res.on("error", reject);
    };

    const req = tlsSock
      ? http.request(
          {
            agent: false,
            createConnection: () => tlsSock,
            host: targetHost,
            port: targetPort,
            path: targetPath,
            method: "GET",
            headers: reqHeaders,
            timeout: 45000
          },
          onResponse
        )
      : https.get(
          {
            host: targetHost,
            port: targetPort,
            path: targetPath,
            headers: reqHeaders,
            timeout: 45000
          },
          onResponse
        );

    req.on("timeout", () => req.destroy(new Error("内核下载超时")));
    req.on("error", (err) => {
      try { tlsSock?.destroy(); } catch {}
      reject(err);
    });
    if (tlsSock) req.end();
  });
}

/**
 * Downloads, decompresses, validates, and atomically installs the pinned Mihomo kernel
 * to `<stateDir>/kernel/mihomo`. Respects macOS system proxy when configured.
 */
export async function installPinnedKernel(stateDir, onProgress) {
  if (!stateDir) throw new Error("缺少 stateDir 参数，无法安装内置内核");
  if (installState.activePromise) {
    return installState.activePromise;
  }

  const run = async () => {
    installState.downloading = true;
    installState.progressPct = 1;
    installState.error = null;

    const kernelDir = path.join(stateDir, "kernel");
    const destPath = path.join(kernelDir, "mihomo");

    try {
      const asset = getAssetName();
      await fsp.mkdir(kernelDir, { recursive: true, mode: 0o700 });
      const url = getDownloadUrl();
      const sysProxy = detectSystemHttpProxy();

      let gzBuf;
      if (sysProxy) {
        try {
          gzBuf = await downloadBuffer(url, { proxy: sysProxy, onProgress });
        } catch (proxyErr) {
          // System proxy may be stale when TUN or direct connection works; try direct HTTPS fallback
          try {
            gzBuf = await downloadBuffer(url, { proxy: null, onProgress });
          } catch (directErr) {
            throw new Error(`经系统代理失败（${proxyErr.message}），直连亦失败（${directErr.message}）`);
          }
        }
      } else {
        gzBuf = await downloadBuffer(url, { proxy: null, onProgress });
      }

      verifyKernelArchive(gzBuf, asset);
      let binBuf;
      try {
        binBuf = zlib.gunzipSync(gzBuf);
      } catch (err) {
        throw new Error(`内核压缩包解压失败：${err.message}`);
      }

      if (binBuf.length <= MIN_BINARY_BYTES) {
        throw new Error(`下载到的内核体积异常（${binBuf.length} 字节），疑似错误页或截断`);
      }

      const probed = await installKernelCandidate(destPath, binBuf);

      installState.progressPct = 100;
      onProgress?.({ receivedBytes: binBuf.length, totalBytes: binBuf.length, progressPct: 100 });
      return {
        path: destPath,
        version: probed.version || PINNED_VERSION,
        source: "bundled"
      };
    } catch (err) {
      installState.error = err.message;
      throw err;
    } finally {
      installState.downloading = false;
      installState.activePromise = null;
    }
  };

  installState.activePromise = run();
  return installState.activePromise;
}
