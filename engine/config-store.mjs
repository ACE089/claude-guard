import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";

import { normalizeDirectDomains } from "./direct-domains.mjs";
import { normalizeExitPolicy } from "./exit-policy.mjs";
import { isSupportedProxySource } from "./proxy-sources.mjs";
import {
  getSnapshotExitName, isSnapshotOnlySource, normalizeProxyPort, snapshotSourceMatches
} from "./proxy-selection.mjs";

export const ESSENTIAL_AUTH_DOMAINS = [
  "anthropic.com",
  "claude.ai",
  "claude.com",
  "claudeusercontent.com",
  "statsig.anthropic.com",
  "hcaptcha.com",
  "cloudflare.com",
  "challenges.cloudflare.com",
  "cloudflareinsights.com",
  "recaptcha.net",
  "withgoogle.com",
  "accounts.youtube.com",
  "apple.com",
  "icloud.com",
  "mzstatic.com",
  "stripe.com",
  "stripe.network",
  "stytch.com",
  "sentry.io",
  "http-intake.logs.us5.datadoghq.com",
  "intercom.io",
  "intercomcdn.com",
  "arkoselabs.com",
  "funcaptcha.com",
  "storage.googleapis.com"
];

export const RELAY_UPDATE_DOMAINS = [
  "storage.googleapis.com"
];

const DEFAULT_CHAIN_DOMAINS = [
  ...ESSENTIAL_AUTH_DOMAINS,
  "ping0.cc",
  "google.com",
  "googleapis.com",
  "googleusercontent.com",
  "gstatic.com",
  "oaistatic.com",
  "openai.com",
  "chatgpt.com"
];

const DEFAULT_DEVTOOL_DOMAINS = [
  "github.com",
  "api.github.com",
  "raw.githubusercontent.com",
  "githubusercontent.com",
  "registry.npmjs.org",
  "pypi.org",
  "files.pythonhosted.org",
  "brew.sh"
];

const DEFAULT_CONFIG = {
  singleProxy: false,          // true: 独立核心只经所选的单个代理出站，不使用前置中转；false 为链式（中转 → 出口）
  useIsolatedCore: true,       // 路线2核心：启用独立 Mihomo 进程（直绑物理网卡，彻底与 Clash Verge 切订阅解耦）
  manualPaused: false,         // 紧急熔断/手动暂停开关（持久化）
  strictMode: true,            // true: 网关仅放行白名单域名，未知域名 Fail-Closed 拒绝
  allowDevToolDomains: true,   // true: CLI 开发依赖域名（GitHub/npm/PyPI）也经同一家宽出口放行，避免严格模式误杀与 IP 分裂
  autoKillBypass: false,       // true: 经用户确认后，检测到宿主机 Clash 存在绕过连接时自动 DELETE 断开；默认不巡检、不改动宿主机连接
  allowLocalMcp: true,         // true: 仅放行本机回环 (127.0.0.1 / localhost / ::1) 本地 MCP 直连
  maskSensitive: true,         // 界面敏感 IP 打码
  proxySourceApp: "auto",      // 代理配置来源："auto" 或具体代理应用 ID（clash-verge / sparkle / mihomo-party / clashx / clashx-pro）
  bindPhysicalIfaceMode: "auto", // 物理网卡绑定模式："auto"（兼容 TUN）| "always" | "off"
  hardenCliEnv: true,          // true: 清理继承的云/API/会话环境变量并对齐出口时区与终端画像
  disableNonEssentialTraffic: true, // true: 注入 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 抑制遥测与错误上报
  relayUpdateDownloads: true,  // true: 链式独立核心模式下将更新大包域名（storage.googleapis.com）分流至高速中转组，不经慢速家宽出口
  claudeWorkDir: os.homedir(),
  chainGroupName: "",
  relayGroupName: "",
  residentialNodeName: "",
  normalGroupName: "",
  clashMixedPort: null,
  exitPolicy: {
    mode: "static",            // static: 锚定固定家宽 IP；dynamic: 允许同国家/非大陆动态变化
    expectedIp: "",
    expectedCountry: ""
  },
  chainDomains: [...DEFAULT_CHAIN_DOMAINS],
  devToolDomains: [...DEFAULT_DEVTOOL_DOMAINS],
  directDomains: []            // 自配置模型端点的直连名单：命中后网关本机直连放行（不经家宽出口，闸门仍需开放）
};

const SCHEMA_VERSION = 1;
const BOOLEAN_FIELDS = [
  "useIsolatedCore", "singleProxy", "manualPaused", "strictMode", "allowDevToolDomains",
  "autoKillBypass", "allowLocalMcp", "maskSensitive", "hardenCliEnv",
  "disableNonEssentialTraffic", "relayUpdateDownloads"
];
const TEXT_FIELDS = ["claudeWorkDir", "chainGroupName", "relayGroupName", "normalGroupName", "residentialNodeName"];
const BIND_MODES = ["auto", "always", "off"];
const FILE_ONLY_FIELDS = new Set(["chainGroupName", "relayGroupName", "normalGroupName", "clashMixedPort"]);
const SETUP_REQUIRED = { code: "setup_required", reason: "请先在配置页选择出口节点" };
const READY = { code: "ready", reason: null };
const RECOVER_CONFIG = "请修复或从备份恢复 config.json，然后重启 ClaudeGuard。";

export class GuardConfigError extends Error {
  constructor(message, status = 400, code = "invalid_config_patch") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function readConfigFile(file) {
  try {
    if (!fs.lstatSync(file).isFile()) throw new Error("配置不是普通文件");
    return fs.readFileSync(file);
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

function readLegacyExit(configFile, source) {
  const file = path.join(path.dirname(configFile), "isolated-core", "nodes.json");
  try {
    const snapshot = JSON.parse(fs.readFileSync(file, "utf8"));
    return snapshotSourceMatches(snapshot, source) ? getSnapshotExitName(snapshot) : "";
  } catch {
    return "";
  }
}

function normalizeDomains(value, key) {
  if (!Array.isArray(value) || !value.every((entry) => typeof entry === "string")) {
    throw new GuardConfigError(`${key} 必须是字符串数组`);
  }
  return [...new Set(value.map((entry) => entry.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean))];
}

function validateExitPolicy(raw, fallback) {
  if (!isRecord(raw)) throw new GuardConfigError("exitPolicy 必须是对象");
  const policy = { ...fallback };
  if (Object.hasOwn(raw, "mode")) {
    if (raw.mode !== "static" && raw.mode !== "dynamic") {
      throw new GuardConfigError("出口策略必须为 static 或 dynamic");
    }
    policy.mode = raw.mode;
  }
  for (const key of ["expectedIp", "expectedCountry"]) {
    if (!Object.hasOwn(raw, key)) continue;
    if (typeof raw[key] !== "string") throw new GuardConfigError(`${key} 必须是字符串`);
    policy[key] = raw[key].trim();
  }
  const normalized = normalizeExitPolicy(policy);
  if ((policy.expectedIp && !normalized.expectedIp) || (policy.expectedCountry && !normalized.expectedCountry)) {
    throw new GuardConfigError("出口锚点包含无效的 IPv4 地址或国家代码");
  }
  return normalized;
}

function normalizeConfig(raw, fallback, { fromDisk = false } = {}) {
  if (!isRecord(raw)) throw new GuardConfigError("配置必须是 JSON 对象");
  const candidate = structuredClone(fallback);
  const includes = (key) => Object.hasOwn(raw, key) && (fromDisk || !FILE_ONLY_FIELDS.has(key));
  for (const key of BOOLEAN_FIELDS) {
    if (!includes(key)) continue;
    if (typeof raw[key] !== "boolean") throw new GuardConfigError(`${key} 必须是布尔值`);
    candidate[key] = raw[key];
  }
  for (const key of TEXT_FIELDS) {
    if (!includes(key)) continue;
    if (typeof raw[key] !== "string") throw new GuardConfigError(`${key} 必须是字符串`);
    // Work directory is a file path and may contain significant whitespace.
    candidate[key] = key === "claudeWorkDir" ? raw[key] : raw[key].trim();
  }
  if (includes("proxySourceApp")) {
    const source = typeof raw.proxySourceApp === "string" ? raw.proxySourceApp.trim().toLowerCase() : "";
    if (!isSupportedProxySource(source)) throw new GuardConfigError("代理配置来源不受支持");
    candidate.proxySourceApp = source;
  }
  if (includes("bindPhysicalIfaceMode")) {
    if (!BIND_MODES.includes(raw.bindPhysicalIfaceMode)) {
      throw new GuardConfigError(`物理网卡绑定必须为 ${BIND_MODES.join(" / ")}`);
    }
    candidate.bindPhysicalIfaceMode = raw.bindPhysicalIfaceMode;
  }
  if (includes("clashMixedPort")) {
    const port = normalizeProxyPort(raw.clashMixedPort);
    if (raw.clashMixedPort !== null && port === null) throw new GuardConfigError("Clash 混合端口无效");
    candidate.clashMixedPort = port;
  }
  if (includes("exitPolicy")) candidate.exitPolicy = validateExitPolicy(raw.exitPolicy, fallback.exitPolicy);
  for (const key of ["chainDomains", "devToolDomains"]) {
    if (includes(key)) candidate[key] = normalizeDomains(raw[key], key);
  }
  if (includes("directDomains")) {
    if (!Array.isArray(raw.directDomains) || !raw.directDomains.every((entry) => typeof entry === "string")) {
      throw new GuardConfigError("directDomains 必须是字符串数组");
    }
    const direct = normalizeDirectDomains(raw.directDomains, ESSENTIAL_AUTH_DOMAINS);
    if (!direct.ok) throw new GuardConfigError(direct.error);
    candidate.directDomains = direct.domains;
  }
  if (!candidate.useIsolatedCore && (candidate.singleProxy || isSnapshotOnlySource(candidate.proxySourceApp))) {
    throw new GuardConfigError("普通单代理和导入的节点必须使用独立核心，不能与 Clash 兼容模式混用");
  }
  if ((candidate.proxySourceApp === "manual" || candidate.proxySourceApp === "local") && !candidate.singleProxy) {
    throw new GuardConfigError("手动或本机代理只能作为普通单代理使用");
  }
  return candidate;
}

function statusFor(config) {
  return config.residentialNodeName ? READY : SETUP_REQUIRED;
}

export function writePrivateFile(file, bytes, mode = 0o600) {
  const temp = path.join(path.dirname(file), `.${path.basename(file)}.${randomUUID()}.tmp`);
  try {
    const fd = fs.openSync(temp, "wx", mode);
    try {
      fs.writeFileSync(fd, bytes);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temp, file);
  } catch (error) {
    try { fs.unlinkSync(temp); } catch {}
    throw error;
  }
}

export function isConfigBlocked(status) {
  return status.code !== "ready" && status.code !== "setup_required";
}

export function openGuardConfig(file, { write = writePrivateFile } = {}) {
  let config = structuredClone(DEFAULT_CONFIG);
  let status = SETUP_REQUIRED;
  let rawFile = null;
  let extraFields = {};
  try {
    rawFile = readConfigFile(file);
  } catch {
    status = { code: "config_unreadable", reason: `无法读取配置。 ${RECOVER_CONFIG}` };
  }

  if (rawFile !== null) {
    try {
      const raw = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawFile));
      if (!isRecord(raw)) throw new GuardConfigError("配置必须是 JSON 对象");
      const version = Object.hasOwn(raw, "schemaVersion") ? raw.schemaVersion : 0;
      if (version !== 0 && version !== SCHEMA_VERSION) {
        throw new GuardConfigError("配置版本不受支持", 409, "config_version_unsupported");
      }
      const migrated = normalizeConfig(raw, config, { fromDisk: true });
      if (version === 0 && !Object.hasOwn(raw, "residentialNodeName") && migrated.useIsolatedCore) {
        migrated.residentialNodeName = readLegacyExit(file, migrated.proxySourceApp);
      }
      extraFields = Object.fromEntries(Object.entries(raw).filter(([key]) =>
        key !== "schemaVersion" && !Object.hasOwn(config, key)
      ));
      config = migrated;
      status = statusFor(config);
    } catch (error) {
      const code = error.code === "config_version_unsupported" ? error.code : "config_invalid";
      const message = code === "config_version_unsupported" ? "配置版本不受支持。" : "配置文件损坏或包含无效字段。";
      status = { code, reason: `${message} ${RECOVER_CONFIG}` };
    }
  }

  function assertWritable() {
    if (isConfigBlocked(status)) throw new GuardConfigError(status.reason, 409, status.code);
  }

  return {
    get config() { return config; },
    get status() { return status; },
    prepare(patch) {
      assertWritable();
      return normalizeConfig(patch, config);
    },
    commit(candidate) {
      assertWritable();
      let current;
      try {
        current = readConfigFile(file);
      } catch {
        current = undefined;
      }
      const matches = rawFile === null ? current === null : Buffer.isBuffer(current) && rawFile.equals(current);
      if (!matches) {
        status = { code: "config_changed", reason: "配置文件已在应用外修改或无法读取，请核对后重启 ClaudeGuard。" };
        throw new GuardConfigError(status.reason, 409, status.code);
      }
      const bytes = Buffer.from(`${JSON.stringify({ ...extraFields, ...candidate, schemaVersion: SCHEMA_VERSION }, null, 2)}\n`);
      try {
        write(file, bytes);
      } catch {
        throw new GuardConfigError("配置写入失败，已保留已保存的配置。", 500, "config_write_failed");
      }
      rawFile = bytes;
      config = candidate;
      status = statusFor(config);
      return config;
    }
  };
}
