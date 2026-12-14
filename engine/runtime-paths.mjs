import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PORT_SPECS = [
  ["ui", "CLAUDE_GUARD_UI_PORT", 17900],
  ["proxy", "CLAUDE_GUARD_PROXY_PORT", 17899],
  ["core", "CLAUDE_GUARD_CORE_PORT", 17898]
];
const LOCALE_RE = /^[A-Za-z]{2,3}(?:_[A-Za-z]{2})?\.UTF-8$/;

export function resolvePorts(env = process.env) {
  const ports = {};
  for (const [key, name, fallback] of PORT_SPECS) {
    const raw = env[name];
    if (raw === undefined) {
      ports[key] = fallback;
      continue;
    }
    const port = /^[0-9]{1,5}$/.test(raw) ? Number(raw) : 0;
    if (port < 1 || port > 65535) throw new Error(`${name} 必须是 1 到 65535 之间的十进制端口`);
    ports[key] = port;
  }
  if (new Set(Object.values(ports)).size !== PORT_SPECS.length) {
    throw new Error("ClaudeGuard 的界面、网关和独立核心端口不能相同");
  }
  return ports;
}

export function findApp(name, env = process.env, home = os.homedir(), exists = fs.existsSync) {
  const custom = typeof env.CLAUDE_GUARD_APPS_DIR === "string" && path.isAbsolute(env.CLAUDE_GUARD_APPS_DIR)
    ? [env.CLAUDE_GUARD_APPS_DIR]
    : [];
  for (const dir of [...custom, path.join(home, "Applications"), "/Applications"]) {
    const candidate = path.join(dir, `${name}.app`);
    if (exists(candidate)) return candidate;
  }
  return null;
}

function isExecutable(file) {
  try {
    fs.accessSync(file, fs.constants.X_OK);
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

export function findClaudeCli(env = process.env, home = os.homedir(), executable = isExecutable) {
  const explicit = env.CLAUDE_GUARD_CLAUDE_BIN;
  if (explicit) return path.isAbsolute(explicit) && executable(explicit) ? explicit : null;
  const dirs = (env.PATH || "").split(path.delimiter).filter((dir) => path.isAbsolute(dir));
  const fallbacks = [
    path.join(home, ".local/bin"), "/opt/homebrew/bin", "/usr/local/bin", path.join(home, ".npm-global/bin")
  ];
  for (const dir of [...dirs, ...fallbacks]) {
    const candidate = path.join(dir, "claude");
    if (executable(candidate)) return candidate;
  }
  return null;
}

export function shellSingleQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

export function loginConfigLine(value) {
  if (value === null || value === undefined) return "unset CLAUDE_CONFIG_DIR";
  if (typeof value !== "string" || !value || !path.isAbsolute(value) || /[\0\r\n]/.test(value)) {
    throw new Error("Claude 配置目录必须是不含换行的绝对路径");
  }
  return `export CLAUDE_CONFIG_DIR=${shellSingleQuote(value)}`;
}

export function systemTimeZone() {
  return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
}

export function resolveLocale(env = process.env) {
  if (typeof env.LANG === "string" && LOCALE_RE.test(env.LANG)) return env.LANG;
  const tag = Intl.DateTimeFormat().resolvedOptions().locale || "en-US";
  const [language, region] = tag.split("-");
  return `${language}${region && /^[A-Za-z]{2}$/.test(region) ? `_${region.toUpperCase()}` : ""}.UTF-8`;
}

export function localeLanguages(locale) {
  const tag = locale.replace(/\.UTF-8$/, "").replace("_", "-");
  const language = tag.split("-")[0];
  return { tag, accept: tag === language ? tag : `${tag},${language}` };
}
