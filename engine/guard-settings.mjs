import { GuardConfigError } from "./config-store.mjs";

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function normalizeHost(value) {
  if (typeof value !== "string") throw new GuardConfigError("域名必须是字符串");
  const host = value.trim().toLowerCase().replace(/\.$/, "");
  const labels = host.split(".");
  if (!host || host.length > 253 || labels.length < 2 || !labels.every((label) => LABEL_RE.test(label))) {
    throw new GuardConfigError(`域名格式无效：${host.slice(0, 80)}`);
  }
  return host;
}

export function changeDomain(list, { domain, remove = false } = {}) {
  if (!Array.isArray(list) || !list.every((entry) => typeof entry === "string")) {
    throw new GuardConfigError("域名列表无效");
  }
  const host = normalizeHost(domain);
  const current = [...new Set(list)];
  if (remove) return current.filter((entry) => entry !== host);
  return current.includes(host) ? current : [...current, host];
}
