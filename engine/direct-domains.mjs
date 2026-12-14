// direct-domains.mjs — 自配置模型端点的网关直连域名名单
// 命中该名单的域名由网关本机直连放行（不经家宽出口），但仍要求闸门开放；
// 与家宽白名单（chainDomains）互斥：家宽命中优先，保留域名一律拒绝写入。

const MAX_DIRECT_DOMAINS = 50;

function isIpv4(host) {
  const parts = host.split(".");
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

function isHostname(host) {
  if (!host.includes(".")) return false;
  const labels = host.split(".");
  return labels.every((label) => /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(label));
}

function isProtected(domain, protectedDomains) {
  for (const raw of protectedDomains || []) {
    const p = String(raw || "").trim().toLowerCase().replace(/\.$/, "");
    if (!p) continue;
    if (domain === p || domain.endsWith("." + p) || p.endsWith("." + domain)) return p;
  }
  return null;
}

export function normalizeDirectDomains(input, protectedDomains = []) {
  if (!Array.isArray(input)) {
    return { ok: false, error: "directDomains 必须是数组" };
  }
  if (input.length > MAX_DIRECT_DOMAINS) {
    return { ok: false, error: `directDomains 最多 ${MAX_DIRECT_DOMAINS} 条` };
  }
  const domains = [];
  const seen = new Set();
  for (const entry of input) {
    const d = String(entry ?? "").trim().toLowerCase().replace(/\.$/, "");
    if (!d) continue;
    if (!isIpv4(d) && !isHostname(d)) {
      return { ok: false, error: `直连域名 "${d}" 不是合法的主机名或 IPv4 地址` };
    }
    const clash = isProtected(d, protectedDomains);
    if (clash) {
      return { ok: false, error: `直连域名 "${d}" 与保留域名 "${clash}" 重叠，不能直连` };
    }
    if (!seen.has(d)) {
      seen.add(d);
      domains.push(d);
    }
  }
  return { ok: true, domains };
}

export function hostInDomains(host, domains) {
  if (!host || !Array.isArray(domains)) return false;
  const h = host.toLowerCase().replace(/\.$/, "");
  return domains.some((pattern) => {
    const p = String(pattern).toLowerCase().trim();
    return h === p || h.endsWith("." + p);
  });
}
