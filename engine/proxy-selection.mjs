const NOTICE_PATTERN = /剩余流量|套餐到期|到期时间|距离下次重置|流量重置|续费|官网|订阅到期|请更新订阅|traffic left|remaining traffic|expire[sd]?|reset in/i;
const IGNORED_PROXY_TYPE_RE = /^(direct|reject|reject-drop|pass|compatible)$/i;

export const SELECT_EXIT_REASON = "请先在配置页选择出口节点";
export const SNAPSHOT_ONLY_SOURCES = ["yaml", "manual", "local"];

export class SetupError extends Error {}

export function isSnapshotOnlySource(appId) {
  return SNAPSHOT_ONLY_SOURCES.includes(appId);
}

export function normalizeProxyPort(port) {
  const value = typeof port === "string" && /^\d+$/.test(port.trim()) ? Number(port) : port;
  return Number.isInteger(value) && value >= 1 && value <= 65535 ? value : null;
}

export function getIsolatedGroupNames({ chainGroupName, relayGroupName } = {}) {
  return {
    chainGroupName: chainGroupName || "ClaudeGuard-Chain",
    relayGroupName: relayGroupName || "ClaudeGuard-Relay"
  };
}

export function isUsableProxyNode(rawNode) {
  if (!rawNode || typeof rawNode !== "object") return false;
  const name = String(rawNode.name || "").trim();
  const type = String(rawNode.type || "").trim();
  return Boolean(name && type) && !NOTICE_PATTERN.test(name) && !IGNORED_PROXY_TYPE_RE.test(type);
}

export function getSnapshotExitName(snapshot, selectedName = "", singleProxy = false) {
  if (Boolean(snapshot?.singleProxy) !== singleProxy) return "";
  const node = snapshot?.residentialNode;
  if (!isUsableProxyNode(node) || !Array.isArray(snapshot.relayNodes)) return "";
  const name = String(node.name).trim();
  if (selectedName && selectedName !== name) return "";
  if (singleProxy) {
    return selectedName && !node["dialer-proxy"] && snapshot.relayNodes.length === 0 ? name : "";
  }
  const hasRelay = snapshot.relayNodes.some((relay) =>
    isUsableProxyNode(relay) && String(relay.name).trim() !== name && !relay["dialer-proxy"]
  );
  return hasRelay ? name : "";
}

export function snapshotSourceMatches(snapshot, selectedApp) {
  if (!snapshot) return false;
  const source = snapshot.sourceApp || "clash-verge"; // snapshots from before multi-source support
  if (selectedApp === "auto") return !isSnapshotOnlySource(source);
  return source === selectedApp;
}

export function routeHealth(proxies, selectedExitName, chainGroupName, relayGroupName, singleProxy) {
  const relayRequired = !singleProxy;
  const relayNow = relayRequired ? proxies[relayGroupName]?.now || "" : "";
  const relayValid = !relayRequired ||
    (Boolean(relayNow) && !/^(DIRECT|REJECT|REJECT-DROP)$/i.test(relayNow));
  const exitKnown = Boolean(selectedExitName) && Object.hasOwn(proxies, selectedExitName);
  const dialer = exitKnown ? proxies[selectedExitName]?.["dialer-proxy"] : undefined;
  const chainValid = exitKnown && proxies[chainGroupName]?.now === selectedExitName &&
    (relayRequired ? dialer === relayGroupName : !dialer);
  return { chainValid, relayValid, relayNow, relayRequired };
}

export function getSelectedExitName(configuredName, snapshot) {
  return (typeof configuredName === "string" ? configuredName.trim() : "") || getSnapshotExitName(snapshot);
}

export function findSelectedExitNode(nodes, selectedName) {
  return nodes.find((node) => isUsableProxyNode(node) && String(node.name).trim() === selectedName);
}

export function getProxySelectionBlock(config, isolatedExitName, clashMixedPort) {
  const exitName = config.useIsolatedCore ? isolatedExitName : config.residentialNodeName;
  if (!exitName) {
    return { open: false, code: "exit_not_selected", reason: SELECT_EXIT_REASON };
  }
  if (!config.useIsolatedCore && !config.chainGroupName) {
    return {
      open: false,
      code: "clash_chain_not_configured",
      reason: "请先在配置文件中指定 Clash Verge 链式代理组名称（chainGroupName）"
    };
  }
  if (!config.useIsolatedCore && !normalizeProxyPort(clashMixedPort)) {
    return { open: false, code: "clash_port_not_configured", reason: "请先为 Clash Verge 配置混合代理端口" };
  }
  return null;
}
