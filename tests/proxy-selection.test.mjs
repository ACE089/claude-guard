import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { importNodesFromSource } from "../engine/proxy-sources.mjs";
import {
  findSelectedExitNode,
  getIsolatedGroupNames,
  getProxySelectionBlock,
  getSelectedExitName,
  getSnapshotExitName,
  normalizeProxyPort,
  SELECT_EXIT_REASON
} from "../engine/proxy-selection.mjs";

const snapshot = {
  residentialNode: { name: "已有住宅出口", type: "socks5" },
  relayNodes: [{ name: "已有中转", type: "ss" }]
};

test("isolated groups use neutral defaults and honor saved names", () => {
  assert.deepEqual(getIsolatedGroupNames(), {
    chainGroupName: "ClaudeGuard-Chain",
    relayGroupName: "ClaudeGuard-Relay"
  });
  assert.deepEqual(getIsolatedGroupNames({ chainGroupName: "已有链路", relayGroupName: "" }), {
    chainGroupName: "已有链路",
    relayGroupName: "ClaudeGuard-Relay"
  });
  assert.equal(getIsolatedGroupNames({ relayGroupName: "已有组" }).relayGroupName, "已有组");
});

test("the gate stays closed until an exit is selected", () => {
  const config = { useIsolatedCore: true };
  const exitName = getSelectedExitName("  ", null);
  assert.equal(exitName, "");
  assert.deepEqual(getProxySelectionBlock(config, exitName), {
    open: false,
    code: "exit_not_selected",
    reason: SELECT_EXIT_REASON
  });
});

test("a usable frozen snapshot supplies its recorded exit when config has no name", () => {
  const selectedName = getSelectedExitName("", snapshot);
  assert.equal(selectedName, "已有住宅出口");
  assert.equal(getSnapshotExitName(snapshot, selectedName), selectedName);
  assert.equal(getProxySelectionBlock({ useIsolatedCore: true }, selectedName), null);
});

test("a different explicit exit cannot use the old frozen node under its new name", () => {
  const selectedName = getSelectedExitName(" 新出口 ", snapshot);
  assert.equal(selectedName, "新出口");
  assert.equal(getSnapshotExitName(snapshot, selectedName), "");
});

test("reimporting only accepts the selected exit from the chosen source", () => {
  const otherSource = [
    { name: "另一个住宅节点", type: "socks5" },
    { name: "另一个中转", type: "ss" }
  ];
  const selectedName = getSelectedExitName("", snapshot);
  assert.equal(findSelectedExitNode(otherSource, selectedName), undefined);
  assert.equal(findSelectedExitNode(otherSource, ""), undefined);
  const matchingSource = [...otherSource, { name: selectedName, type: "socks5" }];
  assert.equal(findSelectedExitNode(matchingSource, selectedName), matchingSource[2]);
});

test("a fresh import cannot silently select an exit from a previous source or its script", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "guard-import-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const configPath = path.join(dir, "fixture.yaml");
  const scriptJsPath = path.join(dir, "fixture.js");
  fs.writeFileSync(configPath, 'proxies:\n  - {name: Relay, type: http, server: relay.example, port: 1080}\n');
  fs.writeFileSync(scriptJsPath, `const appendProxies = [${JSON.stringify(snapshot.residentialNode)}];`);
  const source = { configPath, scriptJsPath, appId: "sparkle" };
  assert.throws(() => importNodesFromSource(source), { message: SELECT_EXIT_REASON });
  assert.throws(() => importNodesFromSource({ ...source, existingSnapshot: snapshot }), /未.*找到.*出口节点/);
  const selected = importNodesFromSource({
    ...source, appId: "clash-verge", residentialNodeName: snapshot.residentialNode.name
  });
  assert.equal(selected.residentialNode.name, snapshot.residentialNode.name);
  assert.deepEqual(selected.relayNodes.map((node) => node.name), ["Relay"]);
});

test("an incomplete or direct-only snapshot cannot select an exit", () => {
  assert.equal(getSelectedExitName("", { ...snapshot, relayNodes: [] }), "");
  assert.equal(getSelectedExitName("", {
    ...snapshot,
    residentialNode: { name: "直选", type: "direct" }
  }), "");
});

test("host Clash needs its own configured exit, chain group and mixed port", () => {
  assert.equal(getProxySelectionBlock({ useIsolatedCore: false }, "快照出口").code, "exit_not_selected");
  const config = { useIsolatedCore: false, residentialNodeName: "Clash 出口" };
  assert.equal(getProxySelectionBlock(config, "").code, "clash_chain_not_configured");
  const hostRoute = { ...config, chainGroupName: "Clash 链路" };
  assert.equal(getProxySelectionBlock(hostRoute, "").code, "clash_port_not_configured");
  assert.equal(getProxySelectionBlock(hostRoute, "", 17890), null);
});

test("only valid TCP port numbers and legacy decimal strings are accepted", () => {
  assert.equal(normalizeProxyPort("17890"), 17890);
  assert.equal(normalizeProxyPort(65535), 65535);
  for (const invalid of [undefined, null, true, [], 0, -1, 65536, 1.5, "9e3", "17890broken"]) {
    assert.equal(normalizeProxyPort(invalid), null);
  }
});
