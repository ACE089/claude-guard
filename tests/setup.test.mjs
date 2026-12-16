import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { openGuardConfig } from "../engine/config-store.mjs";
import { applyConfigTransaction } from "../engine/config-transaction.mjs";
import { evaluateExitPolicy } from "../engine/exit-policy.mjs";
import {
  prepareStaticAnchorMigration, syncSnapshotWithVerification, verifyCandidateExit
} from "../engine/exit-verification.mjs";
import { IsolatedMihomoManager } from "../engine/isolated-core.mjs";
import { getSnapshotExitName, routeHealth, SELECT_EXIT_REASON, SetupError } from "../engine/proxy-selection.mjs";
import {
  buildProxyAppDefs, detectProxySources, importNodesFromSource, previewSetupNodes, setupNodes
} from "../engine/proxy-sources.mjs";

const CHAIN_YAML = [
  "proxies:",
  "  - {name: Relay, type: http, server: 192.0.2.10, port: 8080}",
  "  - {name: Exit, type: socks5, server: 192.0.2.20, port: 1080, username: fixture-user, password: fixture-secret}",
  ""
].join("\n");

const SINGLE_ONLY_YAML = "proxies:\n  - {name: Exit, type: socks5, server: 192.0.2.20, port: 1080}\n";

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "guard-config-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return { dir, file: path.join(dir, "config.json") };
}

function yamlSnapshot(singleProxy, yaml = CHAIN_YAML) {
  return importNodesFromSource({
    appId: "yaml", residentialNodeName: "Exit", setupInput: yaml, singleProxy
  });
}

function manager(dir, overrides = {}) {
  return new IsolatedMihomoManager({
    stateDir: dir, residentialNodeName: "Exit", proxySourceApp: "yaml", ...overrides
  });
}

test("YAML import builds a chain snapshot with relays and no stored path", () => {
  const snapshot = yamlSnapshot(false);
  assert.equal(snapshot.sourceApp, "yaml");
  assert.equal(snapshot.source, null);
  assert.equal(snapshot.singleProxy, false);
  assert.deepEqual(snapshot.relayNodes.map((node) => node.name), ["Relay"]);
  assert.equal(getSnapshotExitName(snapshot, "Exit"), "Exit");
  assert.equal(getSnapshotExitName(snapshot, "Exit", true), "");
});

test("YAML single import drops relays and only matches the single topology", () => {
  const snapshot = yamlSnapshot(true);
  assert.equal(snapshot.singleProxy, true);
  assert.deepEqual(snapshot.relayNodes, []);
  assert.equal(getSnapshotExitName(snapshot, "Exit", true), "Exit");
  assert.equal(getSnapshotExitName(snapshot, "Exit", false), "");
  assert.equal(getSnapshotExitName(snapshot, "", true), "");
  assert.equal(getSnapshotExitName({ ...snapshot, relayNodes: [{ name: "Relay", type: "http" }] }, "Exit", true), "");
  assert.equal(yamlSnapshot(true, SINGLE_ONLY_YAML).residentialNode.name, "Exit");
  assert.throws(() => yamlSnapshot(false, SINGLE_ONLY_YAML), { message: /中转/ });
});

test("a single exit that depends on a dialer proxy is refused", () => {
  const yaml = "proxies:\n  - {name: Relay, type: http, server: 192.0.2.10, port: 8080}\n" +
    "  - {name: Exit, type: socks5, server: 192.0.2.20, port: 1080, dialer-proxy: Relay}\n";
  assert.throws(() => yamlSnapshot(true, yaml), (error) => error instanceof SetupError && /前置代理/.test(error.message));
});

test("empty, providers-only and invalid YAML are reported separately", () => {
  assert.throws(() => setupNodes("yaml", "  \n"), { message: /为空/ });
  assert.throws(() => setupNodes("yaml", undefined), SetupError);
  assert.throws(
    () => setupNodes("yaml", "proxy-providers:\n  sub:\n    type: http\n    url: https://sub.example/list\n"),
    { message: /proxy-providers/ }
  );
  assert.throws(() => setupNodes("yaml", "proxies: []\n"), { message: /proxies 为空/ });
  assert.throws(() => setupNodes("yaml", "hello: world\n"), { message: /未找到 proxies/ });
  assert.throws(() => setupNodes("yaml", "proxies:\n  - {name: 剩余流量 100GB, type: http, server: 192.0.2.9, port: 1}\n"),
    { message: /没有可用/ });
});

test("duplicate node names are ambiguous and rejected", () => {
  const yaml = CHAIN_YAML + "  - {name: Exit, type: http, server: 192.0.2.30, port: 8080}\n";
  assert.throws(() => setupNodes("yaml", yaml), { message: /重名/ });
});

test("previews expose masked summaries only", () => {
  const preview = previewSetupNodes("yaml", CHAIN_YAML);
  assert.deepEqual(preview.map((node) => Object.keys(node).sort()),
    preview.map(() => ["hasDialer", "kind", "name", "serverMasked", "type"]));
  const text = JSON.stringify(preview);
  for (const secret of ["fixture-secret", "fixture-user", "192.0.2.20"]) assert.equal(text.includes(secret), false);
});

test("manual and local sources validate endpoints and reserved ports", () => {
  const reserved = [17898, 17899, 17900];
  assert.throws(() => setupNodes("local", { type: "http", port: 17899 }, reserved), { message: /占用/ });
  assert.throws(() => setupNodes("manual", { type: "http", server: "127.0.0.1", port: 17900 }, reserved), { message: /占用/ });
  assert.throws(() => setupNodes("local", { type: "http", server: "10.0.0.5", port: 7890 }, reserved), { message: /127\.0\.0\.1/ });
  assert.throws(() => setupNodes("manual", { type: "http", server: "bad host!", port: 7890 }), { message: /地址/ });
  assert.throws(() => setupNodes("manual", { type: "http", server: "proxy.example", port: "70000" }), { message: /端口/ });
  assert.throws(() => setupNodes("manual", { type: "https", server: "proxy.example", port: 8080 }), { message: /类型/ });
  assert.throws(() => setupNodes("manual", null), SetupError);

  const remote = setupNodes("manual", { type: "socks5", server: "proxy.example", port: "17899", username: "ignored" }, reserved);
  assert.deepEqual(Object.keys(remote[0]).sort(), ["name", "port", "server", "type"]);
  assert.equal(remote[0].port, 17899);
  const local = setupNodes("local", { type: "http", server: "127.0.0.1", port: 7890 }, reserved);
  assert.equal(local[0].server, "127.0.0.1");
});

test("manual and local sources are single-proxy only", () => {
  const input = { type: "http", server: "proxy.example", port: 8080 };
  const name = setupNodes("manual", input)[0].name;
  assert.throws(
    () => importNodesFromSource({ appId: "manual", residentialNodeName: name, setupInput: input }),
    { message: /单代理/ }
  );
  const snapshot = importNodesFromSource({ appId: "manual", residentialNodeName: name, setupInput: input, singleProxy: true });
  assert.equal(snapshot.sourceApp, "manual");
  assert.equal(getSnapshotExitName(snapshot, name, true), name);
});

test("a missing or unknown selection never falls back to another node", () => {
  assert.throws(() => importNodesFromSource({ appId: "yaml", setupInput: CHAIN_YAML }), { message: SELECT_EXIT_REASON });
  assert.throws(
    () => importNodesFromSource({ appId: "yaml", residentialNodeName: "Other", setupInput: CHAIN_YAML }),
    (error) => error instanceof SetupError && /未在/.test(error.message)
  );
});

test("client config files honor the single topology without reading real clients", (t) => {
  const { dir } = fixture(t);
  const configPath = path.join(dir, "fixture.yaml");
  fs.writeFileSync(configPath, CHAIN_YAML);
  const single = importNodesFromSource({
    appId: "sparkle", configPath, residentialNodeName: "Exit", singleProxy: true
  });
  assert.equal(single.sourceApp, "sparkle");
  assert.deepEqual(single.relayNodes, []);
  const chain = importNodesFromSource({ appId: "sparkle", configPath, residentialNodeName: "Exit" });
  assert.equal(chain.relayNodes.length, 1);
  assert.equal(chain.singleProxy, false);
});

test("snapshots only match their own source and topology", (t) => {
  const { dir } = fixture(t);
  const chain = yamlSnapshot(false);
  const single = yamlSnapshot(true);
  assert.equal(manager(dir).matchesSnapshot(chain), true);
  assert.equal(manager(dir).matchesSnapshot(single), false);
  assert.equal(manager(dir, { singleProxy: true }).matchesSnapshot(single), true);
  assert.equal(manager(dir, { singleProxy: true }).matchesSnapshot(chain), false);
  assert.equal(manager(dir, { proxySourceApp: "sparkle" }).matchesSnapshot(chain), false);
  assert.equal(manager(dir, { proxySourceApp: "auto" }).matchesSnapshot(chain), false);
  const legacy = { ...chain, sourceApp: "sparkle" };
  delete legacy.singleProxy;
  assert.equal(manager(dir, { proxySourceApp: "auto" }).matchesSnapshot(legacy), true);
  assert.equal(manager(dir, { residentialNodeName: "Other" }).matchesSnapshot(chain), false);
});

test("imported sources never re-sync without fresh input", (t) => {
  const { dir } = fixture(t);
  assert.throws(() => manager(dir)._importSnapshot(null), (error) => error instanceof SetupError && /重新导入/.test(error.message));
  assert.equal(manager(dir)._importSnapshot(null, CHAIN_YAML).sourceApp, "yaml");
  assert.equal(fs.existsSync(path.join(dir, "isolated-core")), false);
});

test("single topology survives a config reopen and cannot mix with Clash compatibility", (t) => {
  const { file } = fixture(t);
  fs.writeFileSync(file, JSON.stringify({
    schemaVersion: 1, useIsolatedCore: true, singleProxy: true, proxySourceApp: "manual", residentialNodeName: "手动 HTTP"
  }), { mode: 0o600 });
  const store = openGuardConfig(file);
  assert.equal(store.status.code, "ready");
  assert.equal(store.config.singleProxy, true);
  store.commit(store.prepare({ manualPaused: true }));
  const reopened = openGuardConfig(file);
  assert.equal(reopened.config.singleProxy, true);
  assert.equal(reopened.config.proxySourceApp, "manual");
  assert.equal(reopened.config.manualPaused, true);

  assert.throws(() => reopened.prepare({ useIsolatedCore: false }), { message: /不能与 Clash 兼容模式混用/ });
  assert.throws(() => reopened.prepare({ singleProxy: false }), { message: /只能作为普通单代理/ });
  assert.equal(reopened.prepare({ proxySourceApp: "yaml" }).proxySourceApp, "yaml");
});

test("legacy configs default to a chain and mixed disk configs are blocked", (t) => {
  const { file, dir } = fixture(t);
  fs.writeFileSync(file, JSON.stringify({ useIsolatedCore: true, proxySourceApp: "sparkle" }));
  assert.equal(openGuardConfig(file).config.singleProxy, false);

  const mixed = path.join(dir, "mixed.json");
  const bytes = Buffer.from(JSON.stringify({ schemaVersion: 1, useIsolatedCore: false, singleProxy: true }));
  fs.writeFileSync(mixed, bytes);
  assert.equal(openGuardConfig(mixed).status.code, "config_invalid");
  assert.deepEqual(fs.readFileSync(mixed), bytes);
});

test("single runtime config has no dialer or relay group while chains keep both", (t) => {
  const { dir } = fixture(t);
  const credentials = { proxyPass: "fixture-pass", apiSecret: "fixture-secret" };

  const single = manager(dir, { singleProxy: true }).buildRuntimeConfig(yamlSnapshot(true), null, credentials);
  assert.deepEqual(single.proxies.map((node) => node.name), ["Exit"]);
  assert.equal(Object.hasOwn(single.proxies[0], "dialer-proxy"), false);
  assert.equal(single.proxies[0].udp, false);
  assert.deepEqual(single["proxy-groups"].map((group) => group.name), ["ClaudeGuard-Chain"]);
  assert.deepEqual(single["proxy-groups"][0].proxies, ["Exit"]);

  const chain = manager(dir).buildRuntimeConfig(yamlSnapshot(false), null, credentials);
  assert.deepEqual(chain.proxies.map((node) => node.name), ["Relay", "Exit"]);
  assert.equal(chain.proxies[1]["dialer-proxy"], "ClaudeGuard-Relay");
  assert.deepEqual(chain["proxy-groups"].map((group) => group.name), ["ClaudeGuard-Relay", "ClaudeGuard-Chain"]);

  const relayDownloadRule = "AND,((IN-USER,guard),(DOMAIN,storage.googleapis.com)),ClaudeGuard-Relay";
  assert.equal(single.rules.includes(relayDownloadRule), false);
  const relayIdx = chain.rules.indexOf(relayDownloadRule);
  const chainIdx = chain.rules.indexOf("IN-USER,guard,ClaudeGuard-Chain");
  assert.ok(relayIdx >= 0 && relayIdx < chainIdx, "chain mode routes storage.googleapis.com via relay before chain");

  const chainNoRelayDownload = manager(dir, { relayUpdateDownloads: false })
    .buildRuntimeConfig(yamlSnapshot(false), null, credentials);
  assert.equal(chainNoRelayDownload.rules.includes(relayDownloadRule), false);

  for (const cfg of [single, chain, chainNoRelayDownload]) {
    assert.equal(cfg["allow-lan"], false);
    assert.equal(cfg["bind-address"], "127.0.0.1");
    assert.equal(cfg.rules.at(-1), "MATCH,REJECT-DROP");
    assert.ok(cfg.rules.includes("NETWORK,UDP,REJECT-DROP"));
    assert.ok(cfg.rules.some((rule) => rule.startsWith("IN-USER,guard,ClaudeGuard-Chain")));
  }

  assert.throws(() => manager(dir, { singleProxy: true }).buildRuntimeConfig(yamlSnapshot(false), null, credentials));
});

test("a setup that fails verification restores config and snapshot without spawning", async (t) => {
  const { dir, file } = fixture(t);
  const original = Buffer.from('{"schemaVersion":1,"residentialNodeName":"Old","proxySourceApp":"sparkle","useIsolatedCore":true}\n');
  fs.writeFileSync(file, original, { mode: 0o600 });
  const store = openGuardConfig(file);
  const before = structuredClone(store.config);

  const core = manager(dir, { residentialNodeName: "Old", proxySourceApp: "sparkle" });
  fs.mkdirSync(path.join(dir, "isolated-core"));
  const oldSnapshot = { ...yamlSnapshot(false), sourceApp: "sparkle", residentialNode: { name: "Old", type: "socks5", server: "192.0.2.40", port: 1080 } };
  core.saveSnapshot(oldSnapshot);
  const previousCore = core.captureConfigChange();
  const previousBytes = fs.readFileSync(core.snapshotPath);
  core._spawnWithSnapshot = () => { throw new Error("must not spawn"); };

  const candidate = store.prepare({ proxySourceApp: "yaml", residentialNodeName: "Exit", singleProxy: true });
  await assert.rejects(
    applyConfigTransaction(store, candidate, {
      async apply() {
        core.updateOptions(candidate);
        core.saveSnapshot(yamlSnapshot(true));
        throw new SetupError("出口验证未通过，请检查节点和出口策略");
      },
      async rollback() {
        await core.restoreConfigChange(previousCore, before);
      }
    }),
    { code: "config_apply_failed", message: /出口验证未通过/ }
  );

  assert.deepEqual(store.config, before);
  assert.deepEqual(fs.readFileSync(file), original);
  assert.deepEqual(fs.readFileSync(core.snapshotPath), previousBytes);
  assert.equal(core.getSelectedExitName(), "Old");
  assert.equal(core.singleProxy, false);
  assert.equal(core.proxySourceApp, "sparkle");
  assert.equal(core.child, null);
});

test("route health requires the selected exit and the right dialer for each topology", () => {
  const chainGroup = "ClaudeGuard-Chain";
  const relayGroup = "ClaudeGuard-Relay";
  const base = { [chainGroup]: { now: "Exit" }, [relayGroup]: { now: "Relay" } };

  const missing = routeHealth({ [chainGroup]: { now: "Exit" } }, "Exit", chainGroup, relayGroup, true);
  assert.equal(missing.chainValid, false);

  const single = routeHealth({ ...base, Exit: {} }, "Exit", chainGroup, relayGroup, true);
  assert.deepEqual(single, { chainValid: true, relayValid: true, relayNow: "", relayRequired: false });

  assert.equal(routeHealth({ ...base, Exit: { "dialer-proxy": relayGroup } }, "Exit", chainGroup, relayGroup, true).chainValid, false);
  assert.equal(routeHealth({ ...base, Exit: { "dialer-proxy": "Other" } }, "Exit", chainGroup, relayGroup, false).chainValid, false);
  assert.equal(routeHealth({ ...base, Exit: {} }, "Exit", chainGroup, relayGroup, false).chainValid, false);

  const chain = routeHealth({ ...base, Exit: { "dialer-proxy": relayGroup } }, "Exit", chainGroup, relayGroup, false);
  assert.deepEqual(chain, { chainValid: true, relayValid: true, relayNow: "Relay", relayRequired: true });
  const direct = routeHealth({ ...base, [relayGroup]: { now: "DIRECT" }, Exit: { "dialer-proxy": relayGroup } }, "Exit", chainGroup, relayGroup, false);
  assert.equal(direct.relayValid, false);
});

function withTempHome(t, fn) {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "guard-home-"));
  const prevHome = process.env.HOME;
  process.env.HOME = tmpHome;
  t.after(() => {
    if (prevHome === undefined) delete process.env.HOME;
    else process.env.HOME = prevHome;
    fs.rmSync(tmpHome, { recursive: true, force: true });
  });
  return fn(tmpHome);
}

test("auto sync stays pinned to the existing snapshot source across scan orders and modes", (t) => {
  withTempHome(t, (tmpHome) => {
    const appSupport = path.join(tmpHome, "Library", "Application Support");
    const vergeDir = path.join(appSupport, "io.github.clash-verge-rev.clash-verge-rev");
    const clashxDir = path.join(appSupport, "com.w2s.ClashX");
    fs.mkdirSync(vergeDir, { recursive: true });
    fs.mkdirSync(clashxDir, { recursive: true });

    const vergeYaml = [
      "proxies:",
      "  - {name: Verge-Relay, type: http, server: 192.0.2.1, port: 8080}",
      "  - {name: Shared-Exit, type: socks5, server: 192.0.2.10, port: 1080}",
      ""
    ].join("\n");
    const clashxYaml = [
      "proxies:",
      "  - {name: ClashX-Relay, type: http, server: 198.51.100.1, port: 8080}",
      "  - {name: Shared-Exit, type: socks5, server: 198.51.100.20, port: 1080}",
      ""
    ].join("\n");
    fs.writeFileSync(path.join(vergeDir, "clash-verge.yaml"), vergeYaml);
    fs.writeFileSync(path.join(clashxDir, "config.yaml"), clashxYaml);

    const normalDefs = buildProxyAppDefs();
    const reversedDefs = [...normalDefs].reverse();

    for (const singleProxy of [false, true]) {
      const existing = importNodesFromSource({
        appId: "clashx",
        residentialNodeName: "Shared-Exit",
        singleProxy
      });
      assert.equal(existing.sourceApp, "clashx");
      assert.equal(existing.residentialNode.server, "198.51.100.20");

      for (const appDefs of [normalDefs, reversedDefs]) {
        const synced = importNodesFromSource({
          appId: "auto",
          residentialNodeName: "Shared-Exit",
          existingSnapshot: existing,
          singleProxy,
          appDefs
        });
        assert.equal(synced.sourceApp, "clashx");
        assert.equal(synced.residentialNode.server, "198.51.100.20");
      }

      // If the pinned source loses the exit node, refuse instead of silently switching to Clash Verge.
      fs.writeFileSync(path.join(clashxDir, "config.yaml"), "proxies:\n  - {name: ClashX-Relay, type: http, server: 198.51.100.1, port: 8080}\n");
      assert.throws(
        () => importNodesFromSource({
          appId: "auto",
          residentialNodeName: "Shared-Exit",
          existingSnapshot: existing,
          singleProxy
        }),
        (error) => error instanceof SetupError && /ClashX/.test(error.message)
      );

      // If the pinned source disappears completely, refuse instead of switching to Clash Verge.
      fs.rmSync(clashxDir, { recursive: true, force: true });
      assert.throws(
        () => importNodesFromSource({
          appId: "auto",
          residentialNodeName: "Shared-Exit",
          existingSnapshot: existing,
          singleProxy
        }),
        (error) => error instanceof SetupError && /ClashX/.test(error.message)
      );

      fs.mkdirSync(clashxDir, { recursive: true });
      fs.writeFileSync(path.join(clashxDir, "config.yaml"), clashxYaml);
    }
  });
});

test("Clash Verge import falls back to profiles YAML just like detectProxySources when runtime YAML is empty", (t) => {
  withTempHome(t, (tmpHome) => {
    const vergeDir = path.join(tmpHome, "Library", "Application Support", "io.github.clash-verge-rev.clash-verge-rev");
    const profilesDir = path.join(vergeDir, "profiles");
    fs.mkdirSync(profilesDir, { recursive: true });
    const runtimeYaml = path.join(vergeDir, "clash-verge.yaml");
    fs.writeFileSync(runtimeYaml, "proxies: []\n");
    fs.writeFileSync(path.join(profilesDir, "main.yaml"), CHAIN_YAML);

    const detected = detectProxySources();
    const verge = detected.find((src) => src.appId === "clash-verge");
    assert.ok(verge);
    assert.deepEqual(verge.nodes.map((n) => n.name).sort(), ["Exit", "Relay"]);

    const { dir } = fixture(t);
    const core = manager(dir, {
      proxySourceApp: "clash-verge",
      clashYamlPath: runtimeYaml,
      residentialNodeName: "Exit"
    });
    const imported = core._importSnapshot(null);
    assert.equal(imported.sourceApp, "clash-verge");
    assert.equal(imported.residentialNode.name, "Exit");
    assert.equal(imported.relayNodes.length, 1);
  });
});

test("syncSnapshotWithVerification verifies exit before saving snapshot and rolls back on policy, timeout, write, or first-install failure", async (t) => {
  const { dir } = fixture(t);
  fs.mkdirSync(path.join(dir, "isolated-core"), { recursive: true });
  fs.mkdirSync(path.join(dir, "kernel"), { recursive: true });
  const fakeBin = path.join(dir, "kernel", "mihomo");
  fs.writeFileSync(fakeBin, "#!/bin/sh\necho v1.19.33\n", { mode: 0o755 });
  const cfg = {
    useIsolatedCore: true,
    proxySourceApp: "sparkle",
    residentialNodeName: "Exit",
    singleProxy: false,
    manualPaused: false,
    exitPolicy: { mode: "static", expectedIp: "1.1.1.1", expectedCountry: "US" }
  };

  const oldSnap = { ...yamlSnapshot(false), sourceApp: "sparkle" };
  const newSnap = { ...yamlSnapshot(false), sourceApp: "sparkle", importedAt: "2026-12-14T00:00:00.000Z" };

  // 1. Existing snapshot + running core: policy violation must not overwrite nodes.json and must restore old core.
  const core = manager(dir, { proxySourceApp: "sparkle", residentialNodeName: "Exit" });
  core.saveSnapshot(oldSnap);
  const oldBytes = fs.readFileSync(core.snapshotPath);
  const oldChild = { pid: 1001, exitCode: null };
  core.child = oldChild;
  core.binaryPath = "/bin/echo";
  fs.writeFileSync(core.configPath, '{"old":true}\n', { mode: 0o600 });
  const spawnCalls = [];
  core._importSnapshot = () => newSnap;
  core._spawnWithSnapshot = async (snap) => {
    spawnCalls.push(snap);
    core.child = snap === oldSnap ? oldChild : { pid: 1002, exitCode: null };
    return { online: true, chainHealthy: true, relayHealthy: true };
  };
  core._acquireLock = () => {};

  await assert.rejects(
    syncSnapshotWithVerification({
      core,
      config: cfg,
      verifyExit: () => verifyCandidateExit({
        candidate: { ...cfg, exitPolicy: { ...cfg.exitPolicy } },
        getProxyCredentials: () => ({ host: "127.0.0.1", port: 17898 }),
        crossVerify: async () => ({ ok: true, consistent: true, ip: "8.8.4.4", country: "JP" }),
        probeExit: async () => ({ ok: true, ip: "8.8.4.4", country: "JP" }),
        evaluateExitPolicy
      })
    }),
    { code: "exit_policy_failed" }
  );
  assert.deepEqual(fs.readFileSync(core.snapshotPath), oldBytes);
  assert.equal(core.child, oldChild);
  assert.equal(spawnCalls.at(-1), oldSnap);

  // 2. Probe timeout restores previous snapshot & core.
  await assert.rejects(
    syncSnapshotWithVerification({
      core,
      config: cfg,
      verifyExit: () => verifyCandidateExit({
        candidate: { ...cfg, exitPolicy: { ...cfg.exitPolicy } },
        getProxyCredentials: () => ({ host: "127.0.0.1", port: 17898 }),
        crossVerify: async () => ({ ok: false, error: "timeout" }),
        probeExit: async () => ({ ok: false, error: "timeout" }),
        evaluateExitPolicy
      })
    }),
    { code: "exit_verify_failed" }
  );
  assert.deepEqual(fs.readFileSync(core.snapshotPath), oldBytes);

  // 3. Disk write failure during saveSnapshot rolls back to old core & snapshot.
  const origSave = core.saveSnapshot.bind(core);
  core.saveSnapshot = () => { throw new Error("ENOSPC"); };
  await assert.rejects(
    syncSnapshotWithVerification({
      core,
      config: cfg,
      verifyExit: () => verifyCandidateExit({
        candidate: { ...cfg, exitPolicy: { ...cfg.exitPolicy } },
        getProxyCredentials: () => ({ host: "127.0.0.1", port: 17898 }),
        crossVerify: async () => ({ ok: true, consistent: true, ip: "1.1.1.1", country: "US" }),
        probeExit: async () => ({ ok: true, ip: "1.1.1.1", country: "US" }),
        evaluateExitPolicy
      })
    }),
    { message: /ENOSPC/ }
  );
  assert.deepEqual(fs.readFileSync(core.snapshotPath), oldBytes);
  assert.equal(core.child, oldChild);
  core.saveSnapshot = origSave;

  // 4. First-time install verification failure removes candidate config.yaml and leaves no nodes.json.
  const fresh = fixture(t);
  const firstCore = manager(fresh.dir, { proxySourceApp: "yaml", residentialNodeName: "Exit", singleProxy: true });
  let stopped = false;
  firstCore._acquireLock = () => {};
  firstCore._importSnapshot = () => yamlSnapshot(true);
  firstCore._spawnWithSnapshot = async () => {
    fs.mkdirSync(firstCore.coreDir, { recursive: true });
    fs.writeFileSync(firstCore.configPath, '{"proxies":[{"password":"candidate-secret"}]}\n', { mode: 0o600 });
    firstCore.child = { pid: 2001, exitCode: null };
    return { online: true, chainHealthy: true, relayHealthy: true };
  };
  firstCore.stop = async () => {
    stopped = true;
    firstCore.child = null;
  };
  // Pretend binary exists via capture + direct spawn bypass:
  const prev = firstCore.captureConfigChange();
  assert.equal(prev.configBytes, null);
  await firstCore._spawnWithSnapshot(yamlSnapshot(true));
  assert.equal(fs.existsSync(firstCore.configPath), true);
  await firstCore.restoreConfigChange(prev, { proxySourceApp: "auto", residentialNodeName: "", singleProxy: false });
  assert.equal(stopped, true);
  assert.equal(fs.existsSync(firstCore.configPath), false);
  assert.equal(fs.existsSync(firstCore.snapshotPath), false);

  // 5. Paused state skips external probe and returns paused_pending.
  let probed = false;
  const pausedRes = await verifyCandidateExit({
    candidate: { ...cfg, manualPaused: true },
    getProxyCredentials: () => ({ host: "127.0.0.1", port: 17898 }),
    crossVerify: async () => { probed = true; return { ok: true }; },
    probeExit: async () => { probed = true; return { ok: true }; },
    evaluateExitPolicy
  });
  assert.equal(probed, false);
  assert.equal(pausedRes.status, "paused_pending");
  assert.equal(pausedRes.verified, false);
});

test("static exit migration preserves anti-drift by default, rebinds on confirmation, and restores old anchor on failure", async (t) => {
  const { file } = fixture(t);
  fs.writeFileSync(file, JSON.stringify({
    schemaVersion: 1,
    useIsolatedCore: true,
    proxySourceApp: "sparkle",
    residentialNodeName: "Old-US",
    singleProxy: false,
    exitPolicy: { mode: "static", expectedIp: "1.1.1.1", expectedCountry: "US" }
  }), { mode: 0o600 });
  const store = openGuardConfig(file);
  assert.equal(store.status.code, "ready");
  const before = structuredClone(store.config);

  // Without confirmation, switching static exit is refused so old anchor cannot silently drift.
  assert.throws(
    () => prepareStaticAnchorMigration(store.config, {
      proxySourceApp: "sparkle",
      residentialNodeName: "New-JP",
      singleProxy: false,
      exitPolicy: { mode: "static" }
    }, { isSetup: true, rebindAnchor: false }),
    { code: "anchor_rebind_required" }
  );

  // Unrelated patch keeps existing anchor untouched.
  const unchanged = prepareStaticAnchorMigration(store.config, { manualPaused: true });
  assert.equal(unchanged.needsRebind, false);
  assert.equal(store.prepare(unchanged.patch).exitPolicy.expectedIp, "1.1.1.1");

  // Confirmed switch with failed verification restores old node and old static anchor.
  const migratedFail = prepareStaticAnchorMigration(store.config, {
    proxySourceApp: "sparkle",
    residentialNodeName: "New-JP",
    singleProxy: false,
    exitPolicy: { mode: "static" }
  }, { isSetup: true, rebindAnchor: true });
  const failCandidate = store.prepare(migratedFail.patch);
  assert.equal(failCandidate.exitPolicy.expectedIp, "");
  await assert.rejects(
    applyConfigTransaction(store, failCandidate, {
      async apply() {
        await verifyCandidateExit({
          candidate: failCandidate,
          getProxyCredentials: () => ({ host: "127.0.0.1", port: 17898 }),
          crossVerify: async () => ({ ok: true, consistent: false, ip: "8.8.4.4", country: "JP" }),
          probeExit: async () => ({ ok: false }),
          evaluateExitPolicy,
          forceCross: true,
          isSetup: true
        });
      },
      async rollback() {}
    }),
    { code: "config_apply_failed" }
  );
  assert.deepEqual(store.config, before);
  assert.equal(openGuardConfig(file).config.exitPolicy.expectedIp, "1.1.1.1");

  // Confirmed switch with passing dual-source verification updates anchor to new IP & country.
  const migratedOk = prepareStaticAnchorMigration(store.config, {
    proxySourceApp: "sparkle",
    residentialNodeName: "New-JP",
    singleProxy: false,
    exitPolicy: { mode: "static" }
  }, { isSetup: true, rebindAnchor: true });
  const okCandidate = store.prepare(migratedOk.patch);
  await applyConfigTransaction(store, okCandidate, {
    async apply() {
      const res = await verifyCandidateExit({
        candidate: okCandidate,
        getProxyCredentials: () => ({ host: "127.0.0.1", port: 17898 }),
        crossVerify: async () => ({ ok: true, consistent: true, ip: "8.8.4.4", country: "JP" }),
        probeExit: async () => ({ ok: false }),
        evaluateExitPolicy,
        forceCross: true,
        isSetup: true
      });
      assert.equal(res.status, "ready");
      assert.equal(res.verified, true);
    },
    async rollback() {}
  });
  const saved = openGuardConfig(file).config;
  assert.equal(saved.residentialNodeName, "New-JP");
  assert.equal(saved.exitPolicy.expectedIp, "8.8.4.4");
  assert.equal(saved.exitPolicy.expectedCountry, "JP");
});
