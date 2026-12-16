import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { openGuardConfig } from "../engine/config-store.mjs";
import { getProxySelectionBlock } from "../engine/proxy-selection.mjs";

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "guard-config-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, "config.json");
  return { dir, file };
}

function writeLegacySnapshot(dir, sourceApp = "sparkle") {
  const coreDir = path.join(dir, "isolated-core");
  fs.mkdirSync(coreDir, { recursive: true });
  fs.writeFileSync(path.join(coreDir, "nodes.json"), JSON.stringify({
    sourceApp,
    residentialNode: { name: "Exit", type: "socks5", server: "192.0.2.20", port: 1080 },
    relayNodes: [{ name: "Relay", type: "ss", server: "192.0.2.21", port: 1081 }]
  }));
}

test("a valid orphan snapshot cannot select an exit or create a missing config", (t) => {
  const { dir, file } = fixture(t);
  writeLegacySnapshot(dir);

  const store = openGuardConfig(file);

  assert.equal(store.status.code, "setup_required");
  assert.equal(fs.existsSync(file), false);
  assert.deepEqual(getProxySelectionBlock(store.config, "", null), {
    open: false,
    code: "exit_not_selected",
    reason: "请先在配置页选择出口节点"
  });
});

test("legacy config round-trips partial updates without losing unknown data or defaults", (t) => {
  const { file } = fixture(t);
  const legacy = {
    useIsolatedCore: false,
    proxySourceApp: "sparkle",
    residentialNodeName: "Exit",
    manualPaused: true,
    strictMode: false,
    bindPhysicalIfaceMode: "off",
    clashMixedPort: "7890",
    chainDomains: [],
    devToolDomains: [],
    directDomains: ["model.example.com"],
    exitPolicy: { mode: "dynamic", expectedCountry: "us" },
    futureField: 42
  };
  const originalBytes = Buffer.from(`${JSON.stringify(legacy)}\n`);
  fs.writeFileSync(file, originalBytes, { mode: 0o600 });

  const store = openGuardConfig(file);
  assert.deepEqual(fs.readFileSync(file), originalBytes);
  assert.equal(store.config.useIsolatedCore, false);
  assert.equal(store.config.manualPaused, true);
  assert.equal(store.config.strictMode, false);
  assert.equal(store.config.residentialNodeName, "Exit");
  assert.equal(store.config.proxySourceApp, "sparkle");
  assert.equal(store.config.bindPhysicalIfaceMode, "off");
  assert.equal(store.config.clashMixedPort, 7890);
  assert.deepEqual(store.config.directDomains, ["model.example.com"]);
  assert.deepEqual(store.config.chainDomains, []);
  assert.deepEqual(store.config.devToolDomains, []);
  assert.equal(store.config.allowDevToolDomains, true);
  assert.equal(store.config.relayUpdateDownloads, true);
  assert.equal(Object.hasOwn(store.config, "futureField"), false);

  const candidate = store.prepare({ exitPolicy: { mode: "static" }, relayUpdateDownloads: false });
  assert.equal(candidate.exitPolicy.expectedCountry, "US");
  assert.equal(candidate.relayUpdateDownloads, false);
  store.commit(candidate);

  const reopened = openGuardConfig(file);
  const reopenedAgain = openGuardConfig(file);
  assert.deepEqual(reopened.config, candidate);
  assert.deepEqual(reopened.config, reopenedAgain.config);
  assert.equal(reopened.config.exitPolicy.mode, "static");
  assert.equal(reopened.config.exitPolicy.expectedCountry, "US");
  assert.equal(reopened.config.allowDevToolDomains, true);
  assert.equal(reopened.config.relayUpdateDownloads, false);
  assert.equal(reopened.config.futureField, undefined);
  const saved = JSON.parse(fs.readFileSync(file, "utf8"));
  assert.equal(saved.schemaVersion, 1);
  assert.equal(saved.futureField, 42);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);

  reopened.commit(reopened.prepare({ residentialNodeName: "", directDomains: [] }));
  const cleared = openGuardConfig(file);
  assert.equal(cleared.config.residentialNodeName, "");
  assert.deepEqual(cleared.config.directDomains, []);
  assert.equal(cleared.status.code, "setup_required");
});

test("only a matching legacy isolated-core snapshot restores a missing exit", async (t) => {
  const cases = [
    {
      name: "matching source",
      config: { useIsolatedCore: true, proxySourceApp: "sparkle" },
      expected: "Exit"
    },
    {
      name: "explicit empty exit",
      config: { useIsolatedCore: true, proxySourceApp: "sparkle", residentialNodeName: "" },
      expected: ""
    },
    {
      name: "wrong source",
      config: { useIsolatedCore: true, proxySourceApp: "clash-verge" },
      expected: ""
    },
    {
      name: "schema version one",
      config: { schemaVersion: 1, useIsolatedCore: true, proxySourceApp: "sparkle" },
      expected: ""
    },
    {
      name: "Clash compatibility mode",
      config: { useIsolatedCore: false, proxySourceApp: "sparkle" },
      expected: ""
    }
  ];

  for (const scenario of cases) {
    await t.test(`legacy snapshot migration: ${scenario.name}`, (subtest) => {
      const { dir, file } = fixture(subtest);
      writeLegacySnapshot(dir);
      const bytes = Buffer.from(`${JSON.stringify(scenario.config)}\n`);
      fs.writeFileSync(file, bytes, { mode: 0o600 });

      const store = openGuardConfig(file);

      assert.equal(store.config.residentialNodeName, scenario.expected);
      assert.deepEqual(fs.readFileSync(file), bytes);
    });
  }
});

const invalidFiles = [
  {
    name: "malformed JSON",
    code: "config_invalid",
    create: (_dir, file) => fs.writeFileSync(file, '{"manualPaused":'),
    assertPreserved: (_dir, file, before) => assert.deepEqual(fs.readFileSync(file), before)
  },
  {
    name: "invalid UTF-8 inside a JSON string",
    code: "config_invalid",
    create: (_dir, file) => fs.writeFileSync(file, Buffer.concat([
      Buffer.from('{"claudeWorkDir":"'),
      Buffer.from([0xff]),
      Buffer.from('"}')
    ])),
    assertPreserved: (_dir, file, before) => assert.deepEqual(fs.readFileSync(file), before)
  },
  {
    name: "invalid boolean",
    code: "config_invalid",
    create: (_dir, file) => fs.writeFileSync(file, '{"manualPaused":"yes"}'),
    assertPreserved: (_dir, file, before) => assert.deepEqual(fs.readFileSync(file), before)
  },
  {
    name: "unsupported schema version",
    code: "config_version_unsupported",
    create: (_dir, file) => fs.writeFileSync(file, '{"schemaVersion":99}'),
    assertPreserved: (_dir, file, before) => assert.deepEqual(fs.readFileSync(file), before)
  },
  {
    name: "invalid disk port",
    code: "config_invalid",
    create: (_dir, file) => fs.writeFileSync(file, '{"clashMixedPort":"not-a-port"}'),
    assertPreserved: (_dir, file, before) => assert.deepEqual(fs.readFileSync(file), before)
  },
  {
    name: "directory",
    code: "config_unreadable",
    create: (_dir, file) => fs.mkdirSync(file),
    assertPreserved: (_dir, file) => assert.equal(fs.lstatSync(file).isDirectory(), true)
  },
  {
    name: "dangling symbolic link",
    code: "config_unreadable",
    create: (dir, file) => fs.symlinkSync(path.join(dir, "missing.json"), file),
    assertPreserved: (_dir, file) => assert.equal(fs.readlinkSync(file), path.join(path.dirname(file), "missing.json"))
  }
];

for (const scenario of invalidFiles) {
  test(`invalid config is blocked and preserved: ${scenario.name}`, (t) => {
    const { dir, file } = fixture(t);
    scenario.create(dir, file);
    const before = fs.lstatSync(file).isFile() ? fs.readFileSync(file) : null;

    const store = openGuardConfig(file);

    assert.equal(store.status.code, scenario.code);
    assert.throws(() => store.prepare({}), (error) => error.code === scenario.code);
    assert.throws(() => store.commit({}), (error) => error.code === scenario.code);
    scenario.assertPreserved(dir, file, before);
  });
}

test("an external edit blocks commit and leaves the external bytes intact", (t) => {
  const { file } = fixture(t);
  fs.writeFileSync(file, '{"schemaVersion":1,"residentialNodeName":"Exit"}', { mode: 0o600 });
  const store = openGuardConfig(file);
  const candidate = store.prepare({ manualPaused: true });
  const externalBytes = Buffer.from('{"schemaVersion":1,"residentialNodeName":"Outside"}');
  fs.writeFileSync(file, externalBytes);

  assert.throws(() => store.commit(candidate), (error) => error.code === "config_changed");
  assert.equal(store.status.code, "config_changed");
  assert.deepEqual(fs.readFileSync(file), externalBytes);
});

test("invalid patches and candidate array mutation leave active config unchanged", (t) => {
  const { file } = fixture(t);
  fs.writeFileSync(file, '{"schemaVersion":1,"residentialNodeName":"Exit"}', { mode: 0o600 });
  const store = openGuardConfig(file);
  const originalConfig = structuredClone(store.config);
  const originalBytes = fs.readFileSync(file);

  assert.throws(() => store.prepare({ proxySourceApp: "unsupported-source" }));
  assert.throws(() => store.prepare({ directDomains: ["anthropic.com"] }));
  const candidate = store.prepare({});
  candidate.chainDomains.push("mutation.example.com");

  assert.deepEqual(store.config, originalConfig);
  assert.deepEqual(fs.readFileSync(file), originalBytes);
});
