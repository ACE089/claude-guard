import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { openGuardConfig } from "../engine/config-store.mjs";
import { applyConfigTransaction, createConfigQueue } from "../engine/config-transaction.mjs";
import { IsolatedMihomoManager } from "../engine/isolated-core.mjs";

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "guard-config-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, "config.json");
  return { dir, file };
}

function writeInitialConfig(file) {
  const bytes = Buffer.from('{"schemaVersion":1,"residentialNodeName":"Initial Exit","manualPaused":false}\n');
  fs.writeFileSync(file, bytes, { mode: 0o600 });
  return bytes;
}

test("configuration commits only after runtime apply succeeds", async (t) => {
  const { file } = fixture(t);
  const store = openGuardConfig(file);
  const candidate = store.prepare({ residentialNodeName: "Exit" });
  const events = [];
  let releaseApply;
  const applyGate = new Promise((resolve) => { releaseApply = resolve; });

  const transaction = applyConfigTransaction(store, candidate, {
    async apply() {
      events.push("apply:start");
      await applyGate;
      events.push("apply:done");
    },
    async rollback() {
      events.push("rollback");
    }
  });

  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(events, ["apply:start"]);
  assert.equal(fs.existsSync(file), false);
  assert.equal(store.config.residentialNodeName, "");

  releaseApply();
  await transaction;

  assert.deepEqual(events, ["apply:start", "apply:done"]);
  assert.equal(store.config.residentialNodeName, "Exit");
  assert.equal(JSON.parse(fs.readFileSync(file, "utf8")).residentialNodeName, "Exit");
});

test("runtime apply failure rolls back and preserves in-memory and on-disk config", async (t) => {
  const { file } = fixture(t);
  const originalBytes = writeInitialConfig(file);
  const store = openGuardConfig(file);
  const originalConfig = structuredClone(store.config);
  let rollbackCount = 0;

  await assert.rejects(
    applyConfigTransaction(store, store.prepare({ manualPaused: true }), {
      async apply() { throw new Error("runtime rejected"); },
      async rollback() { rollbackCount++; }
    }),
    { code: "config_apply_failed" }
  );

  assert.equal(rollbackCount, 1);
  assert.deepEqual(store.config, originalConfig);
  assert.deepEqual(fs.readFileSync(file), originalBytes);
});

test("disk write failure rolls runtime back and preserves config bytes", async (t) => {
  const { file } = fixture(t);
  const originalBytes = writeInitialConfig(file);
  const store = openGuardConfig(file, { write() { throw new Error("disk full"); } });
  const originalConfig = structuredClone(store.config);
  let runtimeValue = "old";

  await assert.rejects(
    applyConfigTransaction(store, store.prepare({ manualPaused: true }), {
      async apply() { runtimeValue = "new"; },
      async rollback() { runtimeValue = "old"; }
    }),
    { code: "config_write_failed" }
  );

  assert.equal(runtimeValue, "old");
  assert.deepEqual(store.config, originalConfig);
  assert.deepEqual(fs.readFileSync(file), originalBytes);
});

test("rollback failure is surfaced as a 503 and keeps saved config untouched", async (t) => {
  const { file } = fixture(t);
  const originalBytes = writeInitialConfig(file);
  const store = openGuardConfig(file);
  const originalConfig = structuredClone(store.config);

  await assert.rejects(
    applyConfigTransaction(store, store.prepare({ manualPaused: true }), {
      async apply() { throw new Error("runtime rejected"); },
      async rollback() { throw new Error("rollback rejected"); }
    }),
    { code: "config_rollback_failed", status: 503 }
  );

  assert.deepEqual(store.config, originalConfig);
  assert.deepEqual(fs.readFileSync(file), originalBytes);
});

test("config queue serializes operations and recovers after a rejected operation", async () => {
  const queue = createConfigQueue();
  const events = [];
  let releaseFirst;
  const firstGate = new Promise((resolve) => { releaseFirst = resolve; });
  const first = queue(async () => {
    events.push("first:start");
    await firstGate;
    events.push("first:end");
    throw new Error("first failed");
  });
  const second = queue(async () => {
    events.push("second");
    return "second result";
  });

  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(events, ["first:start"]);
  releaseFirst();
  await assert.rejects(first, /first failed/);
  assert.equal(await second, "second result");
  assert.deepEqual(events, ["first:start", "first:end", "second"]);
});

test("isolated snapshot rollback restores fixture bytes and status without a child process", async (t) => {
  const { dir } = fixture(t);
  const coreDir = path.join(dir, "isolated-core");
  fs.mkdirSync(coreDir, { recursive: true });

  const manager = new IsolatedMihomoManager({
    stateDir: dir,
    residentialNodeName: "Exit",
    proxySourceApp: "sparkle",
    bindPhysicalIfaceMode: "off"
  });
  manager._spawnWithSnapshot = () => {
    throw new Error("restoreConfigChange must not spawn a core for this fixture");
  };
  const originalSnapshot = {
    sourceApp: "sparkle",
    importedAt: "before",
    residentialNode: { name: "Exit", type: "socks5", server: "192.0.2.20", port: 1080 },
    relayNodes: [{ name: "Relay", type: "ss", server: "192.0.2.21", port: 1081 }]
  };
  manager.saveSnapshot(originalSnapshot);
  const previous = manager.captureConfigChange();

  manager.updateOptions({ residentialNodeName: "Next" });
  manager.saveSnapshot({
    ...originalSnapshot,
    importedAt: "after",
    residentialNode: { ...originalSnapshot.residentialNode, name: "Next" }
  });

  await manager.restoreConfigChange(previous, {
    residentialNodeName: "Exit",
    proxySourceApp: "sparkle",
    bindPhysicalIfaceMode: "off"
  });

  assert.deepEqual(fs.readFileSync(manager.snapshotPath), previous.bytes);
  assert.deepEqual(manager.loadSnapshot(), originalSnapshot);
  assert.equal(manager.getSelectedExitName(), "Exit");
  assert.deepEqual(manager.status, previous.status);
  assert.equal(manager.child, null);
});
