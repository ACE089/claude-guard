import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { openGuardConfig } from "../engine/config-store.mjs";
import { changeDomain } from "../engine/guard-settings.mjs";
import {
  browserPolicyChange, editShellBlock, HostSettingsError, MANAGED_WEBRTC_VALUE, SHELL_MARKER_END, SHELL_MARKER_START,
  writeHostFile
} from "../engine/host-settings.mjs";
import {
  diagnosticSummary, publicClashMeta, publicEvent, publicExitCheck, publicIsolatedCore, publicKernelStatus,
  publicResult, publicSystemHealth, redactText
} from "../engine/public-state.mjs";
import * as systemProbes from "../engine/system-probes.mjs";
import { fileURLToPath } from "node:url";

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "guard-config-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return { dir, file: path.join(dir, "config.json") };
}

const BLOCK = `${SHELL_MARKER_START}\nclaudeg() { :; }\n${SHELL_MARKER_END}\n`;
const NEXT_BLOCK = `${SHELL_MARKER_START}\nclaudeg() { echo next; }\n${SHELL_MARKER_END}\n`;

test("host connection watchdog is off by default and honors an explicit saved opt-in", (t) => {
  const { file } = fixture(t);
  assert.equal(openGuardConfig(file).config.autoKillBypass, false);

  fs.writeFileSync(file, JSON.stringify({ schemaVersion: 1, useIsolatedCore: true }));
  assert.equal(openGuardConfig(file).config.autoKillBypass, false);

  fs.writeFileSync(file, JSON.stringify({ schemaVersion: 1, autoKillBypass: true }));
  assert.equal(openGuardConfig(file).config.autoKillBypass, true);

  fs.writeFileSync(file, JSON.stringify({ schemaVersion: 1, autoKillBypass: false }));
  assert.equal(openGuardConfig(file).config.autoKillBypass, false);
});

test("whitelist domains are normalized, validated and changed independently", (t) => {
  assert.deepEqual(changeDomain(["a.example"], { domain: " API.Example.COM. " }), ["a.example", "api.example.com"]);
  assert.deepEqual(changeDomain(["a.example"], { domain: "A.example" }), ["a.example"]);
  assert.deepEqual(changeDomain(["a.example", "b.example"], { domain: "b.example.", remove: true }), ["a.example"]);
  assert.deepEqual(changeDomain(["a.example"], { domain: "missing.example", remove: true }), ["a.example"]);
  for (const bad of ["https://x.example", "x.example/path", "user@x.example", "a b.example", "-bad.example", "localhost", "例子.测试", "", 42, null]) {
    assert.throws(() => changeDomain([], { domain: bad }), { code: "invalid_config_patch" }, String(bad));
  }

  const { file } = fixture(t);
  fs.writeFileSync(file, JSON.stringify({ schemaVersion: 1, directDomains: ["model.example.com"] }));
  const store = openGuardConfig(file);
  const before = structuredClone(store.config);
  store.commit(store.prepare({ chainDomains: changeDomain(store.config.chainDomains, { domain: "new.example.com" }) }));
  const after = openGuardConfig(file).config;
  assert.equal(after.chainDomains.includes("new.example.com"), true);
  assert.deepEqual(after.devToolDomains, before.devToolDomains);
  assert.deepEqual(after.directDomains, ["model.example.com"]);
  store.commit(store.prepare({ chainDomains: changeDomain(store.config.chainDomains, { domain: "new.example.com", remove: true }) }));
  assert.deepEqual(openGuardConfig(file).config.chainDomains, before.chainDomains);
});

test("public Clash metadata exposes booleans and whitelisted flags only", () => {
  const meta = publicClashMeta({
    clashYamlExists: 1, scriptJsExists: true, tunEnabled: "yes", scriptPendingApply: true, mixedPort: 7890,
    secret: "fixture-secret-value", configPath: "/Users/someone/clash.yaml", residentialServerMasked: "203.0.113.9",
    clashAppliedAt: "2026-01-01T00:00:00.000Z", scriptUpdatedAt: 5,
    guardFlags: {
      enableClaudeGuard: true, blockWebRtcUdp: "true", blockClaudeQuic: false,
      forceClaudeDesktopChain: true, prependDirectProcess: true,
      nested: { secret: "fixture-secret-value" }, token: "fixture-secret-value"
    }
  });
  assert.deepEqual(Object.keys(meta).sort(), [
    "clashAppliedAt", "clashYamlExists", "guardFlags", "mixedPort", "residentialServerMasked", "scriptJsExists",
    "scriptPendingApply", "scriptUpdatedAt", "tunEnabled"
  ]);
  assert.equal(meta.clashYamlExists, false);
  assert.equal(meta.tunEnabled, false);
  assert.equal(meta.scriptUpdatedAt, null);
  assert.deepEqual(meta.guardFlags, {
    enableClaudeGuard: true, blockWebRtcUdp: false, blockClaudeQuic: false,
    forceClaudeDesktopChain: true, prependDirectProcess: true
  });
  assert.equal(meta.residentialServerMasked, "203.0.*.*");
  assert.equal(JSON.stringify(meta).includes("fixture-secret-value"), false);
});

test("text redaction removes paths, credentials, identifiers, addresses and node names", () => {
  const input = [
    "open /Users/alice/work/app and /home/bob/x",
    "Authorization: Bearer abc.DEF-123",
    "password=hunter2 token: 'quoted value'",
    "https://user:pass@host.example/path?key=1&other=2",
    "id 123e4567-e89b-12d3-a456-426614174000",
    "ip 203.0.113.77 v6 2001:db8::1 time 12:34:56",
    "exit My-Secret-Exit via My-Secret-Exit-2"
  ].join("\n");
  const out = redactText(input, { names: ["My-Secret-Exit", "My-Secret-Exit-2", "  "] });
  for (const leaked of [
    "alice", "bob", "abc.DEF-123", "hunter2", "quoted value", "user:pass", "key=1", "123e4567",
    "203.0.113.77", "2001:db8", "My-Secret-Exit"
  ]) {
    assert.equal(out.includes(leaked), false, leaked);
  }
  assert.ok(out.includes("12:34:56"));
  assert.ok(out.includes("~/work/app"));
  assert.equal(redactText("203.0.113.77", { maskIp: false }), "203.0.113.77");
  assert.equal(redactText(undefined), "");
});

test("events keep only allowlisted sanitized strings, including legacy launch records", () => {
  const legacy = {
    id: "1", timestamp: "2026-01-01T00:00:00.000Z", action: "allowed", category: "claude-tcp", source: "guard-launcher",
    clientId: "claude-helm", client: "Claude Helm", protocol: "stream-json",
    target: "/Users/alice/secret-project", attemptedRoute: "127.0.0.1:17899", actualRoute: "独立核心 → My-Exit",
    rule: "Launcher:ClaudeHelm",
    reason: "已启动（目录：/Users/alice/secret-project，恢复会话 abc-session）。出口 203.0.113.9。",
    workDir: "/Users/alice/secret-project", resume: "abc-session", hostOnly: "203.0.113.9", extra: { token: "x" }
  };
  const out = publicEvent(legacy, ["My-Exit"]);
  assert.deepEqual(Object.keys(out).sort(), [
    "action", "actualRoute", "attemptedRoute", "category", "client", "clientId", "id", "protocol", "reason", "rule",
    "source", "target", "timestamp"
  ]);
  const text = JSON.stringify(out);
  for (const leaked of ["alice", "secret-project", "abc-session", "203.0.113.9", "My-Exit"]) {
    assert.equal(text.includes(leaked), false, leaked);
  }
  assert.equal(publicEvent({ ...legacy, rule: "Watchdog", hostOnly: "Api.Example.com" }).hostOnly, "api.example.com");
  const short = publicEvent({ ...legacy, id: "a-1", timestamp: "a", action: "allowed", category: "pass", client: "a client", reason: "node a failed" }, ["a"]);
  assert.equal(short.id, "a-1");
  assert.equal(short.timestamp, "a");
  assert.equal(short.action, "allowed");
  assert.equal(short.category, "pass");
  assert.equal(short.client, "[节点] client");
  assert.equal(short.reason, "node [节点] failed");
  assert.equal(publicEvent(null), null);
  assert.equal(publicEvent([]), null);
  assert.deepEqual(publicEvent({ action: 5, reason: { nested: true } }), {});
});

test("nested audit and diagnostic results are redacted and drop secret-bearing keys", () => {
  const out = publicResult({
    checks: [{ detail: "core at 203.0.113.5 for /Users/alice/x", token: "secret", nested: { password: "p", ok: true } }],
    count: 3
  }, ["Exit-Name"]);
  assert.equal(JSON.stringify(out).includes("alice"), false);
  assert.equal(JSON.stringify(out).includes("203.0.113.5"), false);
  assert.equal(Object.hasOwn(out.checks[0], "token"), false);
  assert.equal(Object.hasOwn(out.checks[0].nested, "password"), false);
  assert.equal(out.checks[0].nested.ok, true);
  assert.equal(out.count, 3);

  const named = publicResult({ checks: [{ id: "a", status: "pass", tier: "a", detail: "exit a ok" }] }, ["a"]);
  assert.deepEqual(named.checks[0], { id: "a", status: "pass", tier: "a", detail: "exit [节点] ok" });
});

test("diagnostic summary contains status codes and booleans only", () => {
  const summary = diagnosticSummary({
    version: "2.1.0",
    gate: { open: false, code: "core_offline", reason: "core at 203.0.113.5 failed" },
    configStatus: { code: "ready", reason: "/Users/alice/config.json" },
    isolatedCore: { online: true, chainHealthy: true, relayHealthy: "yes", error: "secret" },
    exitLease: { verdict: { state: "unknown", reason: "free text" } }
  });
  assert.deepEqual(summary, {
    version: "2.1.0",
    gate: { code: "core_offline", open: false },
    configStatus: { code: "ready" },
    core: { online: true, chainHealthy: true, relayHealthy: false },
    lease: { verdict: "unknown" }
  });
  assert.deepEqual(diagnosticSummary({ version: "../../x", gate: { code: "Bad Code!" } }).gate, { code: "unknown", open: false });
  assert.equal(diagnosticSummary(null).version, "unknown");
});

test("shell alias block installs, repeats, updates and restores byte-for-byte", () => {
  for (const original of ["", "export A=1\n", "export A=1"]) {
    const first = editShellBlock(original, null, BLOCK);
    assert.equal(first.content.startsWith(original), true);
    assert.equal(first.content.endsWith(BLOCK), true);
    assert.equal(first.installed, first.content.slice(original.length));

    const repeat = editShellBlock(first.content, first.installed, BLOCK);
    assert.equal(repeat.content, first.content);
    assert.equal(repeat.installed, first.installed);

    const updated = editShellBlock(first.content, first.installed, NEXT_BLOCK);
    assert.equal(updated.content, original + first.installed.slice(0, first.installed.indexOf(SHELL_MARKER_START)) + NEXT_BLOCK);

    const restored = editShellBlock(updated.content, updated.installed, null);
    assert.equal(restored.content, original);
    assert.equal(restored.installed, null);
  }
  assert.deepEqual(editShellBlock("export A=1\n", null, null), { content: "export A=1\n", installed: null });
});

test("shell alias edits refuse unmanaged, drifted and duplicated blocks", () => {
  const unmanaged = `export A=1\n${BLOCK}`;
  assert.throws(() => editShellBlock(unmanaged, null, NEXT_BLOCK), (error) => error.code === "unmanaged_block" && /手动删除/.test(error.message));
  assert.throws(() => editShellBlock(unmanaged, null, null), { code: "unmanaged_block" });

  const installed = editShellBlock("export A=1\n", null, BLOCK);
  const drifted = installed.content.replace("claudeg() { :; }", "claudeg() { :; } # mine");
  assert.throws(() => editShellBlock(drifted, installed.installed, null), { code: "block_drifted" });
  assert.throws(() => editShellBlock(drifted, installed.installed, NEXT_BLOCK), { code: "block_drifted" });

  const duplicated = installed.content + BLOCK;
  assert.throws(() => editShellBlock(duplicated, installed.installed, null), { code: "duplicate_markers" });
  assert.throws(() => editShellBlock(installed.content.replace(SHELL_MARKER_END, ""), installed.installed, null), { code: "duplicate_markers" });
});

test("host files keep their mode and symbolic links are refused", (t) => {
  const { dir } = fixture(t);
  const file = path.join(dir, ".zshrc");
  fs.writeFileSync(file, "export A=1\n", { mode: 0o640 });
  fs.chmodSync(file, 0o640);
  writeHostFile(file, "export A=2\n");
  assert.equal(fs.readFileSync(file, "utf8"), "export A=2\n");
  assert.equal(fs.statSync(file).mode & 0o777, 0o640);

  const link = path.join(dir, ".zshrc-link");
  fs.symlinkSync(file, link);
  assert.throws(() => writeHostFile(link, "x"), (error) => error instanceof HostSettingsError && error.code === "symlink");
  assert.equal(fs.readFileSync(file, "utf8"), "export A=2\n");

  const created = path.join(dir, "new");
  writeHostFile(created, "x");
  assert.equal(fs.statSync(created).mode & 0o777, 0o600);
});

test("browser policy restores the previous custom value and refuses unowned or drifted settings", () => {
  const custom = browserPolicyChange("force_proxy", null, true);
  assert.deepEqual(custom, {
    action: "write", value: MANAGED_WEBRTC_VALUE, record: { previous: "force_proxy", managed: MANAGED_WEBRTC_VALUE }
  });
  const restore = browserPolicyChange(MANAGED_WEBRTC_VALUE, custom.record, false);
  assert.deepEqual(restore, { action: "write", value: "force_proxy", record: null });

  const literal = browserPolicyChange("default", null, true);
  assert.equal(literal.record.previous, "default");
  assert.deepEqual(browserPolicyChange(MANAGED_WEBRTC_VALUE, literal.record, false), { action: "write", value: "default", record: null });

  const fresh = browserPolicyChange(null, null, true);
  assert.equal(fresh.record.previous, null);
  assert.deepEqual(browserPolicyChange(MANAGED_WEBRTC_VALUE, fresh.record, false), { action: "delete", value: null, record: null });

  assert.throws(() => browserPolicyChange("their_value", fresh.record, false), { code: "drifted" });
  assert.throws(() => browserPolicyChange("their_value", fresh.record, true), { code: "drifted" });
  assert.throws(() => browserPolicyChange(MANAGED_WEBRTC_VALUE, null, false), { code: "unowned" });
  assert.throws(() => browserPolicyChange("force_proxy", null, false), { code: "unowned" });
  assert.deepEqual(browserPolicyChange(MANAGED_WEBRTC_VALUE, null, true), { action: "noop", value: null, record: null });
  assert.deepEqual(browserPolicyChange(MANAGED_WEBRTC_VALUE, fresh.record, true), { action: "noop", value: null, record: fresh.record });
  assert.throws(() => browserPolicyChange(null, null, "yes"), { code: "invalid_request" });
  for (const bad of [{ managed: "other", previous: null }, { managed: MANAGED_WEBRTC_VALUE, previous: 5 }, { managed: MANAGED_WEBRTC_VALUE }, []]) {
    assert.throws(() => browserPolicyChange(MANAGED_WEBRTC_VALUE, bad, false), { code: "invalid_record" });
  }
});

test("public system health, core and exit check omit identity PII and redact paths under both mask settings", () => {
  const rawHealth = {
    tun: { active: true, ip: "203.0.113.8", publicRoute: "203.0.113.1", reason: "via 203.0.113.8" },
    udpLeaks: { active: false },
    desktop: {
      installed: true,
      appPath: "/Users/alice/Applications/Claude.app",
      running: false,
      hasSafeStorage: true,
      supportDir: "/Users/alice/Library/Application Support/Claude",
      exists: true,
      sizeBytes: 123,
      lastActiveAt: "2026-01-01T00:00:00.000Z",
      signedIn: "likely",
      checkedAt: "2026-01-01T00:00:00.000Z"
    },
    identity: {
      exists: true,
      path: "/Users/alice/.claude.json",
      userID: "0123456789abcdef0123456789abcdef",
      machineID: "fedcba9876543210fedcba9876543210",
      email: "alice@example.com"
    },
    kernel: {
      ready: true,
      source: "bundled",
      path: "/Users/alice/Library/Application Support/ClaudeGuard/kernel/mihomo",
      version: "v1.19.33",
      pinnedVersion: "v1.19.33",
      downloading: false,
      progressPct: 100,
      error: null
    }
  };

  for (const maskIp of [true, false]) {
    const health = publicSystemHealth(rawHealth, { maskIp });
    assert.equal(Object.hasOwn(health, "identity"), false);
    const json = JSON.stringify(health);
    for (const secret of ["alice", "alice@example.com", "0123456789abcdef", "fedcba9876543210", ".claude.json"]) {
      assert.equal(json.includes(secret), false, `${secret} leaked when maskIp=${maskIp}`);
    }
    assert.equal(health.desktop.appPath, "~/Applications/Claude.app");
    assert.equal(health.desktop.supportDir, "~/Library/Application Support/Claude");
    assert.equal(health.kernel.path, "~/Library/Application Support/ClaudeGuard/kernel/mihomo");
    assert.equal(health.tun.ip, maskIp ? "203.0.*.*" : "203.0.113.8");
  }

  const rawCore = {
    enabled: true, online: true, version: "v1.19.33", pid: 42, port: 17898,
    binaryPath: "/Users/alice/Library/Application Support/ClaudeGuard/kernel/mihomo",
    physicalIp: "198.51.100.22", error: "failed for /Users/alice/x at 198.51.100.22",
    proxyPass: "super-secret"
  };
  const maskedCore = publicIsolatedCore(rawCore, { maskIp: true });
  assert.equal(maskedCore.binaryPath, "~/Library/Application Support/ClaudeGuard/kernel/mihomo");
  assert.equal(maskedCore.physicalIp, "198.51.*.*");
  assert.equal(Object.hasOwn(maskedCore, "proxyPass"), false);
  assert.equal(JSON.stringify(maskedCore).includes("alice"), false);
  assert.equal(JSON.stringify(maskedCore).includes("super-secret"), false);
  assert.equal(publicIsolatedCore(rawCore, { maskIp: false }).physicalIp, "198.51.100.22");

  const rawCheck = {
    ok: true, status: "ready", verified: true,
    obs: { ok: true, ip: "203.0.113.99", country: "US", source: "dual", primary: { ok: true, ip: "203.0.113.99" }, token: "leak" },
    verdict: { state: "passed", reason: "exit 203.0.113.99 passed" }
  };
  const maskedCheck = publicExitCheck(rawCheck, { maskIp: true });
  assert.equal(maskedCheck.obs.ip, "203.0.*.*");
  assert.equal(maskedCheck.obs.primary.ip, "203.0.*.*");
  assert.equal(Object.hasOwn(maskedCheck.obs, "token"), false);
  assert.equal(maskedCheck.verdict.reason.includes("203.0.113.99"), false);
  assert.equal(publicExitCheck(rawCheck, { maskIp: false }).obs.ip, "203.0.113.99");
  assert.equal(publicKernelStatus(rawHealth.kernel).path, "~/Library/Application Support/ClaudeGuard/kernel/mihomo");
});

test("device identity probing and rotation are removed from the public edition", () => {
  assert.equal(Object.hasOwn(systemProbes, "probeDeviceIdentity"), false);
  assert.equal(Object.hasOwn(systemProbes, "rotateDeviceIdentity"), false);
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
  assert.equal(fs.readFileSync(path.join(root, "engine/guard-engine.mjs"), "utf8").includes("/api/identity/rotate"), false);
  assert.equal(fs.readFileSync(path.join(root, "engine/security-probes.mjs"), "utf8").includes("boundary-device-identity"), false);
  assert.equal(fs.readFileSync(path.join(root, "ui/index.html"), "utf8").includes("btnRotateIdentity"), false);
  assert.equal(fs.readFileSync(path.join(root, "ui/app.js"), "utf8").includes("btnRotateIdentity"), false);
});
