import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  findApp, findClaudeCli, localeLanguages, loginConfigLine, resolveLocale, resolvePorts, systemTimeZone
} from "../engine/runtime-paths.mjs";
import {
  findBestMihomoBinary, getAssetName, installKernelCandidate, PINNED_VERSION, verifyKernelArchive
} from "../engine/mihomo-kernel.mjs";

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "guard-config-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("ports default, accept custom decimal values and reject conflicts before anything starts", () => {
  assert.deepEqual(resolvePorts({}), { ui: 17900, proxy: 17899, core: 17898 });
  assert.deepEqual(
    resolvePorts({ CLAUDE_GUARD_UI_PORT: "28000", CLAUDE_GUARD_PROXY_PORT: "28001", CLAUDE_GUARD_CORE_PORT: "28002" }),
    { ui: 28000, proxy: 28001, core: 28002 }
  );
  assert.deepEqual(resolvePorts({ CLAUDE_GUARD_UI_PORT: "65535" }).ui, 65535);
  for (const bad of ["", "0", "65536", "-1", "17900.5", "0x10", " 80", "abc", "99999999"]) {
    assert.throws(() => resolvePorts({ CLAUDE_GUARD_PROXY_PORT: bad }), /CLAUDE_GUARD_PROXY_PORT/, JSON.stringify(bad));
  }
  assert.throws(() => resolvePorts({ CLAUDE_GUARD_UI_PORT: "17899" }), /不能相同/);
  assert.throws(() => resolvePorts({ CLAUDE_GUARD_CORE_PORT: "17900" }), /不能相同/);
});

test("apps are found in the custom directory, then ~/Applications, then /Applications, including paths with spaces", (t) => {
  const root = fixture(t);
  const home = path.join(root, "home dir");
  const custom = path.join(root, "custom apps");
  fs.mkdirSync(path.join(custom, "Google Chrome.app"), { recursive: true });
  fs.mkdirSync(path.join(home, "Applications", "Google Chrome.app"), { recursive: true });
  fs.mkdirSync(path.join(home, "Applications", "Claude.app"), { recursive: true });

  const env = { CLAUDE_GUARD_APPS_DIR: custom };
  assert.equal(findApp("Google Chrome", env, home), path.join(custom, "Google Chrome.app"));
  assert.equal(findApp("Claude", env, home), path.join(home, "Applications", "Claude.app"));
  assert.equal(findApp("Google Chrome", {}, home), path.join(home, "Applications", "Google Chrome.app"));
  assert.equal(findApp("Missing App", { CLAUDE_GUARD_APPS_DIR: "relative/dir" }, home, () => false), null);
});

test("Claude CLI lookup honors the explicit variable, PATH and fallbacks", (t) => {
  const root = fixture(t);
  const home = path.join(root, "home with space");
  const bin = path.join(root, "my bin");
  fs.mkdirSync(bin, { recursive: true });
  const claude = path.join(bin, "claude");
  fs.writeFileSync(claude, "#!/bin/sh\n", { mode: 0o755 });
  const fallbackDir = path.join(home, ".local/bin");
  fs.mkdirSync(fallbackDir, { recursive: true });
  const fallback = path.join(fallbackDir, "claude");
  fs.writeFileSync(fallback, "#!/bin/sh\n", { mode: 0o755 });

  assert.equal(findClaudeCli({ PATH: bin }, home), claude);
  assert.equal(findClaudeCli({ PATH: "relative:/nonexistent" }, home), fallback);
  assert.equal(findClaudeCli({ CLAUDE_GUARD_CLAUDE_BIN: claude, PATH: "" }, home), claude);
  assert.equal(findClaudeCli({ CLAUDE_GUARD_CLAUDE_BIN: "claude", PATH: bin }, home), null);
  assert.equal(findClaudeCli({ CLAUDE_GUARD_CLAUDE_BIN: path.join(bin, "nope"), PATH: bin }, home), null);
});

test("locale and time zone follow the inherited environment or the system", () => {
  assert.equal(resolveLocale({ LANG: "zh_CN.UTF-8" }), "zh_CN.UTF-8");
  assert.equal(resolveLocale({ LANG: "fr_FR.UTF-8" }), "fr_FR.UTF-8");
  for (const bad of ["C", "en_US", "en_US.UTF-8; rm -rf /", "../../x.UTF-8", undefined]) {
    assert.match(resolveLocale({ LANG: bad }), /^[A-Za-z]{2,3}(_[A-Z]{2})?\.UTF-8$/);
  }
  assert.deepEqual(localeLanguages("zh_CN.UTF-8"), { tag: "zh-CN", accept: "zh-CN,zh" });
  assert.deepEqual(localeLanguages("de.UTF-8"), { tag: "de", accept: "de" });
  assert.ok(systemTimeZone().length > 0);
});

test("kernel archives must match the pinned SHA-256 for exact asset names", () => {
  const bytes = Buffer.from("fixture archive");
  const digest = createHash("sha256").update(bytes).digest("hex");
  const table = { "mihomo-darwin-arm64-v1.19.33.gz": digest };
  assert.equal(verifyKernelArchive(bytes, "mihomo-darwin-arm64-v1.19.33.gz", table), true);
  assert.throws(() => verifyKernelArchive(Buffer.from("tampered"), "mihomo-darwin-arm64-v1.19.33.gz", table), /校验失败/);
  assert.throws(() => verifyKernelArchive(bytes, "mihomo-darwin-amd64-v1.19.33.gz", table), /没有/);
  assert.throws(() => verifyKernelArchive(bytes, "mihomo-linux-amd64-v1.19.33.gz"), /没有/);
  assert.throws(() => verifyKernelArchive(bytes, "mihomo-darwin-arm64-v1.19.33.gz"), /校验失败/);
});

test("only supported macOS architectures resolve to a pinned asset", () => {
  assert.equal(getAssetName("darwin", "arm64"), `mihomo-darwin-arm64-${PINNED_VERSION}.gz`);
  assert.equal(getAssetName("darwin", "x64"), `mihomo-darwin-amd64-${PINNED_VERSION}.gz`);
  for (const [platform, arch] of [["linux", "x64"], ["darwin", "ia32"], ["win32", "arm64"]]) {
    assert.throws(() => getAssetName(platform, arch), /不支持/);
  }
});

test("kernel installation rejects bad candidates without touching the existing kernel", async (t) => {
  const dir = fixture(t);
  const dest = path.join(dir, "mihomo");
  fs.writeFileSync(dest, "old kernel", { mode: 0o755 });
  const good = { ok: true, version: `Mihomo Meta ${PINNED_VERSION} darwin arm64`, error: null };
  const parts = () => fs.readdirSync(dir).filter((name) => name.endsWith(".part"));

  await assert.rejects(installKernelCandidate(dest, Buffer.from("new"), async () => ({ ok: false, error: "boom" })), /校验失败/);
  await assert.rejects(installKernelCandidate(dest, Buffer.from("new"), async () => ({ ok: true, version: "v1.19.32" })), /不一致/);
  await assert.rejects(installKernelCandidate(dest, Buffer.from("new"), async () => ({ ok: true, version: "v1.19.330" })), /不一致/);
  await assert.rejects(installKernelCandidate(dest, Buffer.from("new"), async () => ({ ok: true, version: `${PINNED_VERSION}-beta` })), /不一致/);
  await assert.rejects(installKernelCandidate(dest, Buffer.from("new"), async () => { throw new Error("probe crashed"); }), /probe crashed/);
  assert.equal(fs.readFileSync(dest, "utf8"), "old kernel");
  assert.deepEqual(parts(), []);

  let seenPart = "";
  const probed = await installKernelCandidate(dest, Buffer.from("new kernel"), async (candidate) => {
    seenPart = candidate;
    assert.notEqual(candidate, dest);
    assert.equal(fs.statSync(candidate).mode & 0o777, 0o700);
    return good;
  });
  assert.equal(probed.version, good.version);
  assert.equal(fs.readFileSync(dest, "utf8"), "new kernel");
  assert.equal(fs.statSync(dest).mode & 0o777, 0o755);
  assert.equal(fs.existsSync(seenPart), false);
  assert.deepEqual(parts(), []);
});

test("login config lines quote paths safely and reject unsafe values", () => {
  assert.equal(loginConfigLine(null), "unset CLAUDE_CONFIG_DIR");
  assert.equal(loginConfigLine(undefined), "unset CLAUDE_CONFIG_DIR");
  assert.equal(loginConfigLine("/Volumes/cfg dir/claude"), "export CLAUDE_CONFIG_DIR='/Volumes/cfg dir/claude'");
  assert.equal(loginConfigLine("/tmp/it's"), "export CLAUDE_CONFIG_DIR='/tmp/it'\\''s'");
  assert.equal(
    loginConfigLine("/tmp/x'; touch /tmp/pwned; '"),
    "export CLAUDE_CONFIG_DIR='/tmp/x'\\''; touch /tmp/pwned; '\\'''"
  );
  for (const bad of ["", "relative/dir", "~/.claude", "/tmp/a\nb", "/tmp/a\rb", "/tmp/a\0b", 5, {}]) {
    assert.throws(() => loginConfigLine(bad), (error) => /绝对路径/.test(error.message) && !error.message.includes("/tmp/a"));
  }
});

test("a relative Mihomo override is ignored", (t) => {
  const dir = fixture(t);
  const previous = process.env.CLAUDE_GUARD_MIHOMO_BIN;
  t.after(() => {
    if (previous === undefined) delete process.env.CLAUDE_GUARD_MIHOMO_BIN;
    else process.env.CLAUDE_GUARD_MIHOMO_BIN = previous;
  });
  const bin = path.join(dir, "mihomo");
  fs.writeFileSync(bin, "#!/bin/sh\n", { mode: 0o755 });
  process.env.CLAUDE_GUARD_MIHOMO_BIN = path.relative(process.cwd(), bin);
  assert.notEqual(findBestMihomoBinary(null)?.source, "env");
  process.env.CLAUDE_GUARD_MIHOMO_BIN = bin;
  assert.deepEqual(findBestMihomoBinary(null), { path: bin, source: "env" });
});
