import test from "node:test";
import assert from "node:assert/strict";

import { normalizeDirectDomains, hostInDomains } from "../engine/direct-domains.mjs";

const PROTECTED = ["anthropic.com", "claude.ai", "storage.googleapis.com", "apple.com"];

test("normalizes: trim, lowercase, trailing dot, dedupe", () => {
  const r = normalizeDirectDomains(
    ["  API.DeepSeek.COM. ", "api.deepseek.com", "open.bigmodel.cn", "open.bigmodel.cn."],
    PROTECTED
  );
  assert.equal(r.ok, true);
  assert.deepEqual(r.domains, ["api.deepseek.com", "open.bigmodel.cn"]);
});

test("rejects non-array input", () => {
  for (const bad of ["api.deepseek.com", 42, { host: "x" }, null, undefined]) {
    const r = normalizeDirectDomains(bad, PROTECTED);
    assert.equal(r.ok, false);
    assert.match(r.error, /directDomains/);
  }
});

test("rejects more than 50 entries", () => {
  const many = Array.from({ length: 51 }, (_, i) => `m${i}.example.com`);
  const r = normalizeDirectDomains(many, PROTECTED);
  assert.equal(r.ok, false);
  assert.match(r.error, /50/);
});

test("rejects single-label and garbage entries, naming the entry", () => {
  for (const bad of ["localhost", "no_dots", "a..b.com", "-bad.com", "bad-.com", "bad_domain.com", "http://x.com"]) {
    const r = normalizeDirectDomains(["ok.example.com", bad], PROTECTED);
    assert.equal(r.ok, false, `expected refusal for ${bad}`);
    assert.ok(r.error.includes(bad.replace(/\.$/, "")), `error should name ${bad}: ${r.error}`);
  }
});

test("accepts dotted IPv4", () => {
  const r = normalizeDirectDomains(["203.0.113.10"], PROTECTED);
  assert.equal(r.ok, true);
  assert.deepEqual(r.domains, ["203.0.113.10"]);
});

test("rejects overlap with protected domains in both directions", () => {
  // entry is subdomain of protected / equals protected
  for (const bad of ["anthropic.com", "api.anthropic.com", "storage.googleapis.com"]) {
    const r = normalizeDirectDomains([bad], PROTECTED);
    assert.equal(r.ok, false, `expected refusal for ${bad}`);
    assert.match(r.error, new RegExp(bad.replace(/\./g, "\\.")));
  }
  // protected domain is subdomain of the entry
  for (const bad of ["googleapis.com", "com"]) {
    const r = normalizeDirectDomains([bad], PROTECTED);
    assert.equal(r.ok, false, `expected refusal for ${bad}`);
  }
  // unrelated entries pass
  const ok = normalizeDirectDomains(["api.deepseek.com", "generativelanguage.googleapis.evil.com"], PROTECTED);
  assert.equal(ok.ok, true);
});

test("hostInDomains matches exact and subdomain only", () => {
  const list = ["deepseek.com", "api.moonshot.cn"];
  assert.equal(hostInDomains("deepseek.com", list), true);
  assert.equal(hostInDomains("api.deepseek.com", list), true);
  assert.equal(hostInDomains("DEEPSEEK.com.", list), true);
  assert.equal(hostInDomains("notdeepseek.com", list), false);
  assert.equal(hostInDomains("api.deepseek.com.evil.cn", list), false);
  assert.equal(hostInDomains("deepseek.com.evil.cn", list), false);
  assert.equal(hostInDomains("moonshot.cn", list), false);
  assert.equal(hostInDomains("", list), false);
  assert.equal(hostInDomains("deepseek.com", []), false);
  assert.equal(hostInDomains("deepseek.com", null), false);
});
