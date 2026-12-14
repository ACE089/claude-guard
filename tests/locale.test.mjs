import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
await import("../ui/locale.js");
const { language, t, catalogs } = globalThis.GuardLocale;
const html = fs.readFileSync(path.join(root, "ui/index.html"), "utf8");
const app = fs.readFileSync(path.join(root, "ui/app.js"), "utf8");

test("English tags map to en and every other tag falls back to Chinese", () => {
  for (const tag of ["en", "en-US", "EN-gb"]) assert.equal(language(tag), "en");
  for (const tag of ["zh-CN", "zh-TW", "fr-FR", "", "english", "enx-US"]) assert.equal(language(tag), "zh-CN");
  assert.equal(language(undefined), language(globalThis.navigator?.language ?? ""));
});

test("the two catalogs have the same keys and placeholders", () => {
  const zh = catalogs["zh-CN"];
  const en = catalogs.en;
  assert.deepEqual(Object.keys(en).sort(), Object.keys(zh).sort());
  const placeholders = (text) => (text.match(/\{\w+\}/g) || []).sort();
  for (const key of Object.keys(zh)) assert.deepEqual(placeholders(en[key]), placeholders(zh[key]), key);
});

test("lookups use the requested language, fall back to Chinese and then to the key", () => {
  assert.equal(t("cancel", {}, "zh-CN"), "取消");
  assert.equal(t("cancel", {}, "en-US"), "Cancel");
  assert.equal(t("cancel", {}, "fr"), "取消");
  const saved = catalogs.en.cancel;
  delete catalogs.en.cancel;
  try {
    assert.equal(t("cancel", {}, "en"), "取消");
  } finally {
    catalogs.en.cancel = saved;
  }
  assert.equal(t("no-such-key", {}, "en"), "no-such-key");
});

test("values are inserted literally", () => {
  const out = t("sourceNodes", { name: "$& <img src=x onerror=1> {count}", count: "$1" }, "en");
  assert.equal(out, "$& <img src=x onerror=1> {count} ($1 nodes)");
  assert.equal(t("routeChain", { source: "{exit}", exit: "x" }, "zh-CN"), "来源 {exit} → 中转 → 出口 x");
  assert.equal(t("appMissing", {}, "en"), "{name} not installed");
});

test("the plain script writes text only, never HTML", () => {
  const source = fs.readFileSync(path.join(root, "ui/locale.js"), "utf8");
  assert.equal(/innerHTML|insertAdjacentHTML|document\.write/.test(source), false);
});

test("every data-i18n key in the page exists and the Chinese fallback text matches", () => {
  const zh = catalogs["zh-CN"];
  const leaf = [...html.matchAll(/<(\w+)([^>]*)\sdata-i18n="(\w+)"([^>]*)>([^<]*)</g)];
  assert.ok(leaf.length >= 20);
  for (const [, , , key, , text] of leaf) {
    assert.ok(Object.hasOwn(zh, key), key);
    assert.equal(text.trim(), zh[key], key);
  }
  for (const [, key] of html.matchAll(/data-i18n-aria-label="(\w+)"/g)) assert.ok(Object.hasOwn(zh, key), key);
  for (const [, label, key] of html.matchAll(/aria-label="([^"]+)"\s+data-i18n-aria-label="(\w+)"/g)) {
    assert.equal(label, zh[key], key);
  }
  assert.ok(html.indexOf('src="/locale.js"') < html.indexOf('src="/app.js"'));
  const wizard = html.split('id="setupDialog"')[1].split('</dialog>')[0];
  for (const key of ["exitStatic", "exitDynamic", "topologyPlain", "topologyChain"]) {
    assert.ok(wizard.includes('data-i18n="' + key + '"'), key);
  }
  assert.equal(html.split('data-i18n="exitStatic"').length - 1, 1);
});

test("every key used by the wizard code exists", () => {
  const zh = catalogs["zh-CN"];
  const used = new Set();
  for (const [, first, second] of app.matchAll(/\bL\((?:[^"()]*?"(\w+)")(?:[^"()]*?"(\w+)")?/g)) {
    used.add(first);
    if (second) used.add(second);
  }
  for (const block of app.matchAll(/const SETUP_(?:SOURCE|KIND)_KEYS = \{([^}]*)\}/g)) {
    for (const [, key] of block[1].matchAll(/:\s*"(\w+)"/g)) used.add(key);
  }
  assert.ok(used.size >= 30);
  for (const key of used) assert.ok(Object.hasOwn(zh, key), key);
});

test("the build copies the locale script and the page has no fixed system language", () => {
  assert.match(fs.readFileSync(path.join(root, "build.sh"), "utf8"), /\{index\.html,locale\.js,app\.js,styles\.css\}/);
  assert.equal(/toLocale\w*\("zh-CN"/.test(app), false);
  assert.equal(/en-US · TZ/.test(app), false);
});
