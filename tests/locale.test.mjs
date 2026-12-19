import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import vm from "node:vm";

const read = file => fs.readFileSync(new URL("../" + file, import.meta.url), "utf8");
const html = read("ui/index.html");
const app = read("ui/app.js");
const scripts = ["static-messages.js", "dynamic-messages.js", "engine-messages.js", "locale.js"];

function load(localStorage) {
  const context = vm.createContext({ localStorage, navigator: { language: "ja-JP" } });
  for (const file of scripts) vm.runInContext(read("ui/" + file), context);
  return context;
}

test("system, overrides and unavailable storage", () => {
  let saved = "invalid";
  const storage = { getItem: () => saved, setItem: (_, value) => { saved = value; } };
  const { GuardLocale: ui, navigator } = load(storage);
  assert.equal(ui.preference(), "system");
  assert.equal(ui.language(), "ja");
  navigator.language = "ko-KR";
  assert.equal(ui.language(), "ko");
  ui.setPreference("en");
  assert.equal(load(storage).GuardLocale.language(), "en");
  ui.setPreference("invalid");
  assert.equal(ui.language(), "en");
  ui.setPreference("system");
  assert.equal(ui.language(), "ko");
  const blocked = load({ getItem() { throw Error(); }, setItem() { throw Error(); } }).GuardLocale;
  blocked.setPreference("zh-CN");
  assert.equal(blocked.language(), "zh-CN");
  for (const tag of ["english", "fr", "zh-TW", ""]) assert.equal(ui.language(tag), "zh-CN");
  assert.equal(ui.language("EN_GB"), "en");
});

test("named values are literal, engine messages match completely, unknown data is untouched", () => {
  const { GuardLocale: ui } = load();
  const raw = "$& <b>{second}</b>";
  assert.equal(ui.msg("{first} {second}", { first: raw, second: 1 }), raw + " 1");
  assert.equal(ui.msg("constructor"), "constructor");
  ui.setPreference("en");
  const text = "独立核心链式通道异常（chain=abc，relay=$1）";
  assert.match(ui.detail(text), /chain=abc, relay=\$1/);
  assert.equal(ui.detail("prefix " + text), "prefix " + text);
  assert.equal(ui.detail(text + " suffix"), text + " suffix");
  assert.notEqual(ui.msg("界面语言"), "界面语言");
});

test("all authored Chinese copy has three translations with matching placeholders", () => {
  const context = load();
  const catalogs = [context.GuardStaticMessages, context.GuardDynamicMessages, context.GuardEngineMessages];
  const known = new Set();
  const fields = text => (text.match(/\{\w+\}/g) || []).sort();
  // A message that lives in two catalogs is translated twice and the copies drift apart.
  const homes = new Map();
  for (const [name, catalog] of [["static", catalogs[0]], ["dynamic", catalogs[1]], ["engine", catalogs[2]]]) {
    for (const source of Object.keys(catalog)) {
      if (homes.has(source)) assert.fail(`${source} is in both ${homes.get(source)} and ${name}`);
      homes.set(source, name);
    }
  }
  for (const catalog of catalogs) {
    for (const [source, translations] of Object.entries(catalog)) {
      known.add(source);
      assert.equal(translations.length, 3, source);
      for (const text of translations) {
        assert.ok(text.trim(), source);
        assert.deepEqual(fields(text), fields(source), source);
      }
    }
  }
  const check = text => {
    if (/[一-鿿]/.test(text) && !["简体中文", "日本語"].includes(text)) assert.ok(known.has(text), text);
  };
  for (const match of html.replace(/<!--[\s\S]*?-->/g, "").matchAll(/>([^<>]+)<|(?:title|aria-label|placeholder|alt)="([^"]+)"/g)) {
    check((match[1] || match[2]).trim());
  }
  for (const [, literal] of app.matchAll(/\bmsg\(\s*("(?:[^"\\]|\\.)*")/g)) check(JSON.parse(literal));
});

test("plain scripts ship with the panel and the translator only writes text", () => {
  const build = read("build.sh");
  let prior = -1;
  for (const file of [...scripts, "app.js"]) {
    const position = html.indexOf('src="/' + file + '"');
    assert.ok(position > prior && build.includes(file), file);
    prior = position;
  }
  assert.doesNotMatch(read("ui/locale.js"), /innerHTML|insertAdjacentHTML|document\.write/);
  assert.doesNotMatch(html, /data-i18n/);
});
