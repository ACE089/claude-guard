(function () {
  "use strict";
  const storageKey = "cg_ui_language";
  const languages = ["en", "ja", "ko"];
  const choices = ["system", "zh-CN", ...languages];
  const messages = new Map(Object.entries({
    ...globalThis.GuardEngineMessages,
    ...globalThis.GuardDynamicMessages,
    ...globalThis.GuardStaticMessages,
  }));
  let choice = "system";
  try {
    const saved = globalThis.localStorage?.getItem(storageKey);
    if (choices.includes(saved)) choice = saved;
  } catch { /* Storage can be disabled. */ }

  function language(tag) {
    if (tag === undefined && choice !== "system") return choice;
    const base = String(tag ?? globalThis.navigator?.language ?? "").trim().toLowerCase().split(/[-_]/)[0];
    return languages.includes(base) ? base : "zh-CN";
  }

  const placeholder = /\{(\w+)\}/g;
  function msg(source, values, tag) {
    const index = languages.indexOf(language(tag));
    const text = index < 0 ? source : messages.get(source)?.[index] ?? source;
    if (!values) return text;
    return text.replace(placeholder, (match, name) =>
      Object.hasOwn(values, name) ? String(values[name]) : match);
  }

  // Match only complete first-party engine messages. Delimiters are literal strings,
  // so arbitrary diagnostic data never becomes a regular expression or HTML.
  const engine = globalThis.GuardEngineMessages || {};
  const patterns = Object.keys(engine).filter(source => source.includes("{"))
    .map(source => ({ source, parts: source.split(placeholder) }))
    .sort((a, b) => b.parts[0].length - a.parts[0].length);

  function detail(text) {
    if (!text || typeof text !== "string" || language() === "zh-CN") return text;
    if (messages.has(text)) return msg(text);
    next: for (const {source, parts} of patterns) {
      if (!text.startsWith(parts[0]) || !text.endsWith(parts.at(-1))) continue;
      const values = Object.create(null);
      let start = parts[0].length;
      for (let i = 1; i < parts.length; i += 2) {
        const delimiter = parts[i + 1];
        const end = i + 2 === parts.length ? text.length - delimiter.length : text.indexOf(delimiter, start);
        if (end < start) continue next;
        values[parts[i]] = text.slice(start, end);
        start = end + delimiter.length;
      }
      if (start === text.length) return msg(source, values);
    }
    return text;
  }

  const bindings = [];
  function remember(node, source, write) {
    const trimmed = source.trim();
    if (!messages.has(trimmed)) return;
    bindings.push(() => {
      if (node.isConnected) write(source.replace(trimmed, () => msg(trimmed)));
    });
  }

  function apply() {
    if (typeof document === "undefined") return;
    const lang = language();
    document.documentElement.lang = lang;
    document.getElementById("uiLanguage").value = choice;
    bindings.forEach(update => update());
    globalThis.webkit?.messageHandlers?.guardLanguage?.postMessage({ preference: choice, language: lang });
    window.dispatchEvent(new Event("guardlanguagechange"));
  }

  function setPreference(value) {
    if (!choices.includes(value) || choice === value) return;
    choice = value;
    try { globalThis.localStorage?.setItem(storageKey, value); } catch { /* Keep the in-memory choice. */ }
    apply();
  }

  globalThis.GuardLocale = { language, msg, detail, preference: () => choice, setPreference };

  if (typeof document !== "undefined") {
    // Capture authored copy exactly once, before app.js renders any runtime data.
    const walker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (!node.parentElement.closest("script,style,textarea,code,pre")) {
        remember(node, node.data, value => { node.data = value; });
      }
    }
    for (const name of ["title", "aria-label", "placeholder", "alt"]) {
      for (const el of document.querySelectorAll("[" + name + "]")) {
        remember(el, el.getAttribute(name), value => el.setAttribute(name, value));
      }
    }
    document.getElementById("uiLanguage").addEventListener("change", event => setPreference(event.target.value));
    window.addEventListener("languagechange", () => { if (choice === "system") apply(); });
    apply();
  }
})();
