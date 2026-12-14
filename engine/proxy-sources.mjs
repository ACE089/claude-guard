import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  findSelectedExitNode, getSelectedExitName, isUsableProxyNode, normalizeProxyPort, SELECT_EXIT_REASON,
  SetupError, SNAPSHOT_ONLY_SOURCES
} from "./proxy-selection.mjs";

const FORCE_STRING_KEYS = new Set([
  "name", "type", "server", "username", "password", "uuid",
  "short-id", "public-key", "private-key", "pre-shared-key",
  "sni", "servername", "cipher", "obfs", "obfs-password",
  "auth", "auth-str", "dialer-proxy", "path", "host", "Host",
  "grpc-service-name", "flow", "client-fingerprint", "fingerprint",
  "network", "protocol", "protocol-param", "obfs-param", "plugin"
]);

export function maskServerHost(server) {
  if (!server) return "***";
  const s = String(server).trim();
  const parts = s.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p))) {
    return `${parts[0]}.${parts[1]}.*.*`;
  }
  if (s.length > 6) {
    return `${s.slice(0, 3)}***${s.slice(-3)}`;
  }
  return "***";
}

/**
 * Classifies a proxy node by name heuristic.
 * @returns {"residential" | "chained" | "datacenter" | "other"}
 */
export function classifyNodeKind(name) {
  const n = String(name || "").toLowerCase();
  if (/家宽|住宅|resi|residential|原生|家庭宽带/.test(n)) return "residential";
  if (/链式|relay|chain|中转|落地/.test(n)) return "chained";
  if (/vps|机房|idc|cn2|云|cloud|azure|aws|gcp/.test(n)) return "datacenter";
  return "other";
}

// ─────────────────────────────────────────── Zero-dependency pure-JS YAML parser

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === "\"") inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") {
          i++;
          continue;
        }
        inSingle = false;
      }
      continue;
    }
    if (ch === "\"") {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "#" && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line.trimEnd();
}

function unescapeDoubleQuoted(inner) {
  let out = "";
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch !== "\\" || i + 1 >= inner.length) {
      out += ch;
      continue;
    }
    const next = inner[++i];
    switch (next) {
      case "\"": out += "\""; break;
      case "\\": out += "\\"; break;
      case "/": out += "/"; break;
      case "n": out += "\n"; break;
      case "r": out += "\r"; break;
      case "t": out += "\t"; break;
      case "b": out += "\b"; break;
      case "f": out += "\f"; break;
      case "0": out += "\0"; break;
      case "x": {
        const hex = inner.slice(i + 1, i + 3);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) {
          out += String.fromCharCode(parseInt(hex, 16));
          i += 2;
        } else {
          out += "\\x";
        }
        break;
      }
      case "u": {
        const hex = inner.slice(i + 1, i + 5);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
        } else {
          out += "\\u";
        }
        break;
      }
      case "U": {
        const hex = inner.slice(i + 1, i + 9);
        if (/^[0-9a-fA-F]{8}$/.test(hex)) {
          try {
            out += String.fromCodePoint(parseInt(hex, 16));
          } catch {
            out += `\\U${hex}`;
          }
          i += 8;
        } else {
          out += "\\U";
        }
        break;
      }
      default:
        out += next;
        break;
    }
  }
  return out;
}

function parseYamlScalar(rawStr, keyHint = "") {
  const s = String(rawStr ?? "").trim();
  if (!s) return null;

  if (s.startsWith("\"") && s.endsWith("\"") && s.length >= 2) {
    return unescapeDoubleQuoted(s.slice(1, -1));
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'");
  }

  // Strip optional YAML explicit tags like !!str
  if (s.startsWith("!!str ")) {
    return parseYamlScalar(s.slice(6), "name");
  }

  if (s === "true" || s === "True" || s === "TRUE") return true;
  if (s === "false" || s === "False" || s === "FALSE") return false;
  if (s === "null" || s === "Null" || s === "NULL" || s === "~") return null;

  if (!FORCE_STRING_KEYS.has(keyHint)) {
    if (/^-?(?:0|[1-9]\d*)$/.test(s)) {
      const n = Number(s);
      if (Number.isSafeInteger(n)) return n;
    }
    if (/^-?(?:0|[1-9]\d*)\.\d+$/.test(s)) {
      const n = Number(s);
      if (Number.isFinite(n)) return n;
    }
  }
  return s;
}

function skipWs(str, pos) {
  while (pos < str.length && (str[pos] === " " || str[pos] === "\t" || str[pos] === "\r" || str[pos] === "\n")) {
    pos++;
  }
  return pos;
}

function readQuotedFlow(str, pos) {
  const quote = str[pos];
  let i = pos + 1;
  if (quote === "\"") {
    let raw = "";
    while (i < str.length) {
      const ch = str[i];
      if (ch === "\\" && i + 1 < str.length) {
        raw += ch + str[i + 1];
        i += 2;
        continue;
      }
      if (ch === "\"") {
        return { value: unescapeDoubleQuoted(raw), next: i + 1 };
      }
      raw += ch;
      i++;
    }
    return { value: unescapeDoubleQuoted(raw), next: i };
  }
  // Single-quoted
  let out = "";
  while (i < str.length) {
    const ch = str[i];
    if (ch === "'") {
      if (str[i + 1] === "'") {
        out += "'";
        i += 2;
        continue;
      }
      return { value: out, next: i + 1 };
    }
    out += ch;
    i++;
  }
  return { value: out, next: i };
}

function parseFlowValue(str, startPos = 0, keyHint = "") {
  let pos = skipWs(str, startPos);
  if (pos >= str.length) return { value: null, next: pos };

  const ch = str[pos];
  if (ch === "{") return parseFlowMap(str, pos);
  if (ch === "[") return parseFlowSeq(str, pos);
  if (ch === "\"" || ch === "'") return readQuotedFlow(str, pos);

  // Plain scalar inside flow context: read until unescaped comma or closing delimiter
  let i = pos;
  while (i < str.length) {
    const c = str[i];
    if (c === "," || c === "}" || c === "]") break;
    i++;
  }
  const raw = str.slice(pos, i).trim();
  return { value: parseYamlScalar(raw, keyHint), next: i };
}

function parseFlowMap(str, startPos) {
  const obj = {};
  let pos = startPos + 1; // skip '{'
  while (pos < str.length) {
    pos = skipWs(str, pos);
    if (pos >= str.length) break;
    if (str[pos] === "}") return { value: obj, next: pos + 1 };
    if (str[pos] === ",") {
      pos++;
      continue;
    }

    let key = "";
    if (str[pos] === "\"" || str[pos] === "'") {
      const q = readQuotedFlow(str, pos);
      key = String(q.value);
      pos = skipWs(str, q.next);
      if (str[pos] === ":") pos++;
    } else {
      let i = pos;
      while (i < str.length && str[i] !== ":" && str[i] !== "}" && str[i] !== ",") {
        i++;
      }
      key = str.slice(pos, i).trim();
      pos = i;
      if (str[pos] === ":") pos++;
    }

    pos = skipWs(str, pos);
    if (!key) {
      if (str[pos] === "}" || str[pos] === ",") continue;
      break;
    }

    if (pos < str.length && (str[pos] === "," || str[pos] === "}")) {
      obj[key] = null;
    } else {
      const val = parseFlowValue(str, pos, key);
      obj[key] = val.value;
      pos = val.next;
    }

    pos = skipWs(str, pos);
    if (str[pos] === ",") pos++;
    else if (str[pos] === "}") return { value: obj, next: pos + 1 };
  }
  return { value: obj, next: pos };
}

function parseFlowSeq(str, startPos) {
  const arr = [];
  let pos = startPos + 1; // skip '['
  while (pos < str.length) {
    pos = skipWs(str, pos);
    if (pos >= str.length) break;
    if (str[pos] === "]") return { value: arr, next: pos + 1 };
    if (str[pos] === ",") {
      pos++;
      continue;
    }
    const item = parseFlowValue(str, pos);
    arr.push(item.value);
    pos = skipWs(str, item.next);
    if (str[pos] === ",") pos++;
    else if (str[pos] === "]") return { value: arr, next: pos + 1 };
  }
  return { value: arr, next: pos };
}

function flowBalanceDelta(text) {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inDouble) {
      if (ch === "\\") { i++; continue; }
      if (ch === "\"") inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (text[i + 1] === "'") { i++; continue; }
        inSingle = false;
      }
      continue;
    }
    if (ch === "\"") inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === "{" || ch === "[") depth++;
    else if (ch === "}" || ch === "]") depth--;
  }
  return depth;
}

function collectFlowText(lines, startIdx, firstText) {
  let combined = firstText;
  let depth = flowBalanceDelta(firstText);
  let idx = startIdx + 1;
  while (depth > 0 && idx < lines.length) {
    combined += " " + lines[idx].text;
    depth += flowBalanceDelta(lines[idx].text);
    idx++;
  }
  return { text: combined, nextIdx: idx };
}

function splitKeyValue(text) {
  if (!text) return null;
  if (text[0] === "\"" || text[0] === "'") {
    const q = readQuotedFlow(text, 0);
    let pos = skipWs(text, q.next);
    if (text[pos] !== ":") return null;
    if (pos + 1 < text.length && text[pos + 1] !== " " && text[pos + 1] !== "\t") return null;
    return { key: String(q.value), rawVal: text.slice(pos + 1).trim() };
  }

  for (let i = 0; i < text.length; i++) {
    if (text[i] === ":") {
      const nextCh = text[i + 1];
      if (nextCh === undefined || nextCh === " " || nextCh === "\t") {
        const key = text.slice(0, i).trim();
        if (!key) return null;
        return { key, rawVal: text.slice(i + 1).trim() };
      }
    }
  }
  return null;
}

function parseBlockValueAfterKey(lines, nextIdx, parentIndent, rawVal, key) {
  if (rawVal === "|" || rawVal === "|-" || rawVal === "|+" || rawVal === ">" || rawVal === ">-" || rawVal === ">+") {
    const blockLines = [];
    let idx = nextIdx;
    let baseIndent = null;
    while (idx < lines.length && lines[idx].indent > parentIndent) {
      if (baseIndent === null) baseIndent = lines[idx].indent;
      blockLines.push(lines[idx].raw.slice(Math.min(baseIndent, lines[idx].raw.length)));
      idx++;
    }
    const joined = rawVal.startsWith(">") ? blockLines.join(" ").trim() : blockLines.join("\n");
    return { value: joined, nextIdx: idx };
  }

  if (rawVal) {
    if (rawVal.startsWith("{") || rawVal.startsWith("[")) {
      const { text, nextIdx: endIdx } = collectFlowText(lines, nextIdx - 1, rawVal);
      return { value: parseFlowValue(text, 0, key).value, nextIdx: endIdx };
    }
    return { value: parseYamlScalar(rawVal, key), nextIdx };
  }

  // Empty value after colon -> check for nested block on following lines
  if (nextIdx >= lines.length) return { value: null, nextIdx };
  const next = lines[nextIdx];
  if (next.indent > parentIndent) {
    return parseBlockNode(lines, nextIdx, next.indent);
  }
  // YAML allows zero-indented sequence directly under a mapping key
  if (next.indent === parentIndent && (next.text === "-" || next.text.startsWith("- "))) {
    return parseBlockSequence(lines, nextIdx, parentIndent);
  }
  return { value: null, nextIdx };
}

function parseBlockMapping(lines, startIdx, mapIndent) {
  const obj = {};
  let idx = startIdx;
  while (idx < lines.length) {
    const cur = lines[idx];
    if (cur.indent < mapIndent) break;
    if (cur.indent > mapIndent) {
      // Unexpected extra indentation without a parent key: skip safely
      idx++;
      continue;
    }
    if (cur.text === "-" || cur.text.startsWith("- ")) break;

    const kv = splitKeyValue(cur.text);
    if (!kv) {
      idx++;
      continue;
    }
    const parsed = parseBlockValueAfterKey(lines, idx + 1, mapIndent, kv.rawVal, kv.key);
    obj[kv.key] = parsed.value;
    idx = parsed.nextIdx;
  }
  return { value: obj, nextIdx: idx };
}

function parseBlockSequence(lines, startIdx, seqIndent) {
  const arr = [];
  let idx = startIdx;
  while (idx < lines.length) {
    const cur = lines[idx];
    if (cur.indent !== seqIndent) break;
    if (cur.text !== "-" && !cur.text.startsWith("- ")) break;

    const afterDash = cur.text.slice(1).trimStart();
    if (!afterDash) {
      idx++;
      if (idx < lines.length && lines[idx].indent > seqIndent) {
        const nested = parseBlockNode(lines, idx, lines[idx].indent);
        arr.push(nested.value);
        idx = nested.nextIdx;
      } else {
        arr.push(null);
      }
      continue;
    }

    if (afterDash.startsWith("{") || afterDash.startsWith("[")) {
      const { text, nextIdx } = collectFlowText(lines, idx, afterDash);
      arr.push(parseFlowValue(text, 0).value);
      idx = nextIdx;
      continue;
    }

    const kv = splitKeyValue(afterDash);
    if (kv) {
      const leadingAfterDash = cur.text.length - afterDash.length;
      const itemMapIndent = seqIndent + leadingAfterDash;
      const obj = {};
      const firstVal = parseBlockValueAfterKey(lines, idx + 1, itemMapIndent, kv.rawVal, kv.key);
      obj[kv.key] = firstVal.value;
      idx = firstVal.nextIdx;

      // Consume remaining sibling keys of this sequence mapping item
      if (idx < lines.length && lines[idx].indent > seqIndent) {
        const siblingIndent = lines[idx].indent;
        if (!(lines[idx].text === "-" || lines[idx].text.startsWith("- "))) {
          const rest = parseBlockMapping(lines, idx, siblingIndent);
          Object.assign(obj, rest.value);
          idx = rest.nextIdx;
        }
      }
      arr.push(obj);
      continue;
    }

    arr.push(parseYamlScalar(afterDash));
    idx++;
  }
  return { value: arr, nextIdx: idx };
}

function parseBlockNode(lines, startIdx, minIndent) {
  if (startIdx >= lines.length || lines[startIdx].indent < minIndent) {
    return { value: null, nextIdx: startIdx };
  }
  const cur = lines[startIdx];
  if (cur.text === "-" || cur.text.startsWith("- ")) {
    return parseBlockSequence(lines, startIdx, cur.indent);
  }
  return parseBlockMapping(lines, startIdx, cur.indent);
}

function preprocessSectionLines(rawLines) {
  const out = [];
  for (const raw of rawLines) {
    const withoutComment = stripInlineComment(raw);
    const trimmed = withoutComment.trim();
    if (!trimmed) continue;
    let indent = 0;
    while (indent < withoutComment.length && withoutComment[indent] === " ") {
      indent++;
    }
    out.push({ indent, text: trimmed, raw: withoutComment });
  }
  return out;
}

function extractTopLevelSection(allLines, sectionKey) {
  const keyRe = new RegExp(`^${sectionKey}:\\s*(.*)$`);
  let startIdx = -1;
  let inlineRest = "";

  for (let i = 0; i < allLines.length; i++) {
    const clean = stripInlineComment(allLines[i]);
    if (!clean || clean[0] === " " || clean[0] === "\t") continue;
    const m = clean.match(keyRe);
    if (m) {
      startIdx = i;
      inlineRest = (m[1] || "").trim();
      break;
    }
  }
  if (startIdx === -1) return null;

  if (inlineRest) {
    const sectionRaw = [inlineRest];
    let depth = flowBalanceDelta(inlineRest);
    let i = startIdx + 1;
    while (depth > 0 && i < allLines.length) {
      const clean = stripInlineComment(allLines[i]).trim();
      if (clean) {
        sectionRaw.push(clean);
        depth += flowBalanceDelta(clean);
      }
      i++;
    }
    const joined = sectionRaw.join(" ");
    if (joined.startsWith("[") || joined.startsWith("{")) {
      return parseFlowValue(joined, 0).value;
    }
    return parseYamlScalar(joined);
  }

  const bodyLines = [];
  for (let i = startIdx + 1; i < allLines.length; i++) {
    const line = allLines[i];
    const clean = stripInlineComment(line);
    if (!clean.trim()) continue;
    // Another top-level key at column 0 ends this section (keep column-0 list items `- ...`)
    if (clean[0] !== " " && clean[0] !== "\t" && !clean.startsWith("-") && /^[a-zA-Z0-9_"']/.test(clean)) {
      break;
    }
    bodyLines.push(line);
  }

  const pre = preprocessSectionLines(bodyLines);
  if (pre.length === 0) return null;
  return parseBlockNode(pre, 0, pre[0].indent).value;
}

/**
 * Pure-JS zero-dependency parser for Clash/Mihomo YAML configs.
 * Handles both block-style and flow-style proxy items plus `dns.proxy-server-nameserver`.
 */
export function parseClashYaml(yamlText) {
  const normalized = String(yamlText || "").replace(/^\uFEFF/, "");
  const allLines = normalized.split(/\r?\n/);

  const rawProxies = extractTopLevelSection(allLines, "proxies");
  const proxies = Array.isArray(rawProxies)
    ? rawProxies.filter((p) => p && typeof p === "object" && !Array.isArray(p))
    : [];

  const rawDns = extractTopLevelSection(allLines, "dns");
  const proxyServerNameserver =
    rawDns && typeof rawDns === "object" && Array.isArray(rawDns["proxy-server-nameserver"])
      ? rawDns["proxy-server-nameserver"]
      : [];

  return { proxies, proxyServerNameserver };
}

// ─────────────────────────────────────────── Script.js appendProxies fallback

function parseAppendProxiesFromScriptJs(scriptJsPath) {
  if (!scriptJsPath || !fs.existsSync(scriptJsPath)) return [];
  try {
    const raw = fs.readFileSync(scriptJsPath, "utf8");
    const match = raw.match(/(?:const|let|var)\s+appendProxies\s*=\s*(\[[\s\S]*?\]);/);
    if (!match) return [];
    const cleaned = match[1]
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1")
      .replace(/,\s*([}\]])/g, "$1");
    const arr = JSON.parse(cleaned);
    return Array.isArray(arr) ? arr.filter((p) => p && typeof p === "object") : [];
  } catch {
    return [];
  }
}

// ─────────────────────────────────────────── Local macOS proxy app discovery

function getAppSupportDir() {
  return path.join(os.homedir(), "Library", "Application Support");
}

function readCurrentProfileId(profileYamlPath) {
  try {
    if (!fs.existsSync(profileYamlPath)) return null;
    const raw = fs.readFileSync(profileYamlPath, "utf8");
    const m = raw.match(/^current:\s*["']?([^"'\s#]+)["']?\s*$/m);
    return m ? m[1].trim() : null;
  } catch {
    return null;
  }
}

function listYamlsByMtimeDesc(dir) {
  try {
    if (!fs.existsSync(dir)) return [];
    return fs
      .readdirSync(dir)
      .filter((f) => /\.ya?ml$/i.test(f))
      .map((f) => path.join(dir, f))
      .map((full) => {
        try {
          const st = fs.statSync(full);
          return st.isFile() ? { path: full, mtimeMs: st.mtimeMs, size: st.size } : null;
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort((a, b) => b.mtimeMs - a.mtimeMs);
  } catch {
    return [];
  }
}

function readProxiesFromFile(filePath, scriptJsPath = null) {
  try {
    if (!filePath || !fs.existsSync(filePath)) return null;
    const text = fs.readFileSync(filePath, "utf8");
    const parsed = parseClashYaml(text);
    const merged = [...parsed.proxies];
    const seen = new Set(merged.map((p) => String(p?.name || "").trim()).filter(Boolean));

    if (scriptJsPath && fs.existsSync(scriptJsPath)) {
      for (const extra of parseAppendProxiesFromScriptJs(scriptJsPath)) {
        const name = String(extra?.name || "").trim();
        if (name && !seen.has(name)) {
          merged.push(extra);
          seen.add(name);
        }
      }
    }

    return {
      proxies: merged,
      proxyServerNameserver: parsed.proxyServerNameserver
    };
  } catch {
    return null;
  }
}

export function buildProxyAppDefs() {
  const appSupport = getAppSupportDir();
  return [
    {
      appId: "clash-verge",
      appName: "Clash Verge",
      dir: path.join(appSupport, "io.github.clash-verge-rev.clash-verge-rev"),
      scriptJsPath: path.join(appSupport, "io.github.clash-verge-rev.clash-verge-rev", "profiles", "Script.js"),
      candidates(dir) {
        const list = [];
        const runtimeYaml = path.join(dir, "clash-verge.yaml");
        if (fs.existsSync(runtimeYaml)) {
          list.push({ configPath: runtimeYaml, profileName: "clash-verge" });
        }
        const profileYamls = listYamlsByMtimeDesc(path.join(dir, "profiles"))
          .filter((f) => !/^merge\.ya?ml$/i.test(path.basename(f.path)));
        for (const f of profileYamls) {
          list.push({
            configPath: f.path,
            profileName: path.basename(f.path).replace(/\.ya?ml$/i, "")
          });
        }
        return list;
      }
    },
    {
      appId: "sparkle",
      appName: "Sparkle",
      dir: path.join(appSupport, "sparkle"),
      scriptJsPath: null,
      candidates(dir) {
        const list = [];
        const currentId = readCurrentProfileId(path.join(dir, "profile.yaml"));
        if (currentId) {
          const curPath = path.join(dir, "profiles", `${currentId}.yaml`);
          if (fs.existsSync(curPath)) {
            list.push({ configPath: curPath, profileName: currentId });
          }
        }
        for (const f of listYamlsByMtimeDesc(path.join(dir, "profiles"))) {
          if (!list.some((x) => x.configPath === f.path)) {
            list.push({
              configPath: f.path,
              profileName: path.basename(f.path).replace(/\.ya?ml$/i, "")
            });
          }
        }
        return list;
      }
    },
    {
      appId: "mihomo-party",
      appName: "Mihomo Party",
      dir: path.join(appSupport, "mihomo-party"),
      scriptJsPath: null,
      candidates(dir) {
        const list = [];
        const currentId = readCurrentProfileId(path.join(dir, "profile.yaml"));
        if (currentId) {
          const curPath = path.join(dir, "profiles", `${currentId}.yaml`);
          if (fs.existsSync(curPath)) {
            list.push({ configPath: curPath, profileName: currentId });
          }
        }
        for (const f of listYamlsByMtimeDesc(path.join(dir, "profiles"))) {
          if (!list.some((x) => x.configPath === f.path)) {
            list.push({
              configPath: f.path,
              profileName: path.basename(f.path).replace(/\.ya?ml$/i, "")
            });
          }
        }
        return list;
      }
    },
    {
      appId: "clashx",
      appName: "ClashX",
      dir: path.join(appSupport, "com.w2s.ClashX"),
      scriptJsPath: null,
      candidates(dir) {
        const cfg = path.join(dir, "config.yaml");
        return fs.existsSync(cfg) ? [{ configPath: cfg, profileName: "config" }] : [];
      }
    },
    {
      appId: "clashx-pro",
      appName: "ClashX Pro",
      dir: path.join(appSupport, "com.west2online.ClashXPro"),
      scriptJsPath: null,
      candidates(dir) {
        const cfg = path.join(dir, "config.yaml");
        return fs.existsSync(cfg) ? [{ configPath: cfg, profileName: "config" }] : [];
      }
    }
  ];
}

/**
 * Redacts a raw proxy object to safe display metadata ONLY.
 * Passwords, UUIDs, usernames, private keys, and raw server addresses are NEVER returned.
 */
function toSafeNodeSummary(rawNode) {
  const name = String(rawNode.name || "").trim();
  const type = String(rawNode.type || "unknown").trim().toLowerCase();
  return {
    name,
    type,
    serverMasked: maskServerHost(rawNode.server),
    kind: classifyNodeKind(name),
    hasDialer: Boolean(rawNode["dialer-proxy"])
  };
}

const SETUP_SOURCE_LABELS = { yaml: "本地 YAML", manual: "手动代理", local: "本机代理服务" };
const SETUP_HOST_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const LOOPBACK_HOST_RE = /^(?:localhost|127(?:\.\d{1,3}){3})$/i;

function parseSetupYaml(input) {
  if (typeof input !== "string" || !input.trim()) throw new SetupError("YAML 文件为空");
  const text = input.replace(/^\uFEFF/, "");
  const parsed = parseClashYaml(text);
  const usable = parsed.proxies.filter(isUsableProxyNode);
  if (usable.length) return usable;
  if (/^proxies:/m.test(text)) {
    if (parsed.proxies.length) throw new SetupError("YAML 中没有可用的代理节点");
    if (/^proxy-providers:/m.test(text)) {
      throw new SetupError("YAML 的 proxies 为空，节点仅通过 proxy-providers 提供，请导出包含节点的完整配置");
    }
    throw new SetupError("YAML 的 proxies 为空");
  }
  if (/^proxy-providers:/m.test(text)) {
    throw new SetupError("YAML 仅包含 proxy-providers，请导出包含节点的完整配置");
  }
  throw new SetupError("不是有效的 Clash/Mihomo 配置：未找到 proxies");
}

function parseSetupEndpoint(source, input, reservedPorts) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new SetupError("请填写代理地址和端口");
  const type = typeof input.type === "string" ? input.type.trim().toLowerCase() : "";
  if (type !== "http" && type !== "socks5") throw new SetupError("代理类型必须为 HTTP 或 SOCKS5");
  const rawServer = typeof input.server === "string" ? input.server.trim() : "";
  if (source === "local" && rawServer && rawServer !== "127.0.0.1") {
    throw new SetupError("本机代理服务只能使用 127.0.0.1");
  }
  const server = source === "local" ? "127.0.0.1" : rawServer;
  if (!SETUP_HOST_RE.test(server)) throw new SetupError("代理地址无效");
  const port = normalizeProxyPort(input.port);
  if (port === null) throw new SetupError("代理端口无效");
  if ((source === "local" || LOOPBACK_HOST_RE.test(server)) && reservedPorts.includes(port)) {
    throw new SetupError("该端口已被 ClaudeGuard 自身占用");
  }
  const label = source === "local" ? "本机" : "手动";
  return [{ name: `${label} ${type === "http" ? "HTTP" : "SOCKS5"}`, type, server, port }];
}

export function setupNodes(source, input, reservedPorts = []) {
  let nodes;
  if (source === "yaml") nodes = parseSetupYaml(input);
  else if (source === "manual" || source === "local") nodes = parseSetupEndpoint(source, input, reservedPorts);
  else throw new SetupError("不支持的导入方式");
  const seen = new Set();
  for (const node of nodes) {
    const name = String(node.name).trim();
    if (seen.has(name)) throw new SetupError(`存在重名节点「${name}」，请先在配置中改成唯一名称`);
    seen.add(name);
  }
  return nodes;
}

export function previewSetupNodes(source, input, reservedPorts) {
  return setupNodes(source, input, reservedPorts).map(toSafeNodeSummary);
}

function resolveAppSource(def, scriptJsOverride = null) {
  if (!fs.existsSync(def.dir)) return null;
  const effectiveScriptJs = def.appId === "clash-verge" ? (scriptJsOverride || def.scriptJsPath) : def.scriptJsPath;
  const candidates = def.candidates(def.dir);
  for (const cand of candidates) {
    const parsed = readProxiesFromFile(cand.configPath, effectiveScriptJs);
    if (!parsed) continue;
    const usable = parsed.proxies.filter(isUsableProxyNode);
    if (usable.length === 0) continue;
    return {
      def,
      configPath: cand.configPath,
      profileName: cand.profileName,
      scriptJsPath: effectiveScriptJs,
      proxies: parsed.proxies,
      usable,
      proxyServerNameserver: parsed.proxyServerNameserver
    };
  }
  return null;
}

/**
 * Scans installed macOS proxy apps (Clash Verge, Sparkle, Mihomo Party, ClashX, ClashX Pro).
 * Strictly strips all secrets/credentials before returning.
 */
export function isSupportedProxySource(appId) {
  return appId === "auto" || SNAPSHOT_ONLY_SOURCES.includes(appId) || buildProxyAppDefs().some((definition) => definition.appId === appId);
}

export function detectProxySources() {
  const defs = buildProxyAppDefs();
  const results = [];

  for (const def of defs) {
    try {
      const resolved = resolveAppSource(def);
      if (!resolved) continue;
      const seen = new Set();
      const nodes = [];
      for (const raw of resolved.usable) {
        const safe = toSafeNodeSummary(raw);
        if (seen.has(safe.name)) continue;
        seen.add(safe.name);
        nodes.push(safe);
      }
      const residentialCount = nodes.filter((n) => n.kind === "residential").length;
      results.push({
        appId: def.appId,
        appName: def.appName,
        nodeCount: nodes.length,
        residentialCount,
        nodes
      });
    } catch {
      // Skip unreadable app directory gracefully
    }
  }

  return results;
}

function inferAppIdFromPath(configPath) {
  const p = String(configPath || "").toLowerCase();
  if (p.includes("clash-verge")) return "clash-verge";
  if (p.includes("/sparkle/")) return "sparkle";
  if (p.includes("mihomo-party")) return "mihomo-party";
  if (p.includes("clashxpro")) return "clashx-pro";
  if (p.includes("clashx")) return "clashx";
  return "custom";
}

/**
 * Imports relay nodes and the designated residential exit node from a local proxy app config
 * without Python or external YAML dependencies.
 */
export function importNodesFromSource({
  appId = "auto",
  configPath,
  scriptJsPath,
  residentialNodeName,
  existingSnapshot = null,
  singleProxy = false,
  setupInput,
  appDefs
} = {}) {
  const wantedName = getSelectedExitName(residentialNodeName, existingSnapshot);
  if (!wantedName) throw new Error(SELECT_EXIT_REASON);

  const defs = Array.isArray(appDefs) && appDefs.length > 0 ? appDefs : buildProxyAppDefs();
  const clashVergeDef = defs.find((d) => d.appId === "clash-verge");
  const effectiveScriptJs = scriptJsPath || clashVergeDef?.scriptJsPath || null;

  let chosenConfigPath = null;
  let sourceApp = null;
  let sourceLabel = "";
  let parsed = null;

  const normalizedAppId = String(appId || "auto").trim().toLowerCase() || "auto";

  if (SNAPSHOT_ONLY_SOURCES.includes(normalizedAppId)) {
    if (normalizedAppId !== "yaml" && !singleProxy) throw new SetupError("手动或本机代理只能作为普通单代理使用");
    parsed = { proxies: setupNodes(normalizedAppId, setupInput) };
    sourceApp = normalizedAppId;
    sourceLabel = SETUP_SOURCE_LABELS[normalizedAppId];
  } else if (configPath && fs.existsSync(configPath)) {
    const inferred = normalizedAppId !== "auto" ? normalizedAppId : inferAppIdFromPath(configPath);
    const scriptForFile = inferred === "clash-verge" ? effectiveScriptJs : null;
    parsed = readProxiesFromFile(configPath, scriptForFile);
    if (!parsed) {
      throw new Error(`无法读取或解析代理配置文件：${configPath}`);
    }
    chosenConfigPath = configPath;
    sourceApp = inferred;
    sourceLabel = defs.find((d) => d.appId === inferred)?.appName || path.basename(configPath);
  } else if (normalizedAppId !== "auto") {
    const def = defs.find((d) => d.appId === normalizedAppId);
    if (!def) {
      throw new Error(`不支持的代理来源应用：${normalizedAppId}`);
    }
    const resolved = resolveAppSource(def, scriptJsPath);
    if (!resolved) {
      throw new Error(`未找到 ${def.appName} 的有效代理节点配置（目录：${def.dir}）`);
    }
    chosenConfigPath = resolved.configPath;
    sourceApp = def.appId;
    sourceLabel = def.appName;
    parsed = {
      proxies: resolved.proxies,
      proxyServerNameserver: resolved.proxyServerNameserver
    };
  } else {
    // Auto-detect across all supported macOS proxy apps
    const resolvedSources = [];
    for (const def of defs) {
      try {
        const res = resolveAppSource(def, scriptJsPath);
        if (res) resolvedSources.push(res);
      } catch {}
    }
    if (resolvedSources.length === 0) {
      throw new Error("未检测到可用的本机代理软件配置（已扫描 Clash Verge / Sparkle / Mihomo Party / ClashX）");
    }

    const pinnedApp = existingSnapshot
      ? String(existingSnapshot.sourceApp || "clash-verge").trim().toLowerCase()
      : "";
    let picked = null;
    if (pinnedApp && !SNAPSHOT_ONLY_SOURCES.includes(pinnedApp)) {
      const pinnedDef = defs.find((d) => d.appId === pinnedApp);
      const pinnedResolved = resolvedSources.find((s) => s.def.appId === pinnedApp);
      if (!pinnedResolved) {
        const label = pinnedDef?.appName || pinnedApp;
        throw new SetupError(`原代理来源 ${label} 不可用或未找到有效配置，已保留旧快照，请重新选择代理来源`);
      }
      if (!findSelectedExitNode(pinnedResolved.usable, wantedName)) {
        throw new SetupError(`原代理来源 ${pinnedResolved.def.appName} 中已不存在出口节点「${wantedName}」，已保留旧快照，请重新选择出口`);
      }
      picked = pinnedResolved;
    } else {
      picked = resolvedSources.find((s) =>
        findSelectedExitNode(s.usable, wantedName)
      ) || resolvedSources[0];
    }

    chosenConfigPath = picked.configPath;
    sourceApp = picked.def.appId;
    sourceLabel = picked.def.appName;
    parsed = {
      proxies: picked.proxies,
      proxyServerNameserver: picked.proxyServerNameserver
    };
  }

  const allProxies = Array.isArray(parsed.proxies) ? parsed.proxies : [];
  const residentialNode = findSelectedExitNode(allProxies, wantedName);
  if (!residentialNode) {
    throw new SetupError(`未在 ${sourceLabel} 中找到家宽出口节点「${wantedName}」`);
  }
  if (singleProxy && residentialNode["dialer-proxy"]) {
    throw new SetupError("所选节点依赖前置代理，不能作为普通单代理出口");
  }

  const resName = wantedName;
  const relayNodes = [];
  const seenNames = new Set([resName]);

  for (const rawNode of singleProxy ? [] : allProxies) {
    if (!isUsableProxyNode(rawNode)) continue;
    const name = String(rawNode.name || "").trim();
    if (name === resName || seenNames.has(name)) continue;
    if (rawNode["dialer-proxy"]) continue; // prevent circular chains or broken group references
    const clean = { ...rawNode, name };
    delete clean["interface-name"];
    relayNodes.push(clean);
    seenNames.add(name);
  }

  if (!singleProxy && relayNodes.length === 0) {
    throw new SetupError(`${sourceLabel} 当前配置中没有可用的前置中转节点，请切换到包含可用节点的订阅后再同步`);
  }

  const cleanResidential = { ...residentialNode, name: resName };
  delete cleanResidential["interface-name"];
  cleanResidential.udp = false;

  const nodeResolvers = [];
  if (Array.isArray(parsed.proxyServerNameserver)) {
    for (const item of parsed.proxyServerNameserver) {
      if (typeof item === "string" && /^https:\/\/[^#\s]+$/i.test(item.trim())) {
        nodeResolvers.push(item.trim());
      }
    }
  }

  return {
    version: 1,
    importedAt: new Date().toISOString(),
    source: chosenConfigPath,
    sourceApp,
    singleProxy: Boolean(singleProxy),
    relayCount: relayNodes.length,
    relayNodes,
    residentialNode: cleanResidential,
    residentialServerMasked: maskServerHost(cleanResidential.server),
    nodeResolvers: nodeResolvers.slice(0, 4)
  };
}
