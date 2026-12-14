import fs from "node:fs";

import { writePrivateFile } from "./config-store.mjs";

export const SHELL_MARKER_START = "# >>> ClaudeGuard alias >>>";
export const SHELL_MARKER_END = "# <<< ClaudeGuard alias <<<";
export const MANAGED_WEBRTC_VALUE = "disable_non_proxied_udp";

export class HostSettingsError extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

const LEGACY_RECOVERY =
  "如需清理旧版本写入的配置，请手动删除 ~/.zshrc 中 “# >>> ClaudeGuard alias >>>” 与 “# <<< ClaudeGuard alias <<<” 两行及其之间的内容。";

function countOf(content, needle) {
  return content.split(needle).length - 1;
}

export function editShellBlock(content, installedBlock, nextBlock) {
  const markerCount = countOf(content, SHELL_MARKER_START) + countOf(content, SHELL_MARKER_END);
  if (!installedBlock) {
    if (markerCount > 0) {
      throw new HostSettingsError(`~/.zshrc 中已有不是本次记录写入的 ClaudeGuard 配置块，已拒绝修改。${LEGACY_RECOVERY}`, "unmanaged_block");
    }
    if (!nextBlock) return { content, installed: null };
    const separator = content && !content.endsWith("\n") ? "\n" : "";
    return { content: content + separator + nextBlock, installed: separator + nextBlock };
  }
  if (countOf(content, SHELL_MARKER_START) !== 1 || countOf(content, SHELL_MARKER_END) !== 1) {
    throw new HostSettingsError(`~/.zshrc 中的 ClaudeGuard 标记数量异常，已拒绝修改。${LEGACY_RECOVERY}`, "duplicate_markers");
  }
  if (countOf(content, installedBlock) !== 1) {
    throw new HostSettingsError("~/.zshrc 中的 ClaudeGuard 配置块已被手动改动，已拒绝覆盖或删除。请先核对后手动处理。", "block_drifted");
  }
  if (!nextBlock) return { content: content.replace(installedBlock, () => ""), installed: null };
  const separator = installedBlock.slice(0, installedBlock.indexOf(SHELL_MARKER_START));
  return {
    content: content.replace(installedBlock, () => separator + nextBlock),
    installed: separator + nextBlock
  };
}

export function writeHostFile(file, content) {
  let mode = 0o600;
  try {
    const stat = fs.lstatSync(file);
    if (stat.isSymbolicLink()) throw new HostSettingsError("目标文件是符号链接，已拒绝修改。", "symlink");
    if (!stat.isFile()) throw new HostSettingsError("目标不是普通文件，已拒绝修改。", "not_file");
    mode = stat.mode & 0o777;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  writePrivateFile(file, content, mode);
}

export function browserPolicyChange(current, record, enabled) {
  if (typeof enabled !== "boolean") throw new HostSettingsError("必须明确选择启用或恢复。", "invalid_request");
  if (current !== null && typeof current !== "string") {
    throw new HostSettingsError("浏览器当前设置无法识别，已拒绝修改。", "invalid_request");
  }
  if (record !== null && (typeof record !== "object" || Array.isArray(record) || record.managed !== MANAGED_WEBRTC_VALUE ||
      !(record.previous === null || typeof record.previous === "string"))) {
    throw new HostSettingsError("宿主机设置记录无效，已拒绝修改。", "invalid_record");
  }
  const value = current;
  if (enabled) {
    if (record) {
      if (value !== MANAGED_WEBRTC_VALUE) {
        throw new HostSettingsError("浏览器设置在 ClaudeGuard 写入后已被改动，已拒绝覆盖。", "drifted");
      }
      return { action: "noop", value: null, record };
    }
    if (value === MANAGED_WEBRTC_VALUE) return { action: "noop", value: null, record: null };
    return {
      action: "write",
      value: MANAGED_WEBRTC_VALUE,
      record: { previous: value, managed: MANAGED_WEBRTC_VALUE }
    };
  }
  if (!record) {
    throw new HostSettingsError("该浏览器设置不是由 ClaudeGuard 写入的，不会修改。", "unowned");
  }
  if (value !== record.managed) {
    throw new HostSettingsError("浏览器设置在 ClaudeGuard 写入后已被改动，已拒绝恢复覆盖。", "drifted");
  }
  return record.previous === null
    ? { action: "delete", value: null, record: null }
    : { action: "write", value: record.previous, record: null };
}
