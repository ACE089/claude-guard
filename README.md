# ClaudeGuard

ClaudeGuard 是 macOS 上的本地 Claude 代理网关，由 Node.js 引擎、独立的 Mihomo 核心和原生 macOS 控制面板组成。受保护的 Claude 请求需要通过出口校验并持有有效租约。校验失败或租约过期时，网关会阻止这些请求。

项目采用 [GPL-3.0](LICENSE)。首次使用请先阅读[出口设置](#首次设置)和[数据位置与隐私](#数据位置与隐私)。

## 从源码构建

构建前请准备以下环境。

- macOS 13 或更新版本，已安装 Xcode 命令行工具（`xcode-select --install`）。
- Node.js 22.13 或更新版本。Node.js 是外部依赖，不随应用分发，用户机器上需要自行安装。

```sh
node --check engine/guard-engine.mjs
node --check ui/app.js
node --test tests/*.test.mjs
swiftc -typecheck macos/main.swift
bash -n build.sh
./build.sh        # 仅在 ClaudeGuard 没有运行时执行
```

`./build.sh` 会在 `dist/build.XXXXXXXX/ClaudeGuard.app` 生成一个新的、使用临时（ad hoc）签名的应用包，从不覆盖已有的包，签名失败会让脚本失败。请不要在 ClaudeGuard 正在运行时执行，也不要启动第二个引擎实例，以免覆盖正在使用的会话令牌并占用端口。

## 首次设置

首次打开且没有配置时，按出口向导完成设置。

1. 可以读取本机代理客户端的配置、导入本地 YAML 文件、手动填写 HTTP/SOCKS5 代理，或使用本机已有的代理服务。
2. 选好出口节点后，选择**普通代理**（只经过所选节点）或**链式代理**（先经中转节点，再到出口节点）。手动和本机代理只能使用普通代理。
3. 选择出口策略（静态 IP 锚定或动态非大陆），点“验证并保存”。保存前会真实启动独立核心并通过双源校验出口。失败时保留原配置。
4. 通过校验后闸门仍会等待正常的租约续期才开放。

## 本机模式与保护模式

Helm 的本机模式直接使用本机 Claude CLI。启用保护模式后，Helm 会在启动 Claude 前检查网关。网关不可用、闸门关闭、未选出口或缺少 CLI 时，启动会被阻止。通过 Helm 启动的保护模式登录也需要闸门开放，并可使用单独的 Claude 配置目录。

### 哪些请求会直连？

- 自定义模型端点可通过 `directDomains` 指定由网关在本机直连。这些请求仍须通过保留地址、WebRTC 和闸门检查。若同时命中 `chainDomains`，优先使用代理出口。直连规则会匹配所填域名和它的子域名。
- 「仅允许回环 MCP」单独控制本机回环地址的访问。启用后，回环请求可在出口闸门检查之前直连本机服务。

## 可选集成

以下操作会影响其他应用或系统设置。启用前请先了解如何恢复。

- 修改 Clash Verge 的 `Script.js` 规则（文件不存在时按钮不可用）。ClaudeGuard 不会自动撤销这类修改，保存前请先手动备份该文件。
- 为 Edge 或 Chrome 写入 WebRTC 策略（记录原值，只在设置仍是 ClaudeGuard 写入的值时恢复）。
- 在 `~/.zshrc` 中写入 `claudeg` 函数块（仅限 zsh）。其他 shell 请使用界面里的启动命令。
- 宿主机连接自动断开（默认关闭）。被断开的连接无法恢复，关闭开关只会停止之后的断开。

## 环境变量

| 变量 | 作用 |
| --- | --- |
| `CLAUDE_GUARD_UI_PORT` / `_PROXY_PORT` / `_CORE_PORT` | 界面、网关、独立核心端口，1–65535 的十进制数且互不相同。默认 17900 / 17899 / 17898，无效时拒绝启动。 |
| `CLAUDE_GUARD_NODE_BIN` | 启动器使用的 `node` 绝对路径。否则查找 PATH 中的绝对目录及常见位置。 |
| `CLAUDE_GUARD_CLAUDE_BIN` | 指定 `claude` 的绝对路径。 |
| `CLAUDE_GUARD_MIHOMO_BIN` | 指定 Mihomo 内核的绝对路径（相对路径会被忽略）。 |
| `CLAUDE_GUARD_APPS_DIR` | 查找 Chrome、Edge、Claude、Helm 等应用时优先搜索的目录。 |

时区取出口时区，缺失时取系统时区。启动 Claude 时，语言取有效的 `LANG` 或系统语言。DNS 和地区策略不随这些变量改变。从 Finder 启动的应用不会继承终端里设置的环境变量。

## 数据位置与隐私

- 状态保存在 `~/Library/Application Support/ClaudeGuard/`，含 `config.json`、`events.json`、`session.token`、`isolated-core/`（节点快照与核心配置）、`kernel/`（内置内核）、`browser-profile/`、`launchers/`、`host-settings.json`（宿主机改动的恢复记录）。文件按仅当前用户可读写的权限创建。
- 事件日志、诊断和公开状态在返回或保存前会尽量隐藏路径、凭据、UUID、IP 和节点名。配置和状态里仍可能包含所选节点、本机路径，以及未打码时的 IP。节点快照含服务器地址和凭据，只应留在状态目录中。
- 需要求助或报告问题时，只分享界面的“复制安全摘要”，不要分享日志、配置文件或快照。
- 出口校验会访问 `1.1.1.1`、`ipv4.geojs.io`、`ipwho.is`、`ipinfo.io` 和 `claude.ai`。内核从 GitHub 发布页下载，并在解压前核对固定的 SHA-256。独立核心使用 `1.1.1.1`、`8.8.8.8`、`223.5.5.5`、`119.29.29.29` 解析域名。ClaudeGuard 本身不含遥测。

## 迁移、重置与卸载

- 升级时可覆盖安装。旧版没有版本号的配置会被识别并迁移，未知字段保留。损坏或版本不受支持的配置会阻断闸门并提示恢复，不会被覆盖。
- 重置或卸载前，请先在 ClaudeGuard 仍在运行时恢复宿主机改动。在界面里撤销 `~/.zshrc` 写入，恢复 Edge、Chrome 的 WebRTC 设置。`Script.js` 的修改需自行用备份还原。恢复记录保存在状态目录的 `host-settings.json` 中，所以这一步必须在退出和备份之前完成。
- 然后退出 ClaudeGuard，把整个状态目录备份到安全位置（其中含节点凭据和会话令牌，请妥善保管）。不要立即删除状态目录。
- 要重置应用，请在确认备份和恢复无误后移走状态目录。重新打开时会进入首次向导。
- 要卸载应用，请在完成恢复和备份后删除应用包。状态目录不会自动删除。

## 常见问题

- 启动器提示端口被占用或无效时，请修改端口环境变量，三者必须互不相同。
- 如果找不到 Node.js，请安装 Node.js 22.13+，或设置 `CLAUDE_GUARD_NODE_BIN`。
- 如果向导里没有节点，请检查 YAML 文件。导入时只解析静态 `proxies`，仅有 `proxy-providers` 的配置不会拉取远程订阅，请导出包含节点的完整配置。

## 已知限制

仅支持 macOS。内置内核仅覆盖 arm64 和 x86_64。自动写入的 shell 配置只有 zsh。Node.js 为外部依赖。应用只使用临时签名，对外分发的签名由所有者另行处理。

## 语言与平台 / Language and platforms

在「配置 → 界面语言」中选择简体中文、英语、日语或韩语，控制面板和原生菜单会采用相同的选择。默认跟随系统，未匹配时使用简体中文。节点名称和原始日志保留原文。

ClaudeGuard supports Simplified Chinese, English, Japanese and Korean. The control panel and native menus share the same language preference.

| 平台 | 状态 |
| --- | --- |
| macOS 13+，Apple 芯片（arm64） | 开发与测试覆盖的平台 |
| macOS 13+，Intel（x86_64） | 本地已对启动器做 `swiftc -target x86_64-apple-macosx13.0 -typecheck`，未在真机上运行或打包验证。内置内核资产有 x86_64 版本 |
| Windows、Linux | 不支持 |

启动器是 Swift（AppKit、WebKit）程序，进程管理用 macOS 的 `open` 和 Terminal.app。网络与系统探测依赖 `scutil`、`ifconfig`、`netstat`、`defaults` 和 `osascript`。路径使用 `~/Library/Application Support` 和 `/Applications`。独立核心的内置内核只提供 darwin 资产。自动写入的 shell 配置只覆盖 zsh。打包由 `build.sh` 生成 `.app` 并做临时签名。

## 许可证

本项目采用 [GNU General Public License v3.0](LICENSE)（GPL-3.0）开源许可。内置数据 `engine/data/mainland-ipv4.txt` 遵循 MIT License（归属见 [engine/data/LICENSE](engine/data/LICENSE) 与 [engine/data/README.md](engine/data/README.md)）。

另见 [SECURITY.md](SECURITY.md)、[RELEASE.md](RELEASE.md) 和 [engine/data/README.md](engine/data/README.md)。
