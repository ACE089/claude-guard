# ClaudeGuard

ClaudeGuard 是 macOS 上的本机“失败即关闭”代理网关，为 Claude 流量提供固定出口：网关只在出口通过校验、租约有效时放行，否则一律拒绝。它包含一个 Node 引擎、一个 Mihomo 独立核心和一个原生 macOS 启动器窗口。

本仓库目前没有许可证文件，授权方式由所有者选定后才会添加（见 [RELEASE.md](RELEASE.md)）。

## 从源码构建

前置条件：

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

`./build.sh` 会在 `dist/build.XXXXXXXX/ClaudeGuard.app` 生成一个新的、使用临时（ad hoc）签名的应用包，从不覆盖已有的包，签名失败会让脚本失败。请不要在 ClaudeGuard 正在运行时执行，也不要启动第二个引擎实例：它会覆盖正在使用的会话令牌并占用端口。

## 首次设置

首次打开且没有配置时，会出现出口向导：

1. 选择代理来源：本机代理客户端的配置、本地 YAML 文件、手动填写的 HTTP/SOCKS5 代理，或本机已有的代理服务。
2. 选择出口节点，并选择网络模式：**普通代理**（只经过所选节点）或**链式代理**（先经中转节点，再到出口节点）。手动和本机代理只能使用普通代理。
3. 选择出口策略（静态 IP 锚定或动态非大陆），点“验证并保存”。保存前会真实启动独立核心并通过双源校验出口；失败时保留原配置。
4. 通过校验后闸门仍会等待正常的租约续期才开放。

## 本机模式与保护模式

ClaudeGuard 只负责保护模式。Helm 等应用在本机模式下完全不会访问它；在保护模式下，网关未运行、闸门关闭、未选出口或 CLI 缺失时会话不会启动，不会静默回退到本机直连。

## 可选集成

下列操作默认不执行，都需要在界面中明确确认，并可撤销：

- 修改 Clash Verge 的 `Script.js` 规则（文件不存在时按钮不可用）。ClaudeGuard 不会自动撤销这类修改，保存前请先手动备份该文件。
- 为 Edge 或 Chrome 写入 WebRTC 策略（记录原值，只在设置仍是 ClaudeGuard 写入的值时恢复）。
- 在 `~/.zshrc` 中写入 `claudeg` 函数块（仅 zsh；其他 shell 请使用界面里的启动命令）。
- 宿主机连接自动断开（默认关闭）。被断开的连接无法恢复，关闭开关只会停止之后的断开。

## 环境变量

| 变量 | 作用 |
| --- | --- |
| `CLAUDE_GUARD_UI_PORT` / `_PROXY_PORT` / `_CORE_PORT` | 界面、网关、独立核心端口，1–65535 的十进制数且互不相同；默认 17900 / 17899 / 17898，无效时拒绝启动。 |
| `CLAUDE_GUARD_NODE_BIN` | 启动器使用的 `node` 绝对路径；否则查找 PATH 中的绝对目录及常见位置。 |
| `CLAUDE_GUARD_CLAUDE_BIN` | 指定 `claude` 的绝对路径。 |
| `CLAUDE_GUARD_MIHOMO_BIN` | 指定 Mihomo 内核的绝对路径（相对路径会被忽略）。 |
| `CLAUDE_GUARD_APPS_DIR` | 查找 Chrome、Edge、Claude、Helm 等应用时优先搜索的目录。 |

时区取出口时区，缺失时取系统时区；语言取有效的 `LANG` 或系统语言。DNS 和地区策略不随这些变量改变。从 Finder 启动的应用不会继承终端里设置的环境变量。

## 数据位置与隐私

- 状态目录：`~/Library/Application Support/ClaudeGuard/`，含 `config.json`、`events.json`、`session.token`、`isolated-core/`（节点快照与核心配置）、`kernel/`（内置内核）、`browser-profile/`、`launchers/`、`host-settings.json`（宿主机改动的恢复记录）。文件按仅当前用户可读写的权限创建。
- 事件日志、诊断和公开状态在返回或保存前会尽量脱敏（路径、凭据、UUID、IP、节点名），但这不是绝对保证：配置和状态里仍可能包含所选节点、本机路径，以及未打码时的 IP。节点快照含服务器地址和凭据，只应留在状态目录中。
- 需要求助或报告问题时，只分享界面的“复制安全摘要”，不要分享日志、配置文件或快照。
- 网络行为：出口校验会访问 `1.1.1.1`、`ipv4.geojs.io`、`ipwho.is`、`ipinfo.io` 和 `claude.ai`；内置内核的下载来自 GitHub 发布页，并在解压前核对固定的 SHA-256；独立核心使用 `1.1.1.1`、`8.8.8.8`、`223.5.5.5`、`119.29.29.29` 解析域名。ClaudeGuard 本身不含遥测。

## 迁移、重置与卸载

- 升级：覆盖安装；旧版没有版本号的配置会被识别并迁移，未知字段保留。损坏或版本不受支持的配置会阻断闸门并提示恢复，不会被覆盖。
- 重置或卸载前，请先在 ClaudeGuard 仍在运行时恢复宿主机改动：在界面里撤销 `~/.zshrc` 写入，恢复 Edge、Chrome 的 WebRTC 设置；`Script.js` 的修改需自行用备份还原。恢复记录保存在状态目录的 `host-settings.json` 中，所以这一步必须在退出和备份之前完成。
- 然后退出 ClaudeGuard，把整个状态目录备份到安全位置（其中含节点凭据和会话令牌，请妥善保管）。不要立即删除状态目录。
- 重置：确认备份和恢复无误后，再按需要移走状态目录，重新打开会进入首次向导。
- 卸载：完成上面的恢复和备份后删除应用包；状态目录不会自动删除。

## 常见问题

- 启动器提示端口被占用或无效：修改端口环境变量，三者必须互不相同。
- 提示找不到 Node.js：安装 Node.js 22.13+，或设置 `CLAUDE_GUARD_NODE_BIN`。
- 向导里没有节点：本地 YAML 只解析静态 `proxies`，仅有 `proxy-providers` 的配置不会拉取远程订阅，请导出包含节点的完整配置。

## 已知限制

仅支持 macOS；内置内核仅覆盖 arm64 和 x86_64；自动写入的 shell 配置只有 zsh；Node.js 为外部依赖；应用只使用临时签名，对外分发的签名由所有者另行处理。

## 语言与平台 / Language and platforms

界面以中文为主。当 macOS 网页视图的语言是英文（`en`、`en-*`）时，出口向导及其状态、提示和反馈会显示英文；其余界面仍是中文，这不是完整翻译。其他语言一律显示中文，也不会自动修改任何偏好设置。

When the macOS web view language is English, the exit wizard, its statuses, hints and feedback are shown in English. The rest of the interface remains Chinese; this is not a full translation. Other languages show Chinese, and no preference is changed automatically.

| 平台 | 状态 |
| --- | --- |
| macOS 13+，Apple 芯片（arm64） | 开发与测试覆盖的平台 |
| macOS 13+，Intel（x86_64） | 本地已对启动器做 `swiftc -target x86_64-apple-macosx13.0 -typecheck`，未在真机上运行或打包验证；内置内核资产有 x86_64 版本 |
| Windows、Linux | 不支持 |

支持范围外的主要差异：启动器是 Swift（AppKit、WebKit）程序，进程管理用 macOS 的 `open` 和 Terminal.app；网络与系统探测依赖 `scutil`、`ifconfig`、`netstat`、`defaults` 和 `osascript`；路径使用 `~/Library/Application Support` 和 `/Applications`；独立核心的内置内核只提供 darwin 资产；自动写入的 shell 配置只覆盖 zsh；打包由 `build.sh` 生成 `.app` 并做临时签名。

## 许可证

本项目采用 [GNU General Public License v3.0](LICENSE)（GPL-3.0）开源许可。内置数据 `engine/data/mainland-ipv4.txt` 遵循 MIT License（归属见 [engine/data/LICENSE](engine/data/LICENSE) 与 [engine/data/README.md](engine/data/README.md)）。

另见 [SECURITY.md](SECURITY.md)、[RELEASE.md](RELEASE.md) 和 [engine/data/README.md](engine/data/README.md)。
