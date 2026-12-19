import Cocoa
import Darwin
import WebKit

enum GuardLanguage: String, CaseIterable {
    case zhCN = "zh-CN"
    case en = "en"
    case ja = "ja"
    case ko = "ko"

    static func from(systemTag tag: String) -> GuardLanguage? {
        let lower = tag
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "_", with: "-")
            .lowercased()
        if lower == "zh" || lower.hasPrefix("zh-") { return .zhCN }
        if lower == "en" || lower.hasPrefix("en-") { return .en }
        if lower == "ja" || lower.hasPrefix("ja-") { return .ja }
        if lower == "ko" || lower.hasPrefix("ko-") { return .ko }
        return nil
    }

    static func resolveSystem(preferredLanguages: [String] = Locale.preferredLanguages) -> GuardLanguage {
        preferredLanguages.first.flatMap { from(systemTag: $0) } ?? .zhCN
    }
}

enum GuardLanguagePreference: String {
    case system = "system"
    case zhCN = "zh-CN"
    case en = "en"
    case ja = "ja"
    case ko = "ko"

    var fixedLanguage: GuardLanguage? {
        GuardLanguage(rawValue: rawValue)
    }
}

struct GuardLanguageUpdate {
    let preference: GuardLanguagePreference
    let language: GuardLanguage

    static func parse(_ body: Any) -> GuardLanguageUpdate? {
        guard let dict = body as? [String: Any],
              let prefRaw = dict["preference"] as? String,
              let langRaw = dict["language"] as? String,
              let preference = GuardLanguagePreference(rawValue: prefRaw),
              let language = GuardLanguage(rawValue: langRaw) else {
            return nil
        }
        if let fixed = preference.fixedLanguage, fixed != language {
            return nil
        }
        return GuardLanguageUpdate(preference: preference, language: language)
    }
}

final class GuardLocalizer {
    static let preferenceDefaultsKey = "ClaudeGuardLanguagePreference"
    static let messageHandlerName = "guardLanguage"

    // Centralized translations keyed directly by the Simplified Chinese source text.
    private static let translations: [GuardLanguage: [String: String]] = [
        .en: [
            "{name} 必须是 1 到 65535 之间的十进制端口": "{name} must be a decimal port between 1 and 65535",
            "端口配置无效": "Invalid port configuration",
            "ClaudeGuard 的界面、网关和独立核心端口不能相同": "ClaudeGuard UI, proxy, and isolated core ports must all be distinct",
            "ClaudeGuard 端口配置无效": "Invalid ClaudeGuard port configuration",
            "请检查 CLAUDE_GUARD_*_PORT 环境变量。": "Please check the CLAUDE_GUARD_*_PORT environment variables.",
            "退出": "Quit",
            "ClaudeGuard 守卫运行中": "ClaudeGuard is running",
            "状态：正在初始化独立核心...": "Status: Initializing isolated core...",
            "显示 ClaudeGuard 窗口": "Show ClaudeGuard Window",
            "一键启动 Claude Code": "Launch Claude Code",
            "启动隔离浏览器 (claude.ai)": "Launch Isolated Browser (claude.ai)",
            "紧急暂停外网（熔断）": "Emergency Pause (Kill Switch)",
            "彻底退出 ClaudeGuard": "Quit ClaudeGuard",
            "状态：已紧急暂停（Fail-Closed）": "Status: Emergency pause (fail-closed)",
            "恢复外网放行": "Resume External Traffic",
            "ClaudeGuard：已暂停外网": "ClaudeGuard: External traffic paused",
            "独立核心": "Isolated core",
            "状态：已放行 · {country} · {core} · 租约 {seconds}s": "Status: Allowed · {country} · {core} · Lease {seconds}s",
            "ClaudeGuard：保护中（{country}）": "ClaudeGuard: Protecting ({country})",
            "状态：闸门已阻断（Fail-Closed）": "Status: Gate Blocked (Fail-Closed)",
            "ClaudeGuard：闸门关闭": "ClaudeGuard: Gate closed",
            "关于 ClaudeGuard": "About ClaudeGuard",
            "隐藏 ClaudeGuard": "Hide ClaudeGuard",
            "编辑": "Edit",
            "剪切": "Cut",
            "拷贝": "Copy",
            "粘贴": "Paste",
            "全选": "Select All",
            "窗口": "Window",
            "隐藏窗口（后台常驻）": "Hide Window (Keep Running)",
            "最小化": "Minimize",
            "重试": "Retry",
            "无法定位应用资源": "Unable to locate app resources",
            "请重新安装 ClaudeGuard 后再打开。": "Please reinstall ClaudeGuard and open it again.",
            "找不到 ClaudeGuard 引擎": "ClaudeGuard engine not found",
            "应用包缺少 engine/guard-engine.mjs，请重新安装 ClaudeGuard。": "The app bundle is missing engine/guard-engine.mjs. Please reinstall ClaudeGuard.",
            "未找到 Node.js": "Node.js not found",
            "ClaudeGuard 需要 Node.js。请安装后点击重试，或用 CLAUDE_GUARD_NODE_BIN 指定 node 的绝对路径（已检查 PATH、~/.local/bin、/opt/homebrew/bin、/usr/local/bin 和 /usr/bin）。": "ClaudeGuard requires Node.js. Install it and click Retry, or set CLAUDE_GUARD_NODE_BIN to an absolute node path (checked PATH, ~/.local/bin, /opt/homebrew/bin, /usr/local/bin, and /usr/bin).",
            "CLAUDE_GUARD_NODE_BIN 指定的路径不是可执行的绝对路径：{path}": "CLAUDE_GUARD_NODE_BIN is not an executable absolute path: {path}",
            "、": ", ",
            "本机端口被占用": "Local ports are in use",
            "端口 {ports} 已被其他程序占用，ClaudeGuard 无法启动。请关闭占用这些端口的程序后重试。": "Port(s) in use: {ports}. ClaudeGuard cannot start. Close the processes using them and retry.",
            "引擎启动失败": "Engine failed to start",
            "无法启动 Node.js 引擎：{error}": "Unable to start the Node.js engine: {error}",
            "ClaudeGuard 引擎未能启动": "ClaudeGuard engine did not start",
            "引擎进程已退出（状态码 {status}）。请确认 Node.js 可用、本机端口 {ports} 未被占用后重试。": "The engine process exited (status {status}). Verify that Node.js is available and local ports {ports} are free, then retry.",
            "引擎在预期时间内没有就绪。请确认 Node.js 可用、本机端口 {ports} 未被占用后重试。": "The engine did not become ready in time. Verify that Node.js is available and local ports {ports} are free, then retry.",
            "请按提示重试，或退出后重新打开。": "Follow the prompt to retry, or quit and reopen the app."
        ],
        .ja: [
            "{name} 必须是 1 到 65535 之间的十进制端口": "{name} は 1 から 65535 までの 10 進数ポート番号である必要があります",
            "端口配置无效": "ポート設定が無効です",
            "ClaudeGuard 的界面、网关和独立核心端口不能相同": "ClaudeGuard の UI、プロキシ、独立コアのポートは互いに異なる必要があります",
            "ClaudeGuard 端口配置无效": "ClaudeGuard のポート設定が無効です",
            "请检查 CLAUDE_GUARD_*_PORT 环境变量。": "CLAUDE_GUARD_*_PORT 環境変数を確認してください。",
            "退出": "終了",
            "ClaudeGuard 守卫运行中": "ClaudeGuard ガード稼働中",
            "状态：正在初始化独立核心...": "状態：独立コアを初期化しています...",
            "显示 ClaudeGuard 窗口": "ClaudeGuard ウインドウを表示",
            "一键启动 Claude Code": "Claude Code を起動",
            "启动隔离浏览器 (claude.ai)": "隔離ブラウザを起動 (claude.ai)",
            "紧急暂停外网（熔断）": "外部通信を緊急停止（遮断）",
            "彻底退出 ClaudeGuard": "ClaudeGuard を完全に終了",
            "状态：已紧急暂停（Fail-Closed）": "状態：緊急停止中（Fail-Closed）",
            "恢复外网放行": "外部通信を再開",
            "ClaudeGuard：已暂停外网": "ClaudeGuard：外部通信を一時停止中",
            "独立核心": "独立コア",
            "状态：已放行 · {country} · {core} · 租约 {seconds}s": "状態：許可中 · {country} · {core} · リース {seconds}s",
            "ClaudeGuard：保护中（{country}）": "ClaudeGuard：保護中（{country}）",
            "状态：闸门已阻断（Fail-Closed）": "状態：ゲート遮断中（Fail-Closed）",
            "ClaudeGuard：闸门关闭": "ClaudeGuard：ゲート閉鎖中",
            "关于 ClaudeGuard": "ClaudeGuard について",
            "隐藏 ClaudeGuard": "ClaudeGuard を隠す",
            "编辑": "編集",
            "剪切": "カット",
            "拷贝": "コピー",
            "粘贴": "ペースト",
            "全选": "すべてを選択",
            "窗口": "ウインドウ",
            "隐藏窗口（后台常驻）": "ウインドウを隠す（バックグラウンド常駐）",
            "最小化": "しまう",
            "重试": "再試行",
            "无法定位应用资源": "アプリのリソースが見つかりません",
            "请重新安装 ClaudeGuard 后再打开。": "ClaudeGuard を再インストールしてからもう一度開いてください。",
            "找不到 ClaudeGuard 引擎": "ClaudeGuard エンジンが見つかりません",
            "应用包缺少 engine/guard-engine.mjs，请重新安装 ClaudeGuard。": "アプリバンドルに engine/guard-engine.mjs が含まれていません。ClaudeGuard を再インストールしてください。",
            "未找到 Node.js": "Node.js が見つかりません",
            "ClaudeGuard 需要 Node.js。请安装后点击重试，或用 CLAUDE_GUARD_NODE_BIN 指定 node 的绝对路径（已检查 PATH、~/.local/bin、/opt/homebrew/bin、/usr/local/bin 和 /usr/bin）。": "ClaudeGuard には Node.js が必要です。インストール後に「再試行」をクリックするか、CLAUDE_GUARD_NODE_BIN に node の絶対パスを指定してください（PATH、~/.local/bin、/opt/homebrew/bin、/usr/local/bin、/usr/bin を確認済み）。",
            "CLAUDE_GUARD_NODE_BIN 指定的路径不是可执行的绝对路径：{path}": "CLAUDE_GUARD_NODE_BIN に指定されたパスは実行可能な絶対パスではありません：{path}",
            "、": "、",
            "本机端口被占用": "ローカルポートが使用中です",
            "端口 {ports} 已被其他程序占用，ClaudeGuard 无法启动。请关闭占用这些端口的程序后重试。": "ポート {ports} は他のプロセスで使用されているため、ClaudeGuard を起動できません。使用中のアプリを終了してから再試行してください。",
            "引擎启动失败": "エンジンの起動に失敗しました",
            "无法启动 Node.js 引擎：{error}": "Node.js エンジンを起動できません：{error}",
            "ClaudeGuard 引擎未能启动": "ClaudeGuard エンジンを起動できませんでした",
            "引擎进程已退出（状态码 {status}）。请确认 Node.js 可用、本机端口 {ports} 未被占用后重试。": "エンジンプロセスが終了しました（終了コード {status}）。Node.js が利用可能で、ローカルポート {ports} が空いていることを確認してから再試行してください。",
            "引擎在预期时间内没有就绪。请确认 Node.js 可用、本机端口 {ports} 未被占用后重试。": "エンジンが制限時間内に準備完了になりませんでした。Node.js が利用可能で、ローカルポート {ports} が空いていることを確認してから再試行してください。",
            "请按提示重试，或退出后重新打开。": "案内に従って再試行するか、終了してからもう一度開いてください。"
        ],
        .ko: [
            "{name} 必须是 1 到 65535 之间的十进制端口": "{name} 값은 1~65535 사이의 10진수 포트여야 합니다",
            "端口配置无效": "포트 구성이 잘못되었습니다",
            "ClaudeGuard 的界面、网关和独立核心端口不能相同": "ClaudeGuard의 UI, 프록시, 독립 코어 포트는 서로 달라야 합니다",
            "ClaudeGuard 端口配置无效": "ClaudeGuard 포트 구성이 잘못되었습니다",
            "请检查 CLAUDE_GUARD_*_PORT 环境变量。": "CLAUDE_GUARD_*_PORT 환경 변수를 확인하세요.",
            "退出": "종료",
            "ClaudeGuard 守卫运行中": "ClaudeGuard 가드 실행 중",
            "状态：正在初始化独立核心...": "상태: 독립 코어 초기화 중...",
            "显示 ClaudeGuard 窗口": "ClaudeGuard 윈도우 표시",
            "一键启动 Claude Code": "Claude Code 실행",
            "启动隔离浏览器 (claude.ai)": "격리 브라우저 실행 (claude.ai)",
            "紧急暂停外网（熔断）": "외부 통신 긴급 일시정지 (차단)",
            "彻底退出 ClaudeGuard": "ClaudeGuard 완전 종료",
            "状态：已紧急暂停（Fail-Closed）": "상태: 긴급 일시정지됨 (Fail-Closed)",
            "恢复外网放行": "외부 통신 재개",
            "ClaudeGuard：已暂停外网": "ClaudeGuard: 외부 통신 일시정지됨",
            "独立核心": "독립 코어",
            "状态：已放行 · {country} · {core} · 租约 {seconds}s": "상태: 허용됨 · {country} · {core} · 임대 {seconds}s",
            "ClaudeGuard：保护中（{country}）": "ClaudeGuard: 보호 중 ({country})",
            "状态：闸门已阻断（Fail-Closed）": "상태: 게이트 차단됨 (Fail-Closed)",
            "ClaudeGuard：闸门关闭": "ClaudeGuard: 게이트 닫힘",
            "关于 ClaudeGuard": "ClaudeGuard에 관하여",
            "隐藏 ClaudeGuard": "ClaudeGuard 가리기",
            "编辑": "편집",
            "剪切": "오려두기",
            "拷贝": "복사하기",
            "粘贴": "붙이기",
            "全选": "전체 선택",
            "窗口": "윈도우",
            "隐藏窗口（后台常驻）": "윈도우 가리기 (백그라운드 유지)",
            "最小化": "최소화",
            "重试": "다시 시도",
            "无法定位应用资源": "앱 리소스를 찾을 수 없습니다",
            "请重新安装 ClaudeGuard 后再打开。": "ClaudeGuard를 다시 설치한 후 열어 주세요.",
            "找不到 ClaudeGuard 引擎": "ClaudeGuard 엔진을 찾을 수 없습니다",
            "应用包缺少 engine/guard-engine.mjs，请重新安装 ClaudeGuard。": "앱 번들에 engine/guard-engine.mjs가 없습니다. ClaudeGuard를 다시 설치해 주세요.",
            "未找到 Node.js": "Node.js를 찾을 수 없습니다",
            "ClaudeGuard 需要 Node.js。请安装后点击重试，或用 CLAUDE_GUARD_NODE_BIN 指定 node 的绝对路径（已检查 PATH、~/.local/bin、/opt/homebrew/bin、/usr/local/bin 和 /usr/bin）。": "ClaudeGuard에는 Node.js가 필요합니다. 설치 후 다시 시도를 클릭하거나 CLAUDE_GUARD_NODE_BIN에 node의 절대 경로를 지정하세요(PATH, ~/.local/bin, /opt/homebrew/bin, /usr/local/bin, /usr/bin 확인함).",
            "CLAUDE_GUARD_NODE_BIN 指定的路径不是可执行的绝对路径：{path}": "CLAUDE_GUARD_NODE_BIN에 지정된 경로는 실행 가능한 절대 경로가 아닙니다: {path}",
            "、": ", ",
            "本机端口被占用": "로컬 포트가 사용 중입니다",
            "端口 {ports} 已被其他程序占用，ClaudeGuard 无法启动。请关闭占用这些端口的程序后重试。": "포트({ports})가 다른 프로그램에서 사용 중이어서 ClaudeGuard를 시작할 수 없습니다. 해당 포트를 사용하는 프로그램을 종료한 후 다시 시도하세요.",
            "引擎启动失败": "엔진 시작 실패",
            "无法启动 Node.js 引擎：{error}": "Node.js 엔진을 시작할 수 없습니다: {error}",
            "ClaudeGuard 引擎未能启动": "ClaudeGuard 엔진을 시작하지 못했습니다",
            "引擎进程已退出（状态码 {status}）。请确认 Node.js 可用、本机端口 {ports} 未被占用后重试。": "엔진 프로세스가 종료되었습니다(상태 코드 {status}). Node.js를 사용할 수 있고 로컬 포트({ports})가 비어 있는지 확인한 후 다시 시도하세요.",
            "引擎在预期时间内没有就绪。请确认 Node.js 可用、本机端口 {ports} 未被占用后重试。": "엔진이 제한 시간 내에 준비되지 않았습니다. Node.js를 사용할 수 있고 로컬 포트({ports})가 비어 있는지 확인한 후 다시 시도하세요.",
            "请按提示重试，或退出后重新打开。": "안내에 따라 다시 시도하거나 종료 후 다시 열어 주세요."
        ]
    ]

    private let defaults: UserDefaults
    var preference: GuardLanguagePreference
    var language: GuardLanguage

    init(defaults: UserDefaults = .standard, preferredLanguages: [String] = Locale.preferredLanguages) {
        self.defaults = defaults
        let saved = defaults.string(forKey: Self.preferenceDefaultsKey)
            .flatMap(GuardLanguagePreference.init(rawValue:)) ?? .system
        self.preference = saved
        self.language = saved.fixedLanguage ?? GuardLanguage.resolveSystem(preferredLanguages: preferredLanguages)
    }

    func apply(_ update: GuardLanguageUpdate) -> Bool {
        defaults.set(update.preference.rawValue, forKey: Self.preferenceDefaultsKey)
        let changed = preference != update.preference || language != update.language
        preference = update.preference
        language = update.language
        return changed
    }

    func t(_ source: String, _ values: [String: String] = [:]) -> String {
        let template = language == .zhCN ? source : (Self.translations[language]?[source] ?? source)
        return Self.interpolate(template, values)
    }

    static func defaultPort(for scheme: String) -> Int? {
        switch scheme.lowercased() {
        case "http": return 80
        case "https": return 443
        default: return nil
        }
    }

    static func isTrustedOrigin(_ origin: WKSecurityOrigin, matching expectedURL: URL) -> Bool {
        guard let expectedScheme = expectedURL.scheme?.lowercased(),
              let expectedHost = expectedURL.host?.lowercased(),
              let expectedPort = expectedURL.port ?? defaultPort(for: expectedScheme) else {
            return false
        }
        let actualScheme = origin.protocol.lowercased()
        let actualHost = origin.host.lowercased()
        let actualPort = origin.port == 0 ? defaultPort(for: actualScheme) : origin.port
        return actualScheme == expectedScheme
            && actualHost == expectedHost
            && actualPort == expectedPort
    }

    static func escapeHTML(_ text: String) -> String {
        text.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&#39;")
    }

    private static func interpolate(_ template: String, _ values: [String: String]) -> String {
        guard !values.isEmpty else { return template }
        var result = ""
        result.reserveCapacity(template.count)
        var index = template.startIndex
        while index < template.endIndex {
            if template[index] == "{",
               let close = template[template.index(after: index)...].firstIndex(of: "}") {
                let name = String(template[template.index(after: index)..<close])
                if let replacement = values[name] {
                    result.append(replacement)
                    index = template.index(after: close)
                    continue
                }
            }
            result.append(template[index])
            index = template.index(after: index)
        }
        return result
    }
}

struct TrayStatusSnapshot {
    let paused: Bool
    let gateOpen: Bool
    let country: String
    let iface: String
    let leaseRem: Int
}

struct GuardPorts {
    let ui: UInt16
    let proxy: UInt16
    let core: UInt16

    static let defaults = GuardPorts(ui: 17900, proxy: 17899, core: 17898)

    // Mirrors engine/runtime-paths.mjs resolvePorts(): decimal 1...65535, all distinct.
    static func parse(_ env: [String: String], localizer: GuardLocalizer = GuardLocalizer()) -> (ports: GuardPorts?, error: String?) {
        func read(_ name: String, _ fallback: UInt16) -> (UInt16?, String?) {
            guard let raw = env[name] else { return (fallback, nil) }
            guard !raw.isEmpty, raw.allSatisfy({ $0.isASCII && $0.isNumber }), raw.count <= 5,
                  let value = UInt16(raw), value >= 1 else {
                return (nil, localizer.t("{name} 必须是 1 到 65535 之间的十进制端口", ["name": name]))
            }
            return (value, nil)
        }
        let ui = read("CLAUDE_GUARD_UI_PORT", defaults.ui)
        let proxy = read("CLAUDE_GUARD_PROXY_PORT", defaults.proxy)
        let core = read("CLAUDE_GUARD_CORE_PORT", defaults.core)
        if let error = ui.1 ?? proxy.1 ?? core.1 { return (nil, error) }
        guard let u = ui.0, let p = proxy.0, let c = core.0 else { return (nil, localizer.t("端口配置无效")) }
        if Set([u, p, c]).count != 3 { return (nil, localizer.t("ClaudeGuard 的界面、网关和独立核心端口不能相同")) }
        return (GuardPorts(ui: u, proxy: p, core: c), nil)
    }
}

class GuardWebView: WKWebView {
    override var mouseDownCanMoveWindow: Bool {
        return true
    }
}

class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKScriptMessageHandler {
    var window: NSWindow!
    var webView: GuardWebView!
    var engineProcess: Process?
    var statusItem: NSStatusItem!
    var statusSummaryItem: NSMenuItem!
    var statusShowItem: NSMenuItem!
    var statusCliItem: NSMenuItem!
    var statusBrowserItem: NSMenuItem!
    var pauseToggleItem: NSMenuItem!
    var statusQuitItem: NSMenuItem!
    var statusTimer: Timer?
    var isPaused = false
    var lastTrayStatus: TrayStatusSnapshot?
    let localizer = GuardLocalizer()

    var guardPorts = GuardPorts.defaults
    var apiBase: String { "http://127.0.0.1:\(guardPorts.ui)" }
    var uiURL: URL { URL(string: apiBase + "/")! }
    var healthURL: URL { URL(string: apiBase + "/health")! }
    let tokenPath = NSHomeDirectory() + "/Library/Application Support/ClaudeGuard/session.token"

    func tr(_ source: String, _ values: [String: String] = [:]) -> String {
        localizer.t(source, values)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        setupStatusBar()
        let parsed = GuardPorts.parse(ProcessInfo.processInfo.environment, localizer: localizer)
        guard let ports = parsed.ports else {
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = tr("ClaudeGuard 端口配置无效")
            alert.informativeText = parsed.error ?? tr("请检查 CLAUDE_GUARD_*_PORT 环境变量。")
            alert.addButton(withTitle: tr("退出"))
            NSApp.activate(ignoringOtherApps: true)
            alert.runModal()
            NSApp.terminate(nil)
            return
        }
        guardPorts = ports
        let started = startEngineIfNeeded()
        setupWindow()
        if started {
            waitForEngineAndLoad(retries: 60)
        }
        startStatusPolling()
    }

    // Keep running in macOS menu bar when window is closed!
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        statusTimer?.invalidate()
        webView?.configuration.userContentController.removeScriptMessageHandler(forName: GuardLocalizer.messageHandlerName)
        if let proc = engineProcess, proc.isRunning {
            proc.terminate()
            let deadline = Date().addingTimeInterval(2.0)
            while proc.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.05)
            }
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == GuardLocalizer.messageHandlerName,
              message.webView === webView,
              message.frameInfo.isMainFrame,
              GuardLocalizer.isTrustedOrigin(message.frameInfo.securityOrigin, matching: uiURL),
              let update = GuardLanguageUpdate.parse(message.body) else {
            return
        }
        if localizer.apply(update) {
            updateLocalizedUI()
        }
    }

    func updateLocalizedUI() {
        setupMainMenu()
        updateStatusBarLocalization()
    }

    func readSessionToken() -> String? {
        guard let raw = try? String(contentsOfFile: tokenPath, encoding: .utf8) else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    func callLocalApi(path: String, method: String = "POST", body: [String: Any]? = nil, completion: (([String: Any]?) -> Void)? = nil) {
        guard let token = readSessionToken(),
              let url = URL(string: apiBase + path) else {
            completion?(nil)
            return
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.timeoutInterval = 3.0
        req.setValue(token, forHTTPHeaderField: "X-ClaudeGuard-Token")
        if let body = body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        URLSession.shared.dataTask(with: req) { data, _, _ in
            guard let data = data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                completion?(nil)
                return
            }
            completion?(obj)
        }.resume()
    }

    func setupStatusBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            if let img = NSImage(systemSymbolName: "checkmark.shield", accessibilityDescription: "ClaudeGuard") {
                img.isTemplate = true
                button.image = img
            } else {
                button.title = "CG"
            }
        }

        let menu = NSMenu()
        statusSummaryItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
        statusSummaryItem.isEnabled = false
        menu.addItem(statusSummaryItem)
        menu.addItem(NSMenuItem.separator())

        statusShowItem = NSMenuItem(title: "", action: #selector(showMainWindowAction), keyEquivalent: "")
        statusShowItem.target = self
        menu.addItem(statusShowItem)

        statusCliItem = NSMenuItem(title: "", action: #selector(launchClaudeCodeAction), keyEquivalent: "")
        statusCliItem.target = self
        menu.addItem(statusCliItem)

        statusBrowserItem = NSMenuItem(title: "", action: #selector(launchIsolatedBrowserAction), keyEquivalent: "")
        statusBrowserItem.target = self
        menu.addItem(statusBrowserItem)

        menu.addItem(NSMenuItem.separator())

        pauseToggleItem = NSMenuItem(title: "", action: #selector(togglePauseAction), keyEquivalent: "")
        pauseToggleItem.target = self
        menu.addItem(pauseToggleItem)

        menu.addItem(NSMenuItem.separator())

        statusQuitItem = NSMenuItem(title: "", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(statusQuitItem)

        statusItem.menu = menu
        updateStatusBarLocalization()
    }

    func updateStatusBarLocalization() {
        guard statusItem != nil else { return }
        statusShowItem?.title = tr("显示 ClaudeGuard 窗口")
        statusCliItem?.title = tr("一键启动 Claude Code")
        statusBrowserItem?.title = tr("启动隔离浏览器 (claude.ai)")
        statusQuitItem?.title = tr("彻底退出 ClaudeGuard")
        renderTrayStatus()
    }

    func renderTrayStatus() {
        guard let snapshot = lastTrayStatus else {
            statusSummaryItem?.title = tr("状态：正在初始化独立核心...")
            pauseToggleItem?.title = tr("紧急暂停外网（熔断）")
            statusItem?.button?.toolTip = tr("ClaudeGuard 守卫运行中")
            return
        }
        if snapshot.paused {
            statusSummaryItem?.title = tr("状态：已紧急暂停（Fail-Closed）")
            pauseToggleItem?.title = tr("恢复外网放行")
            updateStatusIcon(symbol: "xmark.shield", tooltip: tr("ClaudeGuard：已暂停外网"))
        } else if snapshot.gateOpen {
            let coreLabel = snapshot.iface.isEmpty ? tr("独立核心") : snapshot.iface
            statusSummaryItem?.title = tr(
                "状态：已放行 · {country} · {core} · 租约 {seconds}s",
                ["country": snapshot.country, "core": coreLabel, "seconds": String(snapshot.leaseRem)]
            )
            pauseToggleItem?.title = tr("紧急暂停外网（熔断）")
            updateStatusIcon(
                symbol: "checkmark.shield",
                tooltip: tr("ClaudeGuard：保护中（{country}）", ["country": snapshot.country])
            )
        } else {
            statusSummaryItem?.title = tr("状态：闸门已阻断（Fail-Closed）")
            pauseToggleItem?.title = tr("紧急暂停外网（熔断）")
            updateStatusIcon(symbol: "exclamationmark.shield", tooltip: tr("ClaudeGuard：闸门关闭"))
        }
    }

    func startStatusPolling() {
        statusTimer = Timer.scheduledTimer(withTimeInterval: 4.0, repeats: true) { [weak self] _ in
            self?.refreshMenuBarState()
        }
    }

    func refreshMenuBarState() {
        callLocalApi(path: "/api/state", method: "GET") { [weak self] state in
            guard let self = self, let state = state else { return }
            let gate = state["gate"] as? [String: Any]
            let gateOpen = (gate?["open"] as? Bool) ?? false
            let config = state["config"] as? [String: Any]
            let paused = (config?["manualPaused"] as? Bool) ?? false
            let core = state["isolatedCore"] as? [String: Any]
            let iface = (core?["physicalInterface"] as? String) ?? ""
            let exitLease = state["exitLease"] as? [String: Any]
            let leaseRem = (exitLease?["leaseRemainingSec"] as? Int) ?? 0
            let obs = exitLease?["obs"] as? [String: Any]
            let country = (obs?["country"] as? String) ?? "-"
            let snapshot = TrayStatusSnapshot(paused: paused, gateOpen: gateOpen, country: country, iface: iface, leaseRem: leaseRem)

            DispatchQueue.main.async {
                self.isPaused = paused
                self.lastTrayStatus = snapshot
                self.renderTrayStatus()
            }
        }
    }

    func updateStatusIcon(symbol: String, tooltip: String) {
        if let button = statusItem.button {
            if let img = NSImage(systemSymbolName: symbol, accessibilityDescription: "ClaudeGuard") {
                img.isTemplate = true
                button.image = img
            }
            button.toolTip = tooltip
        }
    }

    func showMainWindow() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc func showMainWindowAction() {
        showMainWindow()
    }

    @objc func launchClaudeCodeAction() {
        callLocalApi(path: "/api/launch-claude-code", method: "POST", body: [:])
    }

    @objc func launchIsolatedBrowserAction() {
        callLocalApi(path: "/api/launch-isolated-browser", method: "POST", body: [:])
    }

    @objc func togglePauseAction() {
        callLocalApi(path: "/api/pause", method: "POST", body: ["paused": !isPaused]) { [weak self] _ in
            self?.refreshMenuBarState()
        }
    }

    func setupMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)
        let appMenu = NSMenu()
        appMenu.addItem(NSMenuItem(title: tr("关于 ClaudeGuard"), action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: ""))
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(NSMenuItem(title: tr("隐藏 ClaudeGuard"), action: #selector(NSApplication.hide(_:)), keyEquivalent: "h"))
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(NSMenuItem(title: tr("彻底退出 ClaudeGuard"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        appMenuItem.submenu = appMenu

        let editTitle = tr("编辑")
        let editMenuItem = NSMenuItem(title: editTitle, action: nil, keyEquivalent: "")
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: editTitle)
        editMenu.addItem(NSMenuItem(title: tr("剪切"), action: #selector(NSText.cut(_:)), keyEquivalent: "x"))
        editMenu.addItem(NSMenuItem(title: tr("拷贝"), action: #selector(NSText.copy(_:)), keyEquivalent: "c"))
        editMenu.addItem(NSMenuItem(title: tr("粘贴"), action: #selector(NSText.paste(_:)), keyEquivalent: "v"))
        editMenu.addItem(NSMenuItem(title: tr("全选"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"))
        editMenuItem.submenu = editMenu

        let windowTitle = tr("窗口")
        let windowMenuItem = NSMenuItem(title: windowTitle, action: nil, keyEquivalent: "")
        mainMenu.addItem(windowMenuItem)
        let windowMenu = NSMenu(title: windowTitle)
        windowMenu.addItem(NSMenuItem(title: tr("隐藏窗口（后台常驻）"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"))
        windowMenu.addItem(NSMenuItem(title: tr("最小化"), action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m"))
        windowMenuItem.submenu = windowMenu

        NSApp.mainMenu = mainMenu
    }

    func findNodeBinary() -> String? {
        let env = ProcessInfo.processInfo.environment
        func executable(_ path: String) -> Bool {
            path.hasPrefix("/") && FileManager.default.isExecutableFile(atPath: path)
        }
        if let explicit = env["CLAUDE_GUARD_NODE_BIN"], !explicit.isEmpty {
            return executable(explicit) ? explicit : nil
        }
        let inherited = (env["PATH"] ?? "").split(separator: ":").map(String.init).filter { $0.hasPrefix("/") }
        let defaults = [NSHomeDirectory() + "/.local/bin", "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"]
        for dir in inherited + defaults {
            let path = dir + "/node"
            if executable(path) { return path }
        }
        return nil
    }

    func isHealthyGuard(_ data: Data?, _ resp: URLResponse?) -> Bool {
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
              let data = data,
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              (obj["ok"] as? Bool) == true,
              let version = obj["version"] as? String, !version.isEmpty else {
            return false
        }
        return true
    }

    func healthyGuardRunning() -> Bool {
        let sem = DispatchSemaphore(value: 0)
        var healthy = false
        var req = URLRequest(url: healthURL)
        req.timeoutInterval = 0.4
        URLSession.shared.dataTask(with: req) { [weak self] data, resp, _ in
            healthy = self?.isHealthyGuard(data, resp) ?? false
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 0.6)
        return healthy
    }

    func isLocalPortInUse(_ port: UInt16) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        if fd < 0 { return false }
        defer { close(fd) }
        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let result = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return result != 0
    }

    // Returns true when the user chose to retry; quits the app otherwise.
    func askRetry(title: String, message: String) -> Bool {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: tr("重试"))
        alert.addButton(withTitle: tr("退出"))
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertFirstButtonReturn {
            return true
        }
        NSApp.terminate(nil)
        return false
    }

    func startEngineIfNeeded() -> Bool {
        while true {
            if healthyGuardRunning() { return true }

            guard let resourceURL = Bundle.main.resourceURL else {
                if askRetry(title: tr("无法定位应用资源"), message: tr("请重新安装 ClaudeGuard 后再打开。")) { continue }
                return false
            }
            let engineScript = resourceURL.appendingPathComponent("engine/guard-engine.mjs").path
            guard FileManager.default.fileExists(atPath: engineScript) else {
                if askRetry(title: tr("找不到 ClaudeGuard 引擎"), message: tr("应用包缺少 engine/guard-engine.mjs，请重新安装 ClaudeGuard。")) { continue }
                return false
            }
            guard let nodePath = findNodeBinary() else {
                let explicit = ProcessInfo.processInfo.environment["CLAUDE_GUARD_NODE_BIN"] ?? ""
                let detail = explicit.isEmpty
                    ? tr("ClaudeGuard 需要 Node.js。请安装后点击重试，或用 CLAUDE_GUARD_NODE_BIN 指定 node 的绝对路径（已检查 PATH、~/.local/bin、/opt/homebrew/bin、/usr/local/bin 和 /usr/bin）。")
                    : tr("CLAUDE_GUARD_NODE_BIN 指定的路径不是可执行的绝对路径：{path}", ["path": explicit])
                if askRetry(title: tr("未找到 Node.js"), message: detail) { continue }
                return false
            }
            let busyPorts = [guardPorts.core, guardPorts.proxy, guardPorts.ui].filter { isLocalPortInUse($0) }
            if !busyPorts.isEmpty {
                let list = busyPorts.map(String.init).joined(separator: tr("、"))
                if askRetry(
                    title: tr("本机端口被占用"),
                    message: tr("端口 {ports} 已被其他程序占用，ClaudeGuard 无法启动。请关闭占用这些端口的程序后重试。", ["ports": list])
                ) { continue }
                return false
            }

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: nodePath)
            proc.arguments = [engineScript]
            var env = ProcessInfo.processInfo.environment
            let defaultPath = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
            env["PATH"] = [env["PATH"], defaultPath].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: ":")
            proc.environment = env
            do {
                try proc.run()
                self.engineProcess = proc
                return true
            } catch {
                NSLog("Failed to start ClaudeGuard engine: \(error)")
                if askRetry(title: tr("引擎启动失败"), message: tr("无法启动 Node.js 引擎：{error}", ["error": error.localizedDescription])) { continue }
                return false
            }
        }
    }

    func setupWindow() {
        let frame = NSRect(x: 0, y: 0, width: 1080, height: 760)
        window = NSWindow(
            contentRect: frame,
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.center()
        window.minSize = NSSize(width: 840, height: 600)
        window.title = "ClaudeGuard"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isMovableByWindowBackground = true
        window.backgroundColor = NSColor(calibratedRed: 0.96, green: 0.96, blue: 0.97, alpha: 1.0)
        window.delegate = self

        let config = WKWebViewConfiguration()
        config.userContentController.add(self, name: GuardLocalizer.messageHandlerName)
        webView = GuardWebView(frame: frame, configuration: config)
        webView.autoresizingMask = [.width, .height]
        window.contentView = webView
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func waitForEngineAndLoad(retries: Int) {
        var req = URLRequest(url: healthURL)
        req.timeoutInterval = 0.5
        URLSession.shared.dataTask(with: req) { [weak self] data, resp, _ in
            guard let self = self else { return }
            if self.isHealthyGuard(data, resp) {
                DispatchQueue.main.async {
                    self.webView.load(URLRequest(url: self.uiURL))
                    self.refreshMenuBarState()
                }
                return
            }
            let exited = self.engineProcess.map { !$0.isRunning } ?? false
            if retries > 0 && !exited {
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.15) {
                    self.waitForEngineAndLoad(retries: retries - 1)
                }
                return
            }
            DispatchQueue.main.async {
                self.handleEngineNotReady(exitStatus: exited ? self.engineProcess?.terminationStatus : nil)
            }
        }.resume()
    }

    func handleEngineNotReady(exitStatus: Int32?) {
        let title = tr("ClaudeGuard 引擎未能启动")
        let portsText = "\(guardPorts.core)/\(guardPorts.proxy)/\(guardPorts.ui)"
        let message = exitStatus.map {
            tr("引擎进程已退出（状态码 {status}）。请确认 Node.js 可用、本机端口 {ports} 未被占用后重试。", ["status": String($0), "ports": portsText])
        } ?? tr("引擎在预期时间内没有就绪。请确认 Node.js 可用、本机端口 {ports} 未被占用后重试。", ["ports": portsText])
        let body = tr("请按提示重试，或退出后重新打开。")
        let html = "<!doctype html><html lang='\(GuardLocalizer.escapeHTML(localizer.language.rawValue))'><body style='font-family:-apple-system;padding:40px;'><h3>\(GuardLocalizer.escapeHTML(title))</h3><p>\(GuardLocalizer.escapeHTML(body))</p></body></html>"
        webView.loadHTMLString(html, baseURL: nil)
        guard askRetry(title: title, message: message) else { return }
        if engineProcess?.isRunning != true {
            guard startEngineIfNeeded() else { return }
        }
        waitForEngineAndLoad(retries: 60)
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
