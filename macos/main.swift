import Cocoa
import Darwin
import WebKit

struct GuardPorts {
    let ui: UInt16
    let proxy: UInt16
    let core: UInt16

    static let defaults = GuardPorts(ui: 17900, proxy: 17899, core: 17898)

    // Mirrors engine/runtime-paths.mjs resolvePorts(): decimal 1...65535, all distinct.
    static func parse(_ env: [String: String]) -> (ports: GuardPorts?, error: String?) {
        func read(_ name: String, _ fallback: UInt16) -> (UInt16?, String?) {
            guard let raw = env[name] else { return (fallback, nil) }
            guard !raw.isEmpty, raw.allSatisfy({ $0.isASCII && $0.isNumber }), raw.count <= 5,
                  let value = UInt16(raw), value >= 1 else {
                return (nil, "\(name) 必须是 1 到 65535 之间的十进制端口")
            }
            return (value, nil)
        }
        let ui = read("CLAUDE_GUARD_UI_PORT", defaults.ui)
        let proxy = read("CLAUDE_GUARD_PROXY_PORT", defaults.proxy)
        let core = read("CLAUDE_GUARD_CORE_PORT", defaults.core)
        if let error = ui.1 ?? proxy.1 ?? core.1 { return (nil, error) }
        guard let u = ui.0, let p = proxy.0, let c = core.0 else { return (nil, "端口配置无效") }
        if Set([u, p, c]).count != 3 { return (nil, "ClaudeGuard 的界面、网关和独立核心端口不能相同") }
        return (GuardPorts(ui: u, proxy: p, core: c), nil)
    }
}

class GuardWebView: WKWebView {
    override var mouseDownCanMoveWindow: Bool {
        return true
    }
}

class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    var window: NSWindow!
    var webView: GuardWebView!
    var engineProcess: Process?
    var statusItem: NSStatusItem!
    var statusSummaryItem: NSMenuItem!
    var pauseToggleItem: NSMenuItem!
    var statusTimer: Timer?
    var isPaused = false

    var guardPorts = GuardPorts.defaults
    var apiBase: String { "http://127.0.0.1:\(guardPorts.ui)" }
    var uiURL: URL { URL(string: apiBase + "/")! }
    var healthURL: URL { URL(string: apiBase + "/health")! }
    let tokenPath = NSHomeDirectory() + "/Library/Application Support/ClaudeGuard/session.token"

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        setupStatusBar()
        let parsed = GuardPorts.parse(ProcessInfo.processInfo.environment)
        guard let ports = parsed.ports else {
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = "ClaudeGuard 端口配置无效"
            alert.informativeText = parsed.error ?? "请检查 CLAUDE_GUARD_*_PORT 环境变量。"
            alert.addButton(withTitle: "退出")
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
        if let proc = engineProcess, proc.isRunning {
            proc.terminate()
            let deadline = Date().addingTimeInterval(2.0)
            while proc.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.05)
            }
        }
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
            button.toolTip = "ClaudeGuard 守卫运行中"
        }

        let menu = NSMenu()
        statusSummaryItem = NSMenuItem(title: "状态：正在初始化独立核心...", action: nil, keyEquivalent: "")
        statusSummaryItem.isEnabled = false
        menu.addItem(statusSummaryItem)
        menu.addItem(NSMenuItem.separator())

        let showItem = NSMenuItem(title: "显示 ClaudeGuard 窗口", action: #selector(showMainWindowAction), keyEquivalent: "")
        showItem.target = self
        menu.addItem(showItem)

        let cliItem = NSMenuItem(title: "一键启动 Claude Code", action: #selector(launchClaudeCodeAction), keyEquivalent: "")
        cliItem.target = self
        menu.addItem(cliItem)

        let browserItem = NSMenuItem(title: "启动隔离浏览器 (claude.ai)", action: #selector(launchIsolatedBrowserAction), keyEquivalent: "")
        browserItem.target = self
        menu.addItem(browserItem)

        menu.addItem(NSMenuItem.separator())

        pauseToggleItem = NSMenuItem(title: "紧急暂停外网（熔断）", action: #selector(togglePauseAction), keyEquivalent: "")
        pauseToggleItem.target = self
        menu.addItem(pauseToggleItem)

        menu.addItem(NSMenuItem.separator())

        let quitItem = NSMenuItem(title: "彻底退出 ClaudeGuard", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(quitItem)

        statusItem.menu = menu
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

            DispatchQueue.main.async {
                self.isPaused = paused
                if paused {
                    self.statusSummaryItem.title = "状态：已紧急暂停（Fail-Closed）"
                    self.pauseToggleItem.title = "恢复外网放行"
                    self.updateStatusIcon(symbol: "xmark.shield", tooltip: "ClaudeGuard：已暂停外网")
                } else if gateOpen {
                    self.statusSummaryItem.title = "状态：已放行 · \(country) · \(iface.isEmpty ? "独立核心" : iface) · 租约 \(leaseRem)s"
                    self.pauseToggleItem.title = "紧急暂停外网（熔断）"
                    self.updateStatusIcon(symbol: "checkmark.shield", tooltip: "ClaudeGuard：保护中（\(country)）")
                } else {
                    self.statusSummaryItem.title = "状态：闸门已阻断（Fail-Closed）"
                    self.pauseToggleItem.title = "紧急暂停外网（熔断）"
                    self.updateStatusIcon(symbol: "exclamationmark.shield", tooltip: "ClaudeGuard：闸门关闭")
                }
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
        appMenu.addItem(NSMenuItem(title: "关于 ClaudeGuard", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: ""))
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(NSMenuItem(title: "隐藏 ClaudeGuard", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h"))
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(NSMenuItem(title: "彻底退出 ClaudeGuard", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        appMenuItem.submenu = appMenu

        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(NSMenuItem(title: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x"))
        editMenu.addItem(NSMenuItem(title: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c"))
        editMenu.addItem(NSMenuItem(title: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v"))
        editMenu.addItem(NSMenuItem(title: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"))
        editMenuItem.submenu = editMenu

        let windowMenuItem = NSMenuItem()
        mainMenu.addItem(windowMenuItem)
        let windowMenu = NSMenu(title: "窗口")
        windowMenu.addItem(NSMenuItem(title: "隐藏窗口（后台常驻）", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w"))
        windowMenu.addItem(NSMenuItem(title: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m"))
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
        alert.addButton(withTitle: "重试")
        alert.addButton(withTitle: "退出")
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
                if askRetry(title: "无法定位应用资源", message: "请重新安装 ClaudeGuard 后再打开。") { continue }
                return false
            }
            let engineScript = resourceURL.appendingPathComponent("engine/guard-engine.mjs").path
            guard FileManager.default.fileExists(atPath: engineScript) else {
                if askRetry(title: "找不到 ClaudeGuard 引擎", message: "应用包缺少 engine/guard-engine.mjs，请重新安装 ClaudeGuard。") { continue }
                return false
            }
            guard let nodePath = findNodeBinary() else {
                let explicit = ProcessInfo.processInfo.environment["CLAUDE_GUARD_NODE_BIN"] ?? ""
                let detail = explicit.isEmpty
                    ? "ClaudeGuard 需要 Node.js。请安装后点击重试，或用 CLAUDE_GUARD_NODE_BIN 指定 node 的绝对路径（已检查 PATH、~/.local/bin、/opt/homebrew/bin、/usr/local/bin 和 /usr/bin）。"
                    : "CLAUDE_GUARD_NODE_BIN 指定的路径不是可执行的绝对路径：\(explicit)"
                if askRetry(title: "未找到 Node.js", message: detail) { continue }
                return false
            }
            let busyPorts = [guardPorts.core, guardPorts.proxy, guardPorts.ui].filter { isLocalPortInUse($0) }
            if !busyPorts.isEmpty {
                let list = busyPorts.map(String.init).joined(separator: "、")
                if askRetry(title: "本机端口被占用", message: "端口 \(list) 已被其他程序占用，ClaudeGuard 无法启动。请关闭占用这些端口的程序后重试。") { continue }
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
                if askRetry(title: "引擎启动失败", message: "无法启动 Node.js 引擎：\(error.localizedDescription)") { continue }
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
        let title = "ClaudeGuard 引擎未能启动"
        let portsText = "\(guardPorts.core)/\(guardPorts.proxy)/\(guardPorts.ui)"
        let message = exitStatus.map { "引擎进程已退出（状态码 \($0)）。请确认 Node.js 可用、本机端口 \(portsText) 未被占用后重试。" }
            ?? "引擎在预期时间内没有就绪。请确认 Node.js 可用、本机端口 \(portsText) 未被占用后重试。"
        webView.loadHTMLString("<html><body style='font-family:-apple-system;padding:40px;'><h3>\(title)</h3><p>请按提示重试，或退出后重新打开。</p></body></html>", baseURL: nil)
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
