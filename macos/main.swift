import Cocoa
import WebKit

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

    let uiURL = URL(string: "http://127.0.0.1:17900/")!
    let healthURL = URL(string: "http://127.0.0.1:17900/health")!
    let apiBase = "http://127.0.0.1:17900"
    let tokenPath = NSHomeDirectory() + "/Library/Application Support/ClaudeGuard/session.token"

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        setupStatusBar()
        startEngineIfNeeded()
        setupWindow()
        waitForEngineAndLoad(retries: 60)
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
        let candidates = [
            "/opt/homebrew/bin/node",
            "/usr/local/bin/node",
            "/usr/bin/node"
        ]
        for path in candidates {
            if FileManager.default.isExecutableFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    func startEngineIfNeeded() {
        guard let resourceURL = Bundle.main.resourceURL else { return }
        let engineScript = resourceURL.appendingPathComponent("engine/guard-engine.mjs").path
        guard FileManager.default.fileExists(atPath: engineScript),
              let nodePath = findNodeBinary() else {
            return
        }

        let sem = DispatchSemaphore(value: 0)
        var alreadyUp = false
        var req = URLRequest(url: healthURL)
        req.timeoutInterval = 0.4
        URLSession.shared.dataTask(with: req) { _, resp, _ in
            if let http = resp as? HTTPURLResponse, http.statusCode == 200 {
                alreadyUp = true
            }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 0.6)
        if alreadyUp { return }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: nodePath)
        proc.arguments = [engineScript]
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        proc.environment = env
        do {
            try proc.run()
            self.engineProcess = proc
        } catch {
            NSLog("Failed to start ClaudeGuard engine: \(error)")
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
        URLSession.shared.dataTask(with: req) { [weak self] _, resp, _ in
            guard let self = self else { return }
            if let http = resp as? HTTPURLResponse, http.statusCode == 200 {
                DispatchQueue.main.async {
                    self.webView.load(URLRequest(url: self.uiURL))
                    self.refreshMenuBarState()
                }
            } else if retries > 0 {
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.15) {
                    self.waitForEngineAndLoad(retries: retries - 1)
                }
            } else {
                DispatchQueue.main.async {
                    self.webView.loadHTMLString("<html><body style='font-family:-apple-system;padding:40px;'><h3>ClaudeGuard 引擎启动失败</h3><p>请确认已安装 Node.js (/opt/homebrew/bin/node) 且端口 17898/17899/17900 未被占用。</p></body></html>", baseURL: nil)
                }
            }
        }.resume()
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
