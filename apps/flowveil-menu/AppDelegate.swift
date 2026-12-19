// Licensed under the Apache License, Version 2.0.

import AppKit
import OSLog
import ServiceManagement

func loginStatus() -> String {
  switch SMAppService.mainApp.status {
  case .enabled: return "enabled"
  case .requiresApproval: return "approval"
  case .notRegistered: return "off"
  case .notFound: return "unavailable"
  @unknown default: return "unknown"
  }
}

func monitor() throws -> Monitor {
  guard let directory = Bundle.main.executableURL?.deletingLastPathComponent() else {
    throw MonitorError.configuration
  }
  return Monitor(
    binary: directory.appendingPathComponent("flowveil-cli"), config: try Configuration.load())
}

private func mark() -> NSImage {
  let icon = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { _ in
    NSColor.black.setFill()
    for (y, width) in [(13, 16), (8, 12), (3, 7)] {
      NSBezierPath(
        roundedRect: NSRect(x: 1, y: y, width: width, height: 3),
        xRadius: 1.5, yRadius: 1.5
      ).fill()
    }
    return true
  }
  icon.isTemplate = true
  return icon
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
  private let queue = DispatchQueue(label: "io.flowveil.menu.control", qos: .utility)
  let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
  private let menu = NSMenu()
  private let log = Logger(subsystem: "io.flowveil.menu", category: "Menu")
  private var tracking = false
  private var codexPanel: CodexPanel?
  private var codexState: String?
  private var client: Monitor?
  private var current: MonitorStatus?
  private var busy = false
  private var pending: Command?
  private var stopped = false
  private var startupError = false
  private var loginError = false
  private var timer: Timer?
  static func prefersChinese(_ languages: [String]) -> Bool {
    guard let first = languages.first else { return false }
    return first.lowercased().prefix { $0 != "-" && $0 != "_" } == "zh"
  }
  private var zh = AppDelegate.prefersChinese(Locale.preferredLanguages)

  private func t(_ english: String, _ chinese: String) -> String { zh ? chinese : english }

  func installMenu() {
    menu.autoenablesItems = false
    menu.delegate = self
    // Publish a populated menu even when AppKit hasn't requested an update.
    rebuildMenu()
    item.menu = menu
    item.button?.image = mark()
    item.button?.imagePosition = .imageLeading
    item.button?.font = .monospacedDigitSystemFont(ofSize: 12, weight: .medium)
    item.button?.setAccessibilityLabel("Flowveil")
  }

  func applicationDidFinishLaunching(_ notification: Notification) {
    installMenu()
    NotificationCenter.default.addObserver(
      self, selector: #selector(localeChanged), name: NSLocale.currentLocaleDidChangeNotification,
      object: nil)
    if CommandLine.arguments.contains("--enable-login")
      && ["off", "unavailable"].contains(loginStatus())
    {
      do { try SMAppService.mainApp.register() } catch {
        loginError = true
        NSLog("Login registration failed (%ld)", (error as NSError).code)
      }
    }
    run(.connect)
    if CommandLine.arguments.contains("--connect-codex") { connectCodex() }
    let timer = Timer(
      timeInterval: 10, target: self, selector: #selector(refresh), userInfo: nil, repeats: true)
    timer.tolerance = 2
    RunLoop.main.add(timer, forMode: .common)
    self.timer = timer
  }

  func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows _: Bool) -> Bool {
    // Finder and Spotlight must still work when the status item is hidden.
    DispatchQueue.main.async { [weak self] in
      guard let self, !self.tracking else { return }
      self.rebuildMenu()
      self.menu.popUp(positioning: nil, at: NSEvent.mouseLocation, in: nil)
    }
    return false
  }

  private var state: String {
    if client == nil { return t("Check monitor.json", "请检查 monitor.json 配置") }
    if startupError { return t("Start failed · Check configuration", "启动失败，请检查配置") }
    if stopped { return t("Stopped", "已停止") }
    switch current?.state {
    case "Sampling": return t("Monitoring", "监控中")
    case "Waiting": return t("Waiting for agents", "等待应用启动")
    case "Paused": return t("Paused", "已暂停")
    case "Unavailable": return t("Sample unavailable", "本次采样失败")
    default: return busy ? t("Connecting…", "连接中…") : t("Monitor offline", "后台未连接")
    }
  }

  private func updateButton() {
    let indicator =
      current?.indicator(configured: client?.config.executables.count ?? 0)
      ?? (stopped ? "–" : busy ? "…" : "!")
    item.button?.title = " " + indicator
    let count = current?.unread ?? 0
    let unread = count > 0 ? t(" · \(count) unread alerts", " · \(count) 条未读告警") : ""
    item.button?.toolTip = "Flowveil · " + state + unread
    item.button?.setAccessibilityLabel("Flowveil · " + state + unread)
    if let button = item.button {
      let label = NSMutableAttributedString(string: button.title)
      if let mark = button.title.firstIndex(of: "●") {
        let color = (current?.unreadHigh ?? 0) > 0 ? NSColor.systemRed : NSColor.systemOrange
        label.addAttribute(
          .foregroundColor, value: color, range: NSRange(mark...mark, in: button.title))
      }
      button.attributedTitle = label
    }
    if !tracking { rebuildMenu() }
  }

  private func run(_ command: Command) {
    if busy {
      if case .refresh = command { return }
      pending = command
      return
    }
    if case .connect = command {
      codexPanel = nil
      codexState = nil
      client = try? monitor()
      startupError = false
      stopped = false
    }
    guard let client else {
      updateButton()
      return
    }
    busy = true
    if current == nil { updateButton() }
    queue.async {
      let result = Result { try client.perform(command) }
      DispatchQueue.main.async {
        self.busy = false
        switch result {
        case .success(let status):
          if self.current?.prompts?.mode != status?.prompts?.mode
            || self.current?.paused != status?.paused
          {
            self.codexState = nil
          }
          self.current = status
          self.stopped = status == nil
          self.startupError = false
          if case .endTask(let started) = command {
            NSWorkspace.shared.open(client.config.taskReport(started))
          }
        case .failure:
          switch command {
          case .startTask, .endTask:
            let alert = NSAlert()
            alert.messageText = self.t("Could not update the task", "未能更新任务")
            alert.informativeText = self.t(
              "Check the folder and monitor status, then try again. Only one task can run at a time.",
              "请检查目录和监控状态后重试。同一时间只能运行一个任务。")
            NSApp.activate(ignoringOtherApps: true)
            alert.runModal()
            self.run(.refresh)
          default:
            self.current = nil
            if case .connect = command { self.startupError = true }
          }
        }
        self.updateButton()
        if let command = self.pending {
          self.pending = nil
          self.run(command)
        }
      }
    }
  }

  @objc private func refresh() { run(.refresh) }
  @objc private func connect() { run(.connect) }
  @objc private func startTask() {
    let panel = NSOpenPanel()
    panel.canChooseDirectories = true
    panel.canChooseFiles = false
    panel.allowsMultipleSelection = false
    panel.prompt = t("Start task", "开始任务")
    panel.message = t(
      "Choose the task folder. Flowveil compares new open files across all monitored agents.",
      "选择任务目录。Flowveil 将对比所有受监控 Agent 新打开的文件路径。")
    NSApp.activate(ignoringOtherApps: true)
    if panel.runModal() == .OK, let path = panel.url?.path { run(.startTask(path)) }
  }
  @objc private func endTask(_ sender: NSMenuItem) {
    guard let started = sender.representedObject as? Int64 else { return }
    run(.endTask(started))
  }
  @objc private func savedTask(_ sender: NSMenuItem) {
    guard let started = sender.representedObject as? Int64, let client else { return }
    NSWorkspace.shared.open(client.config.taskReport(started))
  }
  @objc private func connectCodex() {
    guard let client else { return }
    do {
      if codexPanel == nil {
        codexPanel = try CodexPanel(
          client: client, zh: zh,
          update: { [weak self] state in
            self?.codexState = state
            self?.updateButton()
          },
          enable: { [weak self] in
            guard let self else { return }
            let item = NSMenuItem(
              title: self.t("Include prompt previews", "包含提示词预览"), action: nil, keyEquivalent: "")
            item.representedObject = "preview"
            self.changePrompts(item)
          })
      }
      codexPanel?.show()
    } catch { NSAlert(error: error).runModal() }
  }

  @objc private func setupHook(_ sender: NSMenuItem) {
    guard let key = sender.representedObject as? String, let agent = HookAgent(rawValue: key),
      let client
    else { return }
    NSApp.activate(ignoringOtherApps: true)
    let url = agent.destination(home: FileManager.default.homeDirectoryForCurrentUser)
    let alert = NSAlert()
    alert.messageText = agent.title + t(" · Set up prompt timeline", " · 设置提示词时间线")
    let exists = FileManager.default.fileExists(atPath: url.path)
    alert.informativeText =
      url.path + "\n\n"
      + t(
        "This user-wide hook passes new events to the local Flowveil helper. Capture stays under your control. Restart the agent and review its hooks with /hooks.",
        "此用户级钩子会将后续事件交给本机 Flowveil 助手，采集模式由你选择。重启 Agent 后请通过 /hooks 检查并授权。")
      + (exists
        ? "\n\n"
          + t(
            "Existing settings are left intact. Copy the JSON to merge missing hooks manually.",
            "已有配置将保持不变。可复制 JSON 手动合并缺少的钩子。") : "")
    alert.addButton(withTitle: t("Cancel", "取消"))
    alert.addButton(
      withTitle: exists ? t("Copy hook JSON", "复制钩子 JSON") : t("Install hook", "安装钩子"))
    guard alert.runModal() == .alertSecondButtonReturn else { return }
    do {
      let json = try agent.settings(binary: client.binary, output: client.config.output)
      if exists {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(String(decoding: json, as: UTF8.self), forType: .string)
      } else {
        try agent.install(json, at: url)
      }
    } catch { NSAlert(error: error).runModal() }
  }

  @objc private func changePrompts(_ sender: NSMenuItem) {
    guard let mode = sender.representedObject as? String, mode != current?.prompts?.mode else {
      return
    }
    NSApp.activate(ignoringOtherApps: true)
    let alert = NSAlert()
    alert.messageText = sender.title
    let info =
      mode == "preview"
      ? t(
        "The local dashboard saves up to 160 characters per prompt and file paths from supported tool requests. Masking may miss secrets. Archived reports can retain both.",
        "本地仪表盘会保存每条提示词的前 160 个字符和支持的工具请求中的文件路径。脱敏可能遗漏隐私，历史报告可能保留这些内容。")
      : mode == "metadata"
        ? t("Record tool names and timing without prompt text.", "只记录工具名和时间，不保存提示词原文。")
        : t(
          "Stop saving events. Installed hooks remain in the agent settings.",
          "停止保存事件。已安装的钩子仍保留在 Agent 配置中。")
    alert.informativeText =
      info + "\n\n"
      + t(
        "Changing modes clears the live timeline. Capture resets to off on monitor restart.",
        "切换模式会清空当前时间线。重启监控后默认关闭采集。")
    alert.addButton(withTitle: t("Cancel", "取消"))
    alert.addButton(withTitle: t("Confirm", "确认"))
    if alert.runModal() == .alertSecondButtonReturn { run(.prompts(mode)) }
  }

  private func promptMenu(_ status: PromptStatus) {
    let label = t("Prompt timeline", "提示词时间线")
    let parent = add(
      label + "  ·  " + (status.mode == "off" ? t("Off", "关闭") : String(status.count)), nil,
      "text.bubble")
    let sub = NSMenu(title: label)
    sub.autoenablesItems = false
    parent.submenu = sub
    parent.isEnabled = true
    func option(_ name: String, _ action: Selector, _ key: String) {
      let row = sub.addItem(withTitle: name, action: action, keyEquivalent: "")
      row.target = self
      row.representedObject = key
      if status.mode == key { row.state = .on }
    }
    option(t("Open prompt audit", "打开提示词审计"), #selector(openReport(_:)), "prompts")
    sub.addItem(.separator())
    option(t("Connect Codex…", "连接 Codex…"), #selector(connectCodex), "codex")
    option(t("Set up Claude Code…", "设置 Claude Code…"), #selector(setupHook(_:)), "claude")
    sub.addItem(.separator())
    option(t("Off", "关闭"), #selector(changePrompts(_:)), "off")
    option(t("Metadata only", "仅元数据"), #selector(changePrompts(_:)), "metadata")
    option(t("Include prompt previews", "包含提示词预览"), #selector(changePrompts(_:)), "preview")
  }

  @objc private func markAllRead() { run(.markAllRead) }
  @objc private func pause() { run(current?.paused == true ? .resume : .pause) }
  @objc private func stop() { run(.stop) }
  @objc private func notify() { run(.notifications(current?.notifications != true)) }
  @objc private func quit() { NSApp.terminate(nil) }
  @objc private func localeChanged() {
    let next = Self.prefersChinese(Locale.preferredLanguages)
    guard zh != next else { return }
    zh = next
    let visible = codexPanel?.isVisible == true
    codexPanel?.close()
    codexPanel = nil
    codexState = nil
    updateButton()
    if visible { connectCodex() }
  }
  @objc private func settings() { SMAppService.openSystemSettingsLoginItems() }
  @objc private func config() { NSWorkspace.shared.open(Configuration.directory) }
  @objc private func login() {
    loginError = false
    if loginStatus() == "approval" {
      settings()
      return
    }
    do {
      if loginStatus() == "enabled" {
        try SMAppService.mainApp.unregister()
      } else {
        try SMAppService.mainApp.register()
      }
    } catch {
      loginError = true
      settings()
    }
  }
  @objc private func openReport(_ sender: NSMenuItem) {
    guard let key = sender.representedObject as? String, let client else { return }
    NSWorkspace.shared.open(client.config.report(key))
  }

  @discardableResult
  private func add(_ title: String, _ action: Selector? = nil, _ symbol: String? = nil)
    -> NSMenuItem
  {
    let row = NSMenuItem(title: title, action: action, keyEquivalent: "")
    row.target = self
    row.isEnabled = action != nil
    if let symbol { row.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil) }
    menu.addItem(row)
    return row
  }

  private func report(_ title: String, _ page: String, _ symbol: String) {
    let row = add(title, #selector(openReport(_:)), symbol)
    row.representedObject = page
    row.isEnabled =
      client.map { FileManager.default.fileExists(atPath: $0.config.report(page).path) } ?? false
  }

  func menuWillOpen(_ menu: NSMenu) {
    tracking = true
    log.debug("Opening menu with \(menu.numberOfItems) items")
  }

  func menuDidClose(_ menu: NSMenu) {
    tracking = false
    log.debug("Menu closed")
    // Let AppKit dispatch the selected item's action before replacing it.
    DispatchQueue.main.async { [weak self] in
      guard let self, !self.tracking else { return }
      self.rebuildMenu()
    }
  }

  private func rebuildMenu() {
    menu.removeAllItems()
    let logo = NSApp.applicationIconImage?.copy() as? NSImage
    logo?.size = NSSize(width: 22, height: 22)
    add("Flowveil  ·  " + state).image = logo
    if let count = current?.unread, count > 0 {
      let high = current?.unreadHigh ?? 0
      let earlier = current?.unreadArchived ?? 0
      let summary =
        t("\(count) unread alerts", "\(count) 条未读告警")
        + (high > 0 ? t(" · \(high) high priority", " · \(high) 条高优先级") : "")
        + (earlier > 0 ? t(" · \(earlier) from earlier runs", " · 历史 \(earlier) 条") : "")
      report(summary, "unread", "bell.badge.fill")
      add(t("Mark all read", "全部标为已读"), #selector(markAllRead), "checkmark.circle")
      menu.addItem(.separator())
    }
    if let s = current {
      let total = client?.config.executables.count ?? s.targets
      let label = "\(s.active)/\(total)"
      add(t("\(label) targets · \(s.processes) processes", "\(label) 个目标运行中 · \(s.processes) 个进程"))
      if let ms = s.sampleMs {
        let stamp = DateFormatter.localizedString(
          from: Date(timeIntervalSince1970: Double(ms) / 1000), dateStyle: .none, timeStyle: .medium
        )
        add(t("Last sample  \(stamp)", "上次采样  \(stamp)"))
      }
      let issues = s.notices + max(total - s.targets, 0)
      if issues > 0 { add(t("Check \(issues) target(s)", "有 \(issues) 个目标需要检查")) }
    }
    menu.addItem(.separator())
    if let s = current {
      if let task = s.task, task.running {
        let count = task.outside + task.sensitive
        report(t("Task scope · \(count) to review", "任务边界 · \(count) 条待核对"), "task-scope", "scope")
        add(t("End task and view report", "结束任务并查看报告"), #selector(endTask(_:)), "checkmark.circle")
          .representedObject = task.started
      } else {
        add(t("Start task…", "开始任务…"), #selector(startTask), "folder.badge.plus").isEnabled = !s
          .paused
        if let task = s.task {
          add(t("Last task report", "上次任务报告"), #selector(savedTask(_:)), "doc.text")
            .representedObject = task.started
        }
      }
      menu.addItem(.separator())
    }
    report(t("Open dashboard", "打开仪表盘"), "overview", "rectangle.grid.2x2")
    if let status = current?.prompts {
      let connect = t("Connect Codex", "连接 Codex")
      let connected = t("Codex connected", "Codex 已连接")
      let label =
        codexState.map { state in
          state == connected || state == connect ? state : connect + " · " + state
        } ?? connect
      add(label + "…", #selector(connectCodex), "link")
      promptMenu(status)
    }
    report(t("Prompt audit", "提示词审计"), "prompts", "text.bubble")
    report(t("Sessions", "会话"), "sessions", "clock.arrow.circlepath")
    report(t("Alert center", "告警中心"), "alerts", "bell")
    report(t("Daily report", "活动日报"), "daily", "calendar")
    menu.addItem(.separator())
    if let s = current {
      add(
        s.paused ? t("Resume monitoring", "恢复监控") : t("Pause monitoring", "暂停监控"),
        #selector(pause), s.paused ? "play.circle" : "pause.circle")
      add(t("Desktop notifications", "桌面通知"), #selector(notify)).state =
        s.notifications ? .on : .off
      add(t("Stop monitoring", "停止监控"), #selector(stop), "stop.circle")
    } else {
      add(t("Start monitoring", "启动监控"), #selector(connect), "play.circle")
    }
    menu.addItem(.separator())
    let registration = loginStatus()
    let needsApproval = registration == "approval" || loginError
    let toggle = add(
      needsApproval ? t("Check Login Items…", "检查登录项…") : t("Launch at login", "登录时启动"),
      #selector(login))
    toggle.state = registration == "enabled" ? .on : needsApproval ? .mixed : .off
    add(t("Show configuration", "打开配置目录"), #selector(config), "folder")
    menu.addItem(.separator())
    add(t("Quit menu only", "仅退出菜单栏"), #selector(quit))
  }
}
