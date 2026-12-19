// Licensed under the Apache License, Version 2.0.

import AppKit

struct CodexConnection {
  enum Installation { case missing, legacy, named, custom }

  let home: URL
  let file: URL
  let command: String
  let settings: Data
  let legacy: Data

  init(client: Monitor, home: URL, codexHome: String? = nil) throws {
    self.home = home
    let agent = HookAgent.codex
    file =
      codexHome.flatMap {
        $0.hasPrefix("/") ? URL(fileURLWithPath: $0).appendingPathComponent("hooks.json") : nil
      }
      ?? agent.destination(home: home)
    command = agent.command(binary: client.binary, output: client.config.output)
    settings = try agent.settings(binary: client.binary, output: client.config.output)
    legacy = try agent.settings(binary: client.binary, output: client.config.output, named: false)
  }

  var installation: Installation {
    guard FileManager.default.fileExists(atPath: file.path) else { return .missing }
    guard let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
      attrs[.type] as? FileAttributeType == .typeRegular,
      let size = attrs[.size] as? NSNumber, size.intValue <= 262144,
      let data = try? Data(contentsOf: file)
    else { return .custom }
    if data == settings { return .named }
    return data == legacy ? .legacy : .custom
  }

  // Only migrate the exact old file generated for this installation. User
  // edits and mixed configurations remain under the user's control.
  @discardableResult
  func install() throws -> URL? {
    switch installation {
    case .missing:
      try HookAgent.codex.install(settings, at: file)
      return nil
    case .legacy:
      let backup = file.appendingPathExtension("flowveil-\(UUID().uuidString).bak")
      try legacy.write(to: backup, options: .withoutOverwriting)
      guard installation == .legacy else { throw MonitorError.configuration }
      try settings.write(to: file, options: .atomic)
      return backup
    case .named: return nil
    case .custom: throw MonitorError.configuration
    }
  }

  struct Summary: Equatable {
    let installed: Int
    let active: Int
    let disabled: Int
    let onlyFlowveil: Bool
    var ready: Bool { installed == 4 && active == 4 }
  }

  // Check individual definitions, never a display name or substring. If other
  // providers are present we must not suggest the CLI's global trust action.
  func summary(_ data: Data) throws -> Summary {
    struct Hook: Decodable {
      let eventName: String
      let command: String?
      let sourcePath: String
      let enabled: Bool
      let trustStatus: String
      let matcher: String?
    }
    struct Entry: Decodable {
      let hooks: [Hook]
      let errors: [Issue]
      let warnings: [String]
    }
    struct Issue: Decodable {}
    struct Response: Decodable {
      struct Result: Decodable { let data: [Entry] }
      let result: Result
    }
    let entries = try JSONDecoder().decode(Response.self, from: data).result.data
    guard entries.count == 1, let entry = entries.first, entry.errors.isEmpty
    else { throw MonitorError.configuration }
    let expected = Set(HookAgent.labels.keys.map { $0.prefix(1).lowercased() + $0.dropFirst() })
    let events = entry.hooks.filter {
      $0.command == command && $0.sourcePath == file.path && $0.matcher == nil
        && expected.contains($0.eventName)
    }
    let grouped = Dictionary(grouping: events, by: \.eventName)
    let unique = grouped.values.compactMap { $0.count == 1 ? $0.first : nil }
    let disabled = unique.filter { !$0.enabled }.count
    let active = unique.filter { $0.enabled && ["trusted", "managed"].contains($0.trustStatus) }
    return Summary(
      installed: unique.count, active: active.count, disabled: disabled,
      onlyFlowveil: entry.hooks.count == 4 && unique.count == 4 && entry.warnings.isEmpty
        && disabled == 0 && installation == .named)
  }

  static let paths = [
    "/opt/homebrew/bin/codex", "/usr/local/bin/codex",
    "/Applications/Codex.app/Contents/Resources/codex",
  ]

  // A short, read-only stdio query on user request. Never start a turn, read a
  // transcript, write trust or keep a second Codex server running.
  func inspect() throws -> Summary {
    guard let path = Self.paths.first(where: { FileManager.default.isExecutableFile(atPath: $0) })
    else { throw MonitorError.unavailable }
    let task = Process()
    let input = Pipe()
    let output = Pipe()
    let binary = URL(fileURLWithPath: path)
    task.executableURL = binary
    task.environment = [
      "HOME": home.path, "CODEX_HOME": file.deletingLastPathComponent().path,
      "PATH": binary.deletingLastPathComponent().path
        + ":/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
    ]
    task.currentDirectoryURL = home
    task.arguments = ["app-server", "--listen", "stdio://"]
    task.standardInput = input
    task.standardOutput = output
    task.standardError = FileHandle.nullDevice
    try task.run()
    defer {
      try? input.fileHandleForWriting.close()
      if task.isRunning { task.terminate() }
    }
    let deadline = ProcessInfo.processInfo.systemUptime + 6
    var buffer = Data()
    var descriptor = pollfd(
      fd: output.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
    func request(_ method: String, _ id: Int?, _ params: [String: Any]) throws -> Data {
      var message: [String: Any] = ["method": method, "params": params]
      if let id { message["id"] = id }
      try input.fileHandleForWriting.write(
        contentsOf: JSONSerialization.data(withJSONObject: message) + Data([10]))
      guard let id else { return Data() }
      while ProcessInfo.processInfo.systemUptime < deadline && buffer.count < 2_097_152 {
        if let end = buffer.firstIndex(of: 10) {
          let line = buffer.prefix(upTo: end)
          buffer.removeSubrange(...end)
          let object = try JSONSerialization.jsonObject(with: line) as? [String: Any]
          if object?["id"] as? Int == id, object?["method"] == nil {
            guard object?["result"] != nil else { throw MonitorError.unavailable }
            return line
          }
          continue
        }
        let ready = poll(&descriptor, 1, 150)
        if ready == 0 { continue }
        guard ready > 0 else { throw MonitorError.unavailable }
        var bytes = [UInt8](repeating: 0, count: 16384)
        let n = read(descriptor.fd, &bytes, bytes.count)
        guard n > 0 else { throw MonitorError.unavailable }
        buffer.append(contentsOf: bytes.prefix(n))
      }
      throw MonitorError.unavailable
    }
    _ = try request(
      "initialize", 1,
      [
        "clientInfo": ["name": "flowveil", "version": "0.1"],
        "capabilities": ["experimentalApi": true],
      ])
    _ = try request("initialized", nil, [:])
    return try summary(request("hooks/list", 2, ["cwds": [home.path]]))
  }
}

@MainActor
final class CodexPanel: NSObject, NSWindowDelegate {
  private let client: Monitor
  private let connection: CodexConnection
  private let zh: Bool
  private let update: (String) -> Void
  private let enable: () -> Void
  private let panel = NSPanel(
    contentRect: NSRect(x: 0, y: 0, width: 484, height: 430),
    styleMask: [.titled, .closable], backing: .buffered, defer: false)
  private let title = NSTextField(labelWithString: "")
  private let info = NSTextField(wrappingLabelWithString: "")
  private let primary = NSButton()
  private let refresh = NSButton()
  private let values = (0..<3).map { _ in NSTextField(labelWithString: "") }
  private var checking = false
  private var action: (() -> Void)?
  private func t(_ en: String, _ cn: String) -> String { zh ? cn : en }

  init(client: Monitor, zh: Bool, update: @escaping (String) -> Void, enable: @escaping () -> Void)
    throws
  {
    self.client = client
    self.zh = zh
    self.update = update
    self.enable = enable
    connection = try CodexConnection(
      client: client, home: FileManager.default.homeDirectoryForCurrentUser,
      codexHome: ProcessInfo.processInfo.environment["CODEX_HOME"])
    super.init()
    panel.title = t("Flowveil · Connect Codex", "Flowveil · 连接 Codex")
    panel.isReleasedWhenClosed = false
    panel.delegate = self
    panel.hidesOnDeactivate = false
    panel.center()
    let view = panel.contentView!
    func place(_ control: NSView, _ x: Int, _ top: Int, _ w: Int, _ h: Int) {
      control.frame = NSRect(x: x, y: 430 - top - h, width: w, height: h)
      view.addSubview(control)
    }
    let icon = NSImageView(image: NSApp.applicationIconImage)
    place(icon, 20, 18, 52, 52)
    let subtitle = NSTextField(
      labelWithString: t("Flowveil  /  Codex prompt timeline", "Flowveil  /  Codex 提示词时间线"))
    subtitle.textColor = .secondaryLabelColor
    place(subtitle, 82, 21, 370, 18)
    title.font = .systemFont(ofSize: 21, weight: .semibold)
    place(title, 82, 40, 375, 30)
    let labels = [
      t("Flowveil hooks", "Flowveil 钩子"), t("Codex approval", "Codex 授权"),
      t("Prompt capture", "提示词采集"),
    ]
    let symbols = ["link", "checkmark.shield", "text.bubble"]
    for i in 0..<3 {
      let y = 91 + 42 * i
      let line = NSBox()
      line.boxType = .separator
      place(line, 26, y - 11, 432, 1)
      let symbol = NSImageView(
        image: NSImage(systemSymbolName: symbols[i], accessibilityDescription: nil) ?? NSImage())
      symbol.contentTintColor = .secondaryLabelColor
      place(symbol, 26, y, 20, 20)
      place(NSTextField(labelWithString: labels[i]), 56, y + 1, 168, 22)
      values[i].alignment = .right
      values[i].font = .systemFont(ofSize: 13, weight: .medium)
      place(values[i], 220, y + 1, 238, 22)
    }
    info.isSelectable = true
    info.font = .systemFont(ofSize: 13)
    place(info, 26, 224, 432, 138)
    refresh.title = t("Check again", "重新检查")
    for button in [primary, refresh] {
      button.bezelStyle = .rounded
      button.target = self
    }
    refresh.action = #selector(check)
    primary.action = #selector(performAction)
    primary.bezelColor = .controlAccentColor
    place(refresh, 20, 372, 132, 34)
    place(primary, 237, 372, 225, 34)
  }

  var isVisible: Bool { panel.isVisible }
  func close() { panel.close() }

  func show() {
    NSApp.activate(ignoringOtherApps: true)
    panel.makeKeyAndOrderFront(nil)
    check()
  }

  func windowDidBecomeKey(_ notification: Notification) { check() }

  @objc private func check() {
    guard !checking else { return }
    checking = true
    refresh.isEnabled = false
    primary.isHidden = true
    title.stringValue = t("Checking connection…", "正在检查连接…")
    info.stringValue = ""
    for value in values { value.stringValue = "…" }
    let c = connection
    let client = client
    DispatchQueue.global(qos: .userInitiated).async {
      let install = c.installation
      let state = install == .missing ? nil : try? c.inspect()
      let monitor = try? client.status()
      DispatchQueue.main.async {
        self.checking = false
        self.refresh.isEnabled = true
        self.display(install, state, monitor)
      }
    }
  }

  @objc private func performAction() { action?() }
  private func offer(_ name: String, _ action: @escaping () -> Void) {
    self.action = action
    primary.title = name
    primary.isHidden = false
  }

  private func display(
    _ install: CodexConnection.Installation, _ status: CodexConnection.Summary?,
    _ monitor: MonitorStatus?
  ) {
    func row(_ index: Int, _ value: String, _ ok: Bool) {
      values[index].stringValue = value
      values[index].textColor = ok ? .systemGreen : .labelColor
    }
    func explain(_ headline: String, _ body: String) {
      title.stringValue = headline
      info.stringValue = body
      update(headline)
    }
    let installed = status?.installed ?? (install == .named || install == .legacy ? 4 : 0)
    row(
      0,
      installed == 4
        ? t("Installed · 4/4", "已安装 · 4/4")
        : install == .missing ? t("Not installed", "未安装") : t("Check settings", "请核对配置"),
      installed == 4)
    let active = status?.active ?? 0
    let ready = status?.ready == true
    row(
      1, status == nil ? t("Not verified", "未确认") : t("\(active)/4 active", "\(active)/4 已生效"),
      ready)
    let mode = monitor?.prompts?.mode
    let enabled = mode == "preview" || mode == "metadata"
    let capture =
      mode == "preview"
      ? t("Masked previews", "脱敏预览")
      : mode == "metadata" ? t("Metadata only", "仅元数据") : t("Off", "已关闭")
    row(
      2,
      monitor == nil
        ? t("Offline", "未连接后台") : monitor?.paused == true ? t("Paused", "已暂停") : capture,
      enabled && monitor?.paused == false)
    if install == .missing || (install == .legacy && active == 0) {
      let new = install == .missing
      explain(
        new ? t("Connect Codex", "连接 Codex") : t("Name the hooks", "更新钩子名称"),
        new
          ? t(
            "Install four Flowveil hooks for your user account. Codex can then send new prompts and tool events from any project to the local monitor. You decide what to save.",
            "一次安装四项 Flowveil 钩子。授权后，Codex 可将所有项目的新提示词和工具事件交给本机后台。采集范围由你选择。")
          : t(
            "Add Flowveil labels to the existing commands. Your original file will be backed up. Review the updated hooks in Codex.",
            "为已有命令添加 Flowveil 名称。原配置会保留备份，更新后需在 Codex 中审核。"))
      offer(new ? t("Install Flowveil hooks", "安装 Flowveil 钩子") : t("Update hook names", "更新钩子名称"))
      { [weak self] in
        guard let self else { return }
        do {
          try self.connection.install()
          self.check()
        } catch { NSAlert(error: error).runModal() }
      }
    } else if install == .custom && installed != 4 {
      explain(
        t("Check existing hooks", "核对现有钩子"),
        t(
          "Existing settings are unchanged. Merge only missing Flowveil entries into the correct event lists. Avoid duplicates.",
          "现有配置已保留。请只将缺少的 Flowveil 项合并到对应事件中，避免重复添加。") + "\n\n" + connection.file.path)
      offer(t("Copy Flowveil JSON", "复制 Flowveil 配置")) { [weak self] in
        guard let self else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(
          String(decoding: self.connection.settings, as: UTF8.self), forType: .string)
        NSWorkspace.shared.activateFileViewerSelecting([self.connection.file])
      }
    } else if !ready {
      let step =
        status?.onlyFlowveil == true
        ? t(
          "Choose “Trust all and continue” at startup only if every pending hook belongs to Flowveil. In /hooks, press t for the same action. Approval applies to all projects.",
          "确认待审核项全部属于 Flowveil 后，在启动提示中选「Trust all and continue」，或在 /hooks 列表按 t。授权对所有项目生效。")
        : t(
          "Open /hooks and review only commands for Flowveil.app. Check disabled entries too. Avoid Trust all when other providers are listed.",
          "打开 /hooks，只审核命令指向 Flowveil.app 的条目，并检查是否被禁用。若含其他来源，请勿全部信任。")
      explain(
        status == nil
          ? t("Verify in Codex", "请在 Codex 中确认")
          : (status?.disabled ?? 0) > 0
            ? t("Enable Flowveil hooks", "请启用 Flowveil 钩子") : t("Review in Codex", "等待 Codex 授权"),
        step + "\n\n"
          + t(
            "Desktop app · Settings → Hooks. Return here to verify.",
            "桌面端可打开 Settings → Hooks。返回此窗口后自动复查。"))
      if CodexConnection.paths.contains(where: { FileManager.default.isExecutableFile(atPath: $0) }
      ),
        let launcher = Bundle.main.url(
          forResource: "Flowveil Connect Codex", withExtension: "command")
      {
        offer(t("Open Codex in Terminal", "打开 Codex 终端")) { [weak self] in
          if !NSWorkspace.shared.open(launcher) {
            self?.info.stringValue =
              self?.t("Run codex in Terminal, then open /hooks.", "请在终端运行 codex，再输入 /hooks。") ?? ""
          }
        }
      }
    } else if !enabled && monitor != nil && monitor?.paused == false {
      explain(
        t("Choose what to save", "选择采集内容"),
        t(
          "Codex approved Flowveil. Enable previews to compare new prompts with tool paths and sampled activity. You can also choose Metadata only in the Prompt timeline menu.",
          "Codex 已授权 Flowveil。开启预览后可对照新提示词、工具指定路径和系统采样。也可在「提示词时间线」菜单中选择「仅元数据」。"))
      offer(t("Enable previews…", "开启提示词预览…")) { [weak self] in
        self?.enable()
        self?.panel.close()
      }
    } else {
      let running = enabled && monitor?.paused == false
      explain(
        running ? t("Codex connected", "Codex 已连接") : t("Check monitor", "检查后台"),
        running
          ? t(
            "Start a new Codex session and send a prompt. Open the timeline to verify delivery. File observations still depend on process monitoring and sampling.",
            "在 Codex 新会话中发送一条提示词，再打开时间线确认收到事件。文件观测仍取决于进程监控和采样。")
          : t("Start or resume monitoring from the Flowveil menu.", "请在 Flowveil 菜单中启动或恢复监控。"))
      if running {
        offer(t("Open prompt audit", "打开提示词审计")) { [weak self] in
          guard let self else { return }
          NSWorkspace.shared.open(self.client.config.report("prompts"))
        }
      }
    }
  }
}
