// Licensed under the Apache License, Version 2.0.

import AppKit

// Test the actual menu client with an isolated worker. Never register a login item.
@main
struct Integration {
  static func testCodexConnection(_ monitor: Monitor, home: URL) throws {
    let c = try CodexConnection(client: monitor, home: home)
    precondition(c.installation == .missing)
    try HookAgent.codex.install(c.legacy, at: c.file)
    precondition(c.installation == .legacy)
    let backup = try c.install()!
    let before = try Data(contentsOf: backup)
    precondition(before == c.legacy && c.installation == .named)
    let repeated = try c.install()
    precondition(repeated == nil)
    func result(_ hooks: [[String: Any]]) throws -> CodexConnection.Summary {
      let data = try JSONSerialization.data(withJSONObject: [
        "result": ["data": [["hooks": hooks, "errors": [], "warnings": []]]]
      ])
      return try c.summary(data)
    }
    var hooks: [[String: Any]] = ["userPromptSubmit", "preToolUse", "postToolUse", "stop"].map {
      [
        "eventName": $0, "command": c.command, "sourcePath": c.file.path, "enabled": true,
        "trustStatus": "untrusted",
      ]
    }
    let pending = try result(hooks)
    precondition(pending.onlyFlowveil && pending.active == 0 && !pending.ready)
    for i in hooks.indices { hooks[i]["trustStatus"] = "trusted" }
    let active = try result(hooks)
    precondition(active.ready)
    hooks[0]["enabled"] = false
    let disabled = try result(hooks)
    precondition(disabled.active == 3 && disabled.disabled == 1 && !disabled.onlyFlowveil)
    hooks[0]["enabled"] = true
    hooks[1]["trustStatus"] = "modified"
    let partial = try result(hooks)
    precondition(partial.active == 3 && !partial.ready)
    var other = hooks[0]
    other["command"] = "echo Flowveil"
    let mixed = try result(hooks + [other])
    precondition(!mixed.onlyFlowveil && mixed.installed == 4)
    let duplicate = try result(hooks + [hooks[0]])
    precondition(!duplicate.onlyFlowveil && duplicate.installed == 3)
    let custom = Data(#"{"hooks":{},"other":true}"#.utf8)
    try custom.write(to: c.file)
    do {
      _ = try c.install()
      preconditionFailure("Overwrote custom hooks")
    } catch MonitorError.configuration {}
    let unchanged = try Data(contentsOf: c.file)
    precondition(unchanged == custom)
  }

  @MainActor
  static func main() throws {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    precondition(AppDelegate.prefersChinese(["zh-Hans-CN", "en-CN"]))
    precondition(AppDelegate.prefersChinese(["zh-TW"]))
    precondition(!AppDelegate.prefersChinese(["en-US", "zh-Hans"]))
    precondition(!AppDelegate.prefersChinese(["fr"]))
    precondition(!AppDelegate.prefersChinese([]))
    let delegate = AppDelegate()
    delegate.installMenu()
    let item = delegate.item
    defer { NSStatusBar.system.removeStatusItem(item) }
    guard let menu = item.menu, menu.items.contains(where: { $0.isEnabled && $0.action != nil })
    else {
      print("FAIL: status item has no usable menu on first click")
      exit(1)
    }
    precondition(!menu.items.contains { ["English", "简体中文"].contains($0.title) })
    guard
      delegate.responds(
        to: #selector(NSApplicationDelegate.applicationShouldHandleReopen(_:hasVisibleWindows:)))
    else {
      print("FAIL: application cannot reopen the menu")
      exit(1)
    }

    let manager = FileManager.default
    let base = manager.temporaryDirectory.appendingPathComponent(
      "Flowveil test " + UUID().uuidString)
    try manager.createDirectory(at: base, withIntermediateDirectories: false)
    defer { try? manager.removeItem(at: base) }
    let live = base.appendingPathComponent("user's live #1")
    let config = Configuration(
      output: live.path,
      executables: ["/usr/bin/true", base.appendingPathComponent("missing").path], options: [])
    let binary = URL(fileURLWithPath: CommandLine.arguments[1])
    let monitor = Monitor(binary: binary, config: config)
    let isolated = base.appendingPathComponent("Test user's settings")
    for agent in HookAgent.allCases {
      let json = try agent.settings(binary: binary, output: isolated.path)
      let settings = try JSONSerialization.jsonObject(with: json) as! [String: Any]
      let hooks = settings["hooks"] as! [String: Any]
      precondition(hooks["UserPromptSubmit"] != nil && hooks["PreToolUse"] != nil)
      precondition((hooks["PostToolUseFailure"] != nil) == (agent == .claude))
      if agent == .codex {
        precondition(hooks.count == 4)
        for event in hooks.keys {
          let groups = hooks[event] as! [[String: Any]]
          let entries = groups[0]["hooks"] as! [[String: Any]]
          let name = entries[0]["statusMessage"] as? String
          guard name?.hasPrefix("Flowveil · ") == true else {
            print("FAIL: no Flowveil name in Codex for \(event)")
            exit(1)
          }
        }
      }
      let target = agent.destination(home: isolated)
      try agent.install(json, at: target)
      let second: Void? = try? agent.install(Data(), at: target)
      precondition(second == nil)
      let installed = try Data(contentsOf: target)
      precondition(installed == json)
    }
    try testCodexConnection(monitor, home: base.appendingPathComponent("Codex home"))
    defer { _ = try? monitor.perform(.stop) }
    let first = try monitor.perform(.connect)!
    precondition(first.state == "Waiting" && first.targets == 1 && first.active == 0)
    precondition(first.prompts?.mode == "off")
    precondition(first.unread == 0 && first.unreadHigh == 0)
    var sample =
      try JSONSerialization.jsonObject(with: JSONEncoder().encode(first)) as! [String: Any]
    sample["unread"] = 3
    sample["unread_high"] = 1
    sample["unread_archived"] = 2
    let unread = try JSONDecoder().decode(
      MonitorStatus.self, from: JSONSerialization.data(withJSONObject: sample))
    precondition(unread.indicator(configured: 1).contains("● 3"))
    precondition(first.unreadArchived == 0 && unread.unreadArchived == 2)
    let cleared = try monitor.perform(.markAllRead)
    precondition(cleared?.unread == 0)
    precondition(config.report("unread").fragment == "page=unread")
    let enabled = try monitor.perform(.prompts("metadata"))!
    precondition(enabled.prompts?.mode == "metadata")
    for agent in HookAgent.allCases {
      let json = try agent.settings(binary: binary, output: live.path)
      let settings = try JSONSerialization.jsonObject(with: json) as! [String: Any]
      let hooks = settings["hooks"] as! [String: Any]
      let group = hooks["UserPromptSubmit"] as! [[String: Any]]
      let entries = group[0]["hooks"] as! [[String: Any]]
      let child = Process()
      child.executableURL = URL(fileURLWithPath: "/bin/sh")
      child.arguments = ["-c", entries[0]["command"] as! String]
      let input = Pipe()
      child.standardInput = input
      try child.run()
      input.fileHandleForWriting.write(
        Data(
          #"{"hook_event_name":"UserPromptSubmit","session_id":"s","turn_id":"t","prompt_id":"p","prompt":"test"}"#
            .utf8))
      try input.fileHandleForWriting.close()
      child.waitUntilExit()
      precondition(child.terminationStatus == 0)
    }
    let recorded = try monitor.status()
    precondition(recorded.prompts?.count == 2)
    let disabled = try monitor.perform(.prompts("off"))!
    precondition(disabled.prompts?.count == 0 && disabled.prompts?.mode == "off")
    precondition(first.indicator(configured: 2) == "0 !")
    precondition(config.report("prompts").fragment == "page=prompts")
    precondition(config.report("sessions").fragment == "page=sessions")
    precondition(config.report("daily").lastPathComponent == "daily.html")
    precondition(manager.fileExists(atPath: config.report("sessions").path))
    let started = try monitor.perform(.startTask(base.path))!.task!
    precondition(started.running && started.outside == 0 && started.sensitive == 0)
    let stale = try? monitor.perform(.endTask(started.started - 1))
    precondition(stale == nil)
    let paused = try monitor.perform(.pause)!
    precondition(paused.paused && paused.indicator(configured: 2) == "Ⅱ")
    let attached = try monitor.perform(.connect)!
    precondition(attached.pid == first.pid && attached.paused)
    precondition(attached.task?.started == started.started)
    let finished = try monitor.perform(.endTask(started.started))!
    precondition(finished.paused && finished.task?.running == false)
    let saved = try String(contentsOf: config.taskReport(started.started), encoding: .utf8)
    precondition(saved.contains("\"gaps\":true") && !saved.contains("echarts.min.js"))
    let resumed = try monitor.perform(.resume)!
    precondition(!resumed.paused)
    let on = try monitor.perform(.notifications(true))!
    precondition(on.notifications)
    let off = try monitor.perform(.notifications(false))!
    precondition(!off.notifications)
    _ = try monitor.perform(.stop)
    let second = try monitor.perform(.connect)!
    precondition(first.pid != second.pid)
    let archives = try manager.contentsOfDirectory(at: base, includingPropertiesForKeys: nil).filter
    { $0 != live && $0.lastPathComponent.hasPrefix(live.lastPathComponent + "-") }
    precondition(archives.count == 1)
    let report = try String(
      contentsOf: archives[0].appendingPathComponent("index.html"), encoding: .utf8)
    precondition(report.contains("\"state\":\"Stopped\""))
    print("Menu monitor integration passed")
  }
}
