// Licensed under the Apache License, Version 2.0.

import AppKit

// Test the actual menu client with an isolated worker. Never register a login item.
@main
struct Integration {
  @MainActor
  static func main() throws {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let delegate = AppDelegate()
    delegate.installMenu()
    let item = delegate.item
    defer { NSStatusBar.system.removeStatusItem(item) }
    guard let menu = item.menu, menu.items.contains(where: { $0.isEnabled && $0.action != nil })
    else {
      print("FAIL: status item has no usable menu on first click")
      exit(1)
    }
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
    let live = base.appendingPathComponent("live #1")
    let config = Configuration(
      output: live.path,
      executables: ["/usr/bin/true", base.appendingPathComponent("missing").path], options: [])
    let binary = URL(fileURLWithPath: CommandLine.arguments[1])
    let monitor = Monitor(binary: binary, config: config)
    defer { _ = try? monitor.perform(.stop) }
    let first = try monitor.perform(.connect)!
    precondition(first.state == "Waiting" && first.targets == 1 && first.active == 0)
    precondition(first.indicator(configured: 2) == "0 !")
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
    { $0 != live && $0.lastPathComponent.hasPrefix("live #1-") }
    precondition(archives.count == 1)
    let report = try String(
      contentsOf: archives[0].appendingPathComponent("index.html"), encoding: .utf8)
    precondition(report.contains("\"state\":\"Stopped\""))
    print("Menu monitor integration passed")
  }
}
