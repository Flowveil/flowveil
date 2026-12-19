// Licensed under the Apache License, Version 2.0.

import AppKit

if CommandLine.arguments.contains("--status") {
  let status = try? monitor().status()
  var result: [String: Any] = ["login": loginStatus(), "connected": status != nil]
  if let status {
    result["pid"] = status.pid
    result["active"] = status.active
  }
  print(String(decoding: try JSONSerialization.data(withJSONObject: result), as: UTF8.self))
} else {
  let app = NSApplication.shared
  app.setActivationPolicy(.accessory)
  let delegate = AppDelegate()
  app.delegate = delegate
  withExtendedLifetime(delegate) { app.run() }
}
