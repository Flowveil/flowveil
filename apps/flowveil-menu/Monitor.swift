// Licensed under the Apache License, Version 2.0.

import Foundation

enum HookAgent: String, CaseIterable {
  case codex, claude
  var title: String { self == .codex ? "Codex" : "Claude Code" }
  func destination(home: URL) -> URL {
    home.appendingPathComponent(self == .codex ? ".codex/hooks.json" : ".claude/settings.json")
  }
  func command(binary: URL, output: String) -> String {
    func quote(_ value: String) -> String {
      "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
    return "exec " + quote(binary.path) + " monitor hook --agent " + rawValue + " --output "
      + quote(output)
  }
  static let labels = [
    "UserPromptSubmit": "Prompt submitted", "PreToolUse": "Tool started",
    "PostToolUse": "Tool returned", "Stop": "Turn ended",
  ]
  func settings(binary: URL, output: String, named: Bool = true) throws -> Data {
    var rules = [String: Any]()
    var events = Self.labels
    if self == .claude { events["PostToolUseFailure"] = "Tool failed" }
    for (event, label) in events {
      var hook: [String: Any] = [
        "type": "command", "command": command(binary: binary, output: output), "timeout": 3,
      ]
      if named { hook["statusMessage"] = "Flowveil · " + label }
      rules[event] = [["hooks": [hook]]]
    }
    return try JSONSerialization.data(
      withJSONObject: ["hooks": rules],
      options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
  }
  func install(_ data: Data, at url: URL) throws {
    try FileManager.default.createDirectory(
      at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    try data.write(to: url, options: .withoutOverwriting)
  }
}

struct PromptStatus: Codable {
  let mode: String
  let count: Int
}

struct Configuration: Codable {
  let output: String
  let executables: [String]
  let options: [String]

  static var directory: URL {
    FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
      "Library/Application Support/Flowveil", isDirectory: true)
  }

  static func load() throws -> Self {
    let file = directory.appendingPathComponent("monitor.json")
    let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
    guard attributes[.type] as? FileAttributeType == .typeRegular,
      let permissions = attributes[.posixPermissions] as? NSNumber,
      permissions.intValue & 0o077 == 0,
      let size = attributes[.size] as? NSNumber, size.intValue <= 262144
    else { throw MonitorError.configuration }
    let config = try JSONDecoder().decode(Self.self, from: Data(contentsOf: file))
    guard config.output.hasPrefix("/"), !config.executables.isEmpty,
      config.executables.allSatisfy({ $0.hasPrefix("/") })
    else { throw MonitorError.configuration }
    return config
  }

  func startArguments() throws -> [String] {
    let targets = executables.filter { FileManager.default.isExecutableFile(atPath: $0) }
    guard !targets.isEmpty else { throw MonitorError.noTargets }
    return ["start", "--archive-previous", "--output", output]
      + targets.flatMap { ["--executable", $0] } + options
  }

  func taskReport(_ started: Int64) -> URL {
    URL(fileURLWithPath: output, isDirectory: true).appendingPathComponent("task-\(started).html")
  }

  func report(_ page: String) -> URL {
    let file = page == "daily" ? "daily.html" : "index.html"
    let url = URL(fileURLWithPath: output, isDirectory: true).appendingPathComponent(file)
    guard page != "daily", page != "overview",
      var components = URLComponents(url: url, resolvingAgainstBaseURL: false)
    else { return url }
    components.fragment = page == "task-scope" ? page : "page=" + page
    return components.url ?? url
  }
}

struct TaskStatus: Codable {
  let started: Int64
  let running: Bool
  let outside: Int
  let sensitive: Int
}

struct MonitorStatus: Codable {
  let prompts: PromptStatus?
  let task: TaskStatus?
  let state: String
  let pid: Int
  let processes: Int
  let active: Int
  let targets: Int
  let notices: Int
  let highRecent: Int
  let unread: Int?
  let unreadHigh: Int?
  let unreadArchived: Int?
  let notifications: Bool
  let sampleMs: Int64?

  enum CodingKeys: String, CodingKey {
    case state, pid, processes, active, targets, notices, notifications, task, prompts
    case highRecent = "high_recent"
    case unread
    case unreadHigh = "unread_high"
    case unreadArchived = "unread_archived"
    case sampleMs = "sample_ms"
  }

  var paused: Bool { state == "Paused" }

  func indicator(configured: Int) -> String {
    let count = unread ?? 0
    let badge = count > 0 ? "  ● \(count)" : ""
    if paused { return "Ⅱ" + badge }
    if state == "Unavailable" { return "!" + badge }
    return String(active) + (task?.running == true ? " •" : "")
      + (notices > 0 || configured > targets || (unread == nil && highRecent > 0) ? " !" : "")
      + badge
  }
}

enum MonitorError: Error {
  case configuration, noTargets, unavailable
}

enum Command {
  case prompts(String)
  case connect, refresh, pause, resume, stop
  case startTask(String)
  case endTask(Int64)
  case notifications(Bool)
  case markAllRead
}

// All Process and pipe operations run on a serial worker queue. The CLI uses
// the private monitor socket, including when the absolute path exceeds sun_path.
struct Monitor {
  let binary: URL
  let config: Configuration

  @discardableResult
  private func call(_ args: [String]) throws -> Data {
    let process = Process()
    process.executableURL = binary
    process.arguments = ["monitor"] + args
    process.currentDirectoryURL = URL(fileURLWithPath: "/", isDirectory: true)
    process.standardInput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    let output = Pipe()
    process.standardOutput = output
    try process.run()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { throw MonitorError.unavailable }
    return data
  }

  func status() throws -> MonitorStatus {
    try JSONDecoder().decode(
      MonitorStatus.self, from: call(["status", "--json", "--output", config.output]))
  }

  func perform(_ command: Command) throws -> MonitorStatus? {
    let output = ["--output", config.output]
    switch command {
    case .prompts(let mode):
      try call(["prompts", mode] + output)
    case .connect:
      // Attaching never resumes an intentionally paused monitor.
      if let existing = try? status() { return existing }
      try call(config.startArguments())
    case .refresh:
      break
    case .startTask(let path):
      try call(["task-start", "--workspace", path] + output)
    case .endTask(let started):
      try call(["task-end", "--started", String(started)] + output)
    case .pause:
      try call(["pause"] + output)
    case .resume:
      try call(["resume"] + output)
    case .stop:
      try call(["stop"] + output)
      return nil
    case .markAllRead:
      try call(["mark-all-read"] + output)
    case .notifications(let on):
      try call(["notifications", on ? "on" : "off"] + output)
    }
    return try status()
  }
}
