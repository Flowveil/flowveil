// Licensed under the Apache License, Version 2.0.
// Optional development check. Playwright is not a Flowveil runtime dependency.
// Usage: NODE_PATH=/path/to/test-tools/node_modules node tools/test-report-browser.cjs /path/to/flowveil [new-artifact-directory]

const { chromium } = require("playwright");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { pathToFileURL } = require("node:url");
const snapshotAt = Date.parse("2026-12-16T12:01:30Z");

// Linux CI cannot sample macOS processes. Exercise the same dashboard scripts
// with controlled snapshots, including a replacement that leaves totals flat.
function watchFixture(root, repository) {
  const source = (name) =>
    fs
      .readFileSync(
        path.join(repository, "apps/flowveil-cli/src/report", name),
        "utf8",
      )
      .replaceAll("\r\n", "\n");
  const at = snapshotAt;
  const series = Array.from({ length: 46 }, (_, i) => ({
    at: at - (45 - i) * 2000,
    processes: 3,
    connections: 2,
    files: 3,
    appeared: i ? [0, 0, i === 45 ? 1 : 0] : null,
    disappeared: i ? [0, 0, i === 45 ? 1 : 0] : null,
  }));
  const frame = {
    at,
    series,
    remaining: 0,
    state: "Sampling",
    health: {
      complete: 46,
      partial: 1,
      failed: 0,
      last_complete: at,
      gaps: 1,
      continuous_ms: 80000,
      gap_ms: 10000,
      open: null,
      recent: [{ from: at - 30000, to: at - 20000, reason: "Manual pause" }],
    },
    name: "Synthetic fixture",
    rules: 0,
    recent: [],
    review: {
      started: at - 90000,
      activity: {
        date: "2026-12-16",
        since: at - 90000,
        samples: 46,
        gaps: false,
        programs: 0,
        outside: 1,
        peers: 1,
        matches: 1,
        linked: 1,
        current: [[1, "Configured sensitive path"]],
        traces: [
          {
            at: at - 4000,
            pid: 102,
            path: "/demo/test.rs",
            hint: "Configured sensitive path",
            chain: [
              ["agent", 101],
              ["helper", 102],
            ],
            peer: [at, "[2001:db8::1]:8080"],
          },
        ],
      },
      workspaces: ["/demo"],
      persistent: true,
      outside: [0],
      items: [
        {
          id: 2,
          at,
          agent: "agent #1",
          program: "helper",
          pid: 102,
          chain: [
            ["agent", 101],
            ["helper", 102],
          ],
          kind: "peer",
          resource: "[2001:db8::1]:8080",
        },
        {
          id: 1,
          at,
          agent: "agent #1",
          program: "agent",
          pid: 101,
          chain: [["agent", 101]],
          kind: "outside",
          resource: "/other/base.txt",
        },
      ],
      total: 16,
      profiles: [
        {
          agent: "agent #1",
          roots: [101],
          counts: [3, 3, 2],
          week: { days: 2, samples: 21, mean: [3, 2, 1] },
          month: { days: 9, samples: 80, mean: [3, 4, 1] },
        },
      ],
    },
    processes: {
      101: ["agent", 1],
      102: ["helper", 101],
      103: ["helper", 101],
    },
    files: [
      [101, "/other/base.txt"],
      [102, "/demo/test.rs"],
      [103, "/demo/extra.rs"],
    ],
    peers: [
      [101, "192.0.2.1:443"],
      [102, "[2001:db8::1]:8080"],
    ],
  };
  for (let i = 0; i < 14; i++)
    frame.review.items.push({
      ...frame.review.items[1],
      id: 3 + i,
      resource: "/private/var/folders/xx/T/test-" + i,
    });
  frame.review.activity.outside += 14;
  const js = [
      "locale.js",
      "zh-CN.js",
      "navigation.js",
      "feedback.js",
      "alerts.js",
      "resources.js",
      "relevance.js",
      "sessions.js",
      "scope.js",
      "tasks.js",
      "repetition.js",
      "audit.js",
      "replay.js",
      "watch.js",
    ]
      .map(source)
      .join("\n"),
    charts = source("echarts.min.js"),
    css = source("watch.css") + "\n" + source("locale.css");
  const hash = (s) =>
    "sha256-" + crypto.createHash("sha256").update(s).digest("base64");
  const html = source("watch.html")
    .replace("{{activity}}", source("activity.svg"))
    .replace("{{style_hash}}", hash(css))
    .replace("{{script_hash}}", hash(js))
    .replace("{{chart_hash}}", hash(charts));
  const write = (name) =>
    fs.writeFileSync(
      path.join(root, name),
      html +
        `<style>${css}</style><script id="evidence-data" type="application/json">${JSON.stringify(frame)}</script><script>${charts}</script><script>${js}</script></body></html>`,
    );
  frame.daily = true;
  write("watch.html");
  const hit = {
    agent: "Agent A",
    root: 7,
    pid: 8,
    program: "helper",
    path: "/other/<test>/.env",
    hint: "Environment file",
    at: at - 5000,
  };
  const empty = { count: 0, rows: [] };
  frame.review.task = {
    started: at - 60000,
    ended: at,
    workspace: "/project/" + "a".repeat(96),
    gaps: true,
    comparisons: 19,
    agents: { "Agent A": 1 },
    inside: empty,
    outside: empty,
    routine: empty,
    sensitive: { count: 1, rows: [hit] },
    linked: { count: 1, rows: [{ ...hit, peer: [at, "192.0.2.1:443"] }] },
  };
  write("scope.html");
  delete frame.review.task;
  {
    const previous = frame.review;
    const example = (at, id, tool, kind = "program") => ({
      id,
      group: id,
      task: id,
      at,
      kind,
      agent: "Agent A",
      resource: tool,
      chain: [
        ["agent", 101],
        [tool, 110 + id],
      ],
    });
    const events = [
      example(at - 86400000, 1, "git-remote-https"),
      example(at - 14000, 2, "python3.12"),
      example(at - 12000, 3, "cp"),
      example(at - 10000, 4, "curl"),
      example(at - 8000, 5, "ssh"),
      example(at - 6000, 6, "tar"),
      example(at - 4000, 7, "Python"),
      example(at - 2000, 8, "zsh"),
      { ...example(at, 9, "agent", "peer"), resource: "127.0.0.1:7890" },
    ];
    const row = {
      processes: 2,
      measured: 2,
      paired: 2,
      cpu: 120,
      rss: 1048576,
      read: 1024,
      written: 4096,
    };
    const usage = {
      names: { 1: "Agent A", 2: "Agent B" },
      points: series.map(({ at }, i) => ({
        at,
        continuous: i !== 0 && i !== 10,
        apps: {
          1: { ...row, paired: i === 10 ? 0 : 2 },
          2: {
            ...row,
            measured: 0,
            paired: 0,
            cpu: 0,
            rss: 0,
            read: 0,
            written: 0,
          },
        },
      })),
    };
    frame.review = {
      ...previous,
      usage,
      alerts: {
        notifications: { enabled: true, submitted: 1, failed: 0, limited: 2 },
        items: [
          "peer",
          "sensitive",
          "outside",
          "repeat",
          "burst",
          "cpu",
          "memory",
          "linked",
        ].map((kind, index) => ({
          kind,
          id: index + 1,
          at,
          last: at,
          agent: 1,
          name: "Agent A",
          high: !["peer", "outside", "repeat"].includes(kind),
          count: 2,
          samples:
            kind === "peer"
              ? ["192.0.2.1:443"]
              : ["/demo/" + "a".repeat(120) + "<test>"],
          chain: [
            ["agent", 101],
            ["helper", 102],
          ],
          value: 120,
          threshold: 100,
        })),
      },
      activity: { ...previous.activity, traces: [], matches: 0, linked: 0 },
      replay: { total: events.length, events },
    };
    frame.targets = [
      { name: "Agent A", active: true },
      { name: "Agent B", active: false, issue: "Waiting for launch" },
    ];
    write("views.html");
    {
      // The two high-priority findings have different evidence. Only the
      // exact tool request links to the first turn. A new peer on its own
      // is unrelated to either, even though it appeared at the same time.
      const saved = frame.review;
      const [base, , outside, repeat, ...metrics] = saved.alerts.items;
      const edit = {
        ...base,
        id: 20,
        kind: "edit",
        agent: 0,
        name: "codex",
        count: 1,
        high: true,
        risk: "high",
        evidence: "hook",
        reason: "read-only",
        tool: "Edit",
        at: at - 4000,
        last: at - 4000,
        outcome: "failed",
        chain: [],
        samples: [],
      };
      const peer = {
        ...example(at, 51, "worker", "peer"),
        resource: "192.0.2.51:443",
      };
      const items = [
        edit,
        {
          ...base,
          id: 21,
          risk: "high",
          high: true,
          reason: "no-network",
          evidence: "process",
          chain: peer.chain,
          samples: [peer.resource],
        },
        {
          ...base,
          id: 22,
          risk: "medium",
          reason: "new-peer",
          evidence: "sample",
        },
        {
          ...outside,
          risk: "low",
          reason: "outside-workspace",
          evidence: "sample",
        },
        { ...outside, id: 23, risk: "normal", evidence: "sample" },
        { ...repeat, risk: "low", reason: "repeat", evidence: "sample" },
        ...metrics
          .filter((i) => ["cpu", "memory", "burst"].includes(i.kind))
          .map((i) => ({
            ...i,
            high: false,
            risk: "health",
            reason: "runtime",
            evidence: "aggregate",
            samples: [],
            chain: [],
          })),
      ];
      frame.review = {
        ...saved,
        started: at - 55555,
        alerts: { ...saved.alerts, items },
        replay: { total: 1, events: [peer] },
        prompts: {
          mode: "preview",
          unmatched: 0,
          turns: [
            {
              agent: "codex",
              number: 1,
              session_number: 1,
              at: at - 9000,
              ended: at - 3000,
              preview: "Read only. Review theme.css.",
              links: [],
              tools: [
                {
                  name: "Read",
                  at: at - 5000,
                  exact: true,
                  result: "returned",
                },
                {
                  name: edit.tool,
                  at: edit.at,
                  exact: true,
                  result: edit.outcome,
                  finding: edit.id,
                },
              ],
            },
            {
              agent: "claude",
              number: 2,
              session_number: 2,
              at: at - 2000,
              ended: null,
              preview: "No network. Inspect tests.",
              links: [[peer.id, "process"]],
              tools: [
                {
                  name: "Bash",
                  at: at - 1000,
                  exact: true,
                  result: "returned",
                },
              ],
              alert_links: [[21, 0, peer.id, "process"]],
              alert_reasons: {
                [peer.id]: {
                  name: "Bash",
                  exact: true,
                  at: at - 1000,
                  kind: "recent",
                },
              },
            },
          ],
        },
      };
      write("risks.html");
      frame.review.started = at - 55556;
      frame.review.alerts.feedback = {
        totals: { expected: 0, abnormal: 0, correct: 0, wrong: 0 },
        entries: {},
      };
      frame.review.alerts.inbox = [
        {
          id: "a20",
          archive: "live-20261219-120000-123456789",
          finding: edit.id,
          kind: edit.kind,
          last: at - 200000,
          high: true,
          read: true,
        },
      ];
      // #21 has a prompt only on the connection, #22 a candidate only.
      items[1] = {
        ...items[1],
        kind: "linked",
        reason: "sensitive-peer",
        evidence: "sequence",
        samples: ["/demo/.env", peer.resource],
        value: 2,
      };
      items[2] = {
        ...items[2],
        kind: "repeat",
        reason: "launch-growth",
        task: 42,
        value: 8,
        pattern: "d".repeat(64),
        samples: ["helper"],
      };
      const turn = frame.review.prompts.turns[1];
      turn.alert_links = [[21, 1, peer.id, "process"]];
      turn.alert_contexts = [[22, 0, false]];
      frame.controls = {
        port: 12345,
        nonce: "test-only",
        rules: {},
        expected: {},
      };
      frame.remaining = 60;
      write("feedback.html");
      frame.remaining = 0;
      delete frame.controls;
      frame.review = saved;
    }

    {
      const live = frame.review;
      const archive = "live-20261219-120000-123456789";
      const [peer, sensitive, outside] = live.alerts.items;
      const findings = [
        { ...sensitive, id: 1, name: "Previous agent" },
        { ...outside, id: 2 },
        { ...peer, id: 3 },
      ];
      const inbox = findings.map(({ id, kind, name, high }) => ({
        id: "a" + id,
        archive,
        finding: id,
        kind,
        name,
        last: at - 200000,
        high,
        read: id === 3,
        legacy: id === 2,
      }));
      // Both snapshots reuse finding #1. The link must reveal the actual
      // finding in the source report, even if it has its own older inbox.
      fs.mkdirSync(path.join(root, archive));
      fs.mkdirSync(path.join(root, "live"));
      frame.review = {
        ...live,
        started: at - 300000,
        alerts: {
          ...live.alerts,
          items: findings,
          inbox: [{ ...inbox[0], archive: "live-20261218-120000-123456789" }],
        },
      };
      frame.state = "Stopped";
      write(archive + "/index.html");
      frame.review = {
        ...live,
        started: at - 50000,
        prompts: { mode: "metadata", turns: [], unmatched: 0 },
        alerts: { ...live.alerts, items: [peer], inbox },
      };
      write("live/index.html");
      frame.state = "Sampling";
      frame.review = live;
    }
    frame.review = {
      ...frame.review,
      replay: { total: 1, events: events.slice(0, 1) },
    };
    write("yesterday.html");
    const pattern = "c".repeat(64);
    const cmd = { ...example(at - 9000, 41, "make"), pattern };
    const file = {
      ...cmd,
      id: 42,
      kind: "workspace",
      resource: "/demo/a.txt",
      at: at - 8000,
    };
    const peer = {
      ...cmd,
      id: 43,
      kind: "peer",
      resource: "192.0.2.7:443",
      at,
    };
    const repeat = {
      ...frame.review.alerts.items[3],
      pattern,
      chain: cmd.chain,
      task: 41,
      at,
      last: at,
      count: 1,
      value: 6,
    };
    const second = { ...example(at, 44, "make"), pattern };
    frame.review = {
      ...frame.review,
      started: at - 70000,
      replay: { total: 4, events: [cmd, file, peer, second] },
      alerts: {
        ...frame.review.alerts,
        items: [
          repeat,
          { ...repeat, id: 10 },
          { ...repeat, id: 11, pattern: undefined, task: 44 },
        ],
      },
    };
    const change = {
      at: at - 5000,
      path: file.resource,
      open: [cmd.chain],
      after: { bytes: 9, modified: at },
    };
    frame.changes = {
      status: "active",
      at,
      counts: [3, 0, 0],
      files: 3,
      events: [
        change,
        { ...change, open: [second.chain] },
        { ...change, at: at - 20000 },
      ],
    };
    write("sessions.html");
    frame.review.replay.events.push(
      {
        ...file,
        id: 45,
        resource: "/other/controller.rs",
        boundary: "outside",
      },
      { ...file, id: 46, resource: "/demo/.env", hint: "Environment file" },
      { ...file, id: 47, resource: "/demo/theme.css" },
      { ...peer, id: 48, after_sensitive: true },
    );
    frame.review.prompts = {
      mode: "preview",
      unmatched: 1,
      turns: [
        {
          agent: "codex",
          number: 1,
          session_number: 1,
          at: at - 14500,
          ended: at + 1000,
          preview: "Check <test> theme.css " + "x".repeat(100),
          tools: [
            { name: "Bash", at: at - 10000, exact: true, result: "returned" },
          ],
          links: [
            [42, "process"],
            [43, "time"],
            [45, "process"],
            [46, "process"],
            [47, "process"],
            [48, "process"],
            [9, "time"],
          ],
        },
        {
          agent: "claude",
          number: 2,
          session_number: 2,
          at,
          ended: null,
          redacted: true,
          tools: [],
          links: [],
        },
      ],
    };
    frame.review.alerts.items = [
      {
        ...repeat,
        id: 12,
        kind: "sensitive",
        task: undefined,
        high: true,
        last: file.at,
        at: file.at,
        samples: ["/demo/.env"],
      },
      {
        ...repeat,
        id: 13,
        kind: "outside",
        task: undefined,
        last: file.at + 1,
        samples: ["/other/controller.rs"],
      },
    ];
    frame.review.items = [
      {
        id: 490,
        kind: "outside",
        resource: "/other/controller.rs",
        at: file.at,
        agent: "Agent A",
        program: "make",
        pid: 151,
        chain: cmd.chain,
      },
    ];
    write("prompts.html");
    const tool = {
      name: "Read",
      at: at - 12000,
      exact: true,
      result: "returned",
    };
    const target = {
      path: "/demo/private.key",
      sensitive: true,
      observation: null,
    };
    frame.review.prompts.turns[0].tools = [
      { ...tool, file: target },
      { ...tool, file: { ...target, path: "/demo/.env", observation: 46 } },
      {
        ...tool,
        file: { ...target, path: "/demo/failed.key" },
        result: "failed",
      },
      { ...tool, file: { ...target, path: "/demo/pending.key" }, result: null },
      {
        ...tool,
        file: { ...target, path: "/demo/theme.css", sensitive: false },
      },
    ];
    write("hook-files.html");
    const [first, secondTurn] = frame.review.prompts.turns;
    {
      // The second sensitive path replaced #11 in a grouped alert. Both
      // original samples have left replay. The outside path is still in it.
      const saved = frame.review;
      const older = {
        finding: 11,
        sample: 0,
        observation: 77,
        at: at - 10000,
        kind: "sensitive",
        resource: "/demo/.env",
        chain: cmd.chain,
        basis: "process",
        reason: { name: "Read", exact: true, at: at - 11234, kind: "recent" },
        high: true,
        hint: "Environment file",
      };
      const current = {
        ...older,
        finding: 12,
        observation: 78,
        at: at - 4000,
        resource: "/demo/.env.local",
        reason: { ...older.reason, at: at - 4500 },
      };
      const outside = {
        ...current,
        finding: 13,
        observation: 79,
        at,
        kind: "outside",
        resource: "/other/" + "x".repeat(96) + "/controller.rs",
        high: false,
        hint: undefined,
      };
      const evidence = [outside, current];
      frame.review = {
        ...saved,
        replay: {
          total: 79,
          events: [
            {
              ...file,
              id: 79,
              at,
              kind: "outside",
              resource: outside.resource,
            },
          ],
        },
        alerts: {
          ...saved.alerts,
          items: evidence.map((row) => ({
            ...repeat,
            task: undefined,
            id: row.finding,
            kind: row.kind,
            at: row.at,
            last: row.at,
            high: row.high,
            count: row === current ? 2 : 1,
            samples:
              row === current ? [row.resource, older.resource] : [row.resource],
          })),
        },
        prompts: {
          mode: "preview",
          unmatched: 0,
          turns: [
            {
              ...first,
              ended: at - 8000,
              preview: "Read-only review. Inspect the stylesheet.",
              tools: [
                { ...tool, at: older.reason.at },
                { ...tool, name: "Write", at: at - 9000 },
              ],
              links: [],
              audit: [older],
            },
            {
              ...first,
              number: 2,
              at: at - 6000,
              preview: "Check theme.css",
              tools: [{ ...tool, at: current.reason.at }],
              links: [[79, "process"]],
              audit: evidence,
              alert_links: evidence.map((row) => [
                row.finding,
                row.sample,
                row.observation,
                row.basis,
              ]),
              alert_reasons: { 78: current.reason, 79: outside.reason },
            },
            {
              ...secondTurn,
              number: 3,
              missing_submit: true,
              redacted: false,
              preview: null,
              tools: [{ ...tool, at }],
            },
          ],
        },
      };
      write("prompt-audit.html");
      frame.review = saved;
    }
    // Synthetic turns with no preview, with mixed duplicate evidence and
    // with an observation already outside the retained window.
    frame.review.prompts.turns = [
      {
        ...first,
        preview: null,
        links: [[46, "process"]],
        tools: first.tools.slice(0, 2),
      },
      { ...secondTurn, links: [[999, "time"]] },
      {
        ...secondTurn,
        number: 3,
        tools: [
          {
            ...tool,
            result: "failed",
            file: { ...target, path: "/demo/<sample>.key" },
          },
        ],
      },
    ];
    write("turn-highlights.html");
    frame.review.prompts.turns = [
      {
        ...first,
        links: [],
        tools: [],
        preview: "Inspect the stylesheet",
        alert_links: [[81, 0, 12, "process"]],
        alert_reasons: {
          12: {
            at: at - 14400,
            kind: "outstanding",
            name: "Bash",
            exact: true,
          },
        },
      },
      {
        ...secondTurn,
        links: [],
        preview: "WITHHELD_TEST",
        redacted: true,
        alert_links: [[81, 1, 13, "time"]],
        alert_reasons: {
          13: { at: at - 200, kind: "recent", name: "Read", exact: false },
        },
      },
    ];
    frame.review.alerts.items = [
      {
        ...repeat,
        kind: "linked",
        task: undefined,
        id: 81,
        high: true,
        value: 2,
        last: at,
        samples: ["/demo/.env", "192.0.2.7:443"],
      },
      {
        ...repeat,
        kind: "outside",
        task: undefined,
        id: 82,
        last: at - 30000,
        samples: ["/other/old"],
      },
      {
        ...repeat,
        kind: "cpu",
        task: undefined,
        id: 83,
        samples: [],
        threshold: 100,
      },
      {
        ...repeat,
        kind: "peer",
        task: undefined,
        id: 84,
        last: at - 100,
        samples: ["192.0.2.5:443"],
      },
    ];
    frame.series.push({ ...series.at(-1), at: at - 100, appeared: null });
    write("retained-prompts.html");
    frame.review.prompts.mode = "metadata";
    frame.review.prompts.turns[0].preview = null;
    write("metadata-prompts.html");
    // The file and connection have different candidates. The file's turns
    // were still open at sampling time but have since ended.
    const candidate = (number, preview, ...alert_contexts) => ({
      ...first,
      number,
      preview,
      tools: [],
      links: [],
      alert_contexts,
    });
    frame.review.alerts.items[1] = {
      ...frame.review.alerts.items[1],
      kind: "sensitive",
      last: file.at,
      samples: ["/demo/.env"],
    };
    frame.review.prompts = {
      mode: "preview",
      unmatched: 0,
      turns: [
        // Include a conflicting candidate on 82 to test link precedence.
        candidate(1, "Inspect <test> .env", [81, 0, false], [82, 0, false]),
        candidate(2, "Check styles", [81, 0, false], [84, 0, true]),
        candidate(3, "Run tests", [81, 0, false]),
        {
          ...candidate(4, "WITHHELD_TEST", [81, 1, false]),
          redacted: true,
        },
        {
          ...first,
          number: 5,
          missing_submit: true,
          preview: null,
          tools: [first.tools[1]],
          links: [[46, "process"]],
        },
      ],
    };
    write("candidate-prompts.html");
    // Even inconsistent snapshots must not reveal a stale preview.
    frame.review.prompts.mode = "metadata";
    write("candidate-metadata.html");
    frame.review.prompts.mode = "off";
    write("candidate-disabled.html");
    frame.review.prompts = { mode: "preview", turns: [], unmatched: 2 };
    write("unmatched-prompts.html");
    frame.review.prompts = { mode: "off", turns: [], unmatched: 0 };
    write("disabled-prompts.html");
    frame.series.pop();
    delete frame.changes;
    frame.review = previous;
    delete frame.targets;
  }
  {
    const review = frame.review,
      events = [],
      family = "a".repeat(64);
    const child = (i, name, offset, signature = family) => {
      const id = events.length + 1;
      const event = {
        id,
        group: id,
        agent: "Agent A",
        chain: [
          ["agent", 101],
          ["sh", 102],
          [name, i],
        ],
        resource: name,
        at: at + offset,
        kind: "program",
        family: signature,
      };
      events.push(event);
      return event;
    };
    for (let i = 0; i < 6; i++) {
      const e = child(200 + i, "curl", i * 4000);
      events.push({
        ...e,
        id: events.length + 1,
        kind: "peer",
        resource: "127.0.0.1:7890",
        listener: { name: "ClashX", pid: 987 },
      });
      child(300 + i, "parallel", 0);
      child(400 + i, "split", i * 4000, i < 3 ? family : "b".repeat(64));
      child(500 + i, "infrequent", i * 46000);
      child(600 + i, "two-ticks", i < 3 ? 0 : 10000);
      const sensitive = child(700 + i, "helper", i * 5000, "d".repeat(64));
      if (!i)
        events.push({
          ...sensitive,
          id: events.length + 1,
          kind: "outside",
          resource: "/tmp/.env",
          hint: "Environment file",
        });
    }
    const items = Array.from({ length: 9 }, (_, i) => ({
      id: 901 + i,
      at: at - i * 1000,
      agent: "Agent A",
      pid: 200 + i,
      program: "curl",
      chain: [
        ["agent", 101],
        ["sh", 102],
        ["curl", 200 + i],
      ],
      family: i === 6 ? "b".repeat(64) : family,
      resource: i === 8 ? "/tmp/.env" : (i === 7 ? "/tmp/other/" : "/tmp/") + i,
      hint: i === 8 ? "Environment file" : null,
      kind: "outside",
    }));
    frame.review = {
      ...review,
      started: at - 120000,
      replay: { generation: 1, total: events.length, events },
      items,
      total: items.length,
    };
    write("repetition.html");
    child(220, "curl", 24000);
    frame.review.replay.total = events.length;
    write("new-repetition.html");
    frame.review = review;
  }
  const change = (id, group, kind, resource, chain, extra = {}) => ({
    id,
    group,
    at: at + (id - 520) * 1000,
    kind,
    resource,
    chain,
    agent: "Agent A",
    hint: null,
    baseline: false,
    ...extra,
  });
  const rust = [
    ["agent", 101],
    ["cargo", 112],
    ["rustc", 113],
  ];
  const git = [
    ["agent", 101],
    ["git", 114],
    ["git-remote-https", 115],
  ];
  frame.review.replay = {
    total: 520,
    events: [
      change(513, 513, "program", "rustc", rust),
      change(514, 513, "workspace", "/demo/test.rs", rust),
      change(515, 515, "program", "git-remote-https", git),
      change(516, 515, "peer", "192.0.2.2:443", git),
      change(517, 517, "outside", "/data/.env", [["other", 201]], {
        hint: "Environment file",
        agent: "Agent B",
        baseline: true,
      }),
      change(518, 518, "program", "helper", [
        ["agent", 101],
        ["helper", 102],
      ]),
      change(519, 519, "file", "/tmp/test", [
        ["agent", 101],
        ["chrome-headless-shell", 122],
      ]),
      change(520, 519, "file", "/tmp/<img onerror=alert(1)>", [
        ["agent", 101],
        ["chrome-headless-shell", 122],
      ]),
    ],
  };
  write("replay.html");
  {
    const original = frame.review.replay;
    const root = [
      ["agent", 101],
      ["sh", 121],
    ];
    const run = [...root, ["npm test", 122]];
    const browser = [...run, ["node", 123], ["chrome-headless-shell", 124]];
    const other = [...root, ["chrome-headless-shell", 125]];
    const events = [
      change(530, 530, "program", "npm test", run, { task: 530 }),
      change(531, 530, "program", "chrome-headless-shell", other, {
        task: 530,
      }),
      change(532, 532, "program", "npm test", run, { task: 532 }),
      change(533, 532, "program", "chrome-headless-shell", browser, {
        task: 532,
      }),
      change(534, 532, "outside", "/tmp/<img src=x>", browser, { task: 532 }),
      change(535, 535, "outside", "/tmp/<img src=x>", browser, {
        task: 532,
        at: at + 51000,
      }),
      change(536, 535, "peer", "127.0.0.1:7890", browser, {
        task: 532,
        at: at + 51000,
        listener: { name: "ClashX", pid: 321 },
      }),
      change(537, 537, "outside", "/demo/.env", browser, {
        task: 537,
        at: at + 60000,
        hint: "Environment file",
        agent: "Agent B",
      }),
    ];
    frame.review.replay = { events, total: events.length, generation: 1 };
    write("tasks.html");
    frame.review.replay = original;
  }
  const stamp = { bytes: 12, modified: at - 6000 };
  const opened = {
    at,
    path: "/demo/test.rs",
    before: stamp,
    after: { bytes: 25, modified: at },
    open: [rust],
    sensitive: false,
  };
  frame.changes = {
    status: "active",
    at,
    files: 55,
    counts: [1, 1, 1],
    sensitive: 1,
    gaps: true,
    events: [
      opened,
      {
        ...opened,
        path: "/demo/.env",
        sensitive: true,
        before: null,
        open: [],
      },
      { ...opened, path: "/demo/<img src=x>", after: null, open: [] },
    ],
  };
  frame.review.listeners = {
    "127.0.0.1:7890": { name: "ClashX", pid: 233, wildcard: false },
  };
  frame.peers.push([102, "127.0.0.1:7890"], [103, "[::1]:4567"]);
  frame.review.replay.events.push(
    change(521, 521, "peer", "127.0.0.1:7890", git, {
      listener: { name: "Old listener", pid: 190, wildcard: true },
    }),
  );
  write("audit.html");
  frame.peers.splice(-2);
  delete frame.changes;
  delete frame.review.listeners;
  delete frame.review.replay;

  const date = "2026-12-16",
    prior = "2026-12-15";
  const counts = [1, 2, 3, 4];
  const reportDay = {
    first: at - 10000,
    last: at,
    samples: 5,
    partial: 1,
    failed: 0,
    gaps: true,
    missed: 1,
    idle_samples: 3,
    issue_samples: 0,
    wakeups: 2,
    matches: 2,
    linked: 1,
    temp_or_cache: 1,
    scans: Array.from({ length: 24 }, (_, h) => (h === 12 ? 5 : 0)),
    hours: Array.from({ length: 24 }, (_, h) =>
      h === 12 ? counts : [0, 0, 0, 0],
    ),
    apps: { "Test agent": counts },
    unassigned: [0, 0, 0],
  };
  const report = {
    generated: at,
    today: date,
    yesterday: prior,
    persistent: true,
    save_failed: false,
    days: {
      [date]: reportDay,
      [prior]: { ...reportDay, recovered: true, unassigned: [0, 5, 1] },
    },
  };
  const dailyJs = ["locale.js", "zh-CN.js", "daily.js"].map(source).join("\n");
  const dailyCss = source("daily.css") + "\n" + source("locale.css");
  const dailyHtml = source("daily.html")
    .replace("{{style_hash}}", hash(dailyCss))
    .replace("{{script_hash}}", hash(dailyJs))
    .replace("{{chart_hash}}", hash(charts));
  fs.writeFileSync(
    path.join(root, "daily.html"),
    dailyHtml +
      `<style>${dailyCss}</style><script id="evidence-data" type="application/json">${JSON.stringify(report)}</script><script>${charts}</script><script>${dailyJs}</script></body></html>`,
  );

  // Nested target, with its own helper. Its open files must not leak
  // into the parent application's summary or evidence selection.
  frame.review.applications = {
    "copilot-runtime #2": "GitHub Copilot · VS Code",
  };
  frame.review.profiles.push({
    ...frame.review.profiles[0],
    agent: "copilot-runtime #2",
    roots: [104],
    counts: [2, 3, 0],
  });
  frame.processes[104] = ["copilot-runtime", 101];
  frame.processes[105] = ["helper", 104];
  frame.files.push(
    [104, "/demo/.copilot/logs/process.log"],
    [104, "/demo/.copilot/logs/worker.lock"],
    [105, "/demo/.copilot/session-state/abc/inuse.105.hold"],
  );
  write("applications.html");
  frame.targets = [
    { name: "Agent", active: true, following: true, version: "2.1.0" },
    { name: "Other", active: false, issue: "Release changed" },
  ];
  frame.remaining = 0;
  frame.health.sleep_ms = 8000;
  frame.health.recent[0].sleep_ms = 8000;
  frame.review.started += 1;
  frame.review.activity.traces = [];
  frame.review.activity.linked = 0;
  frame.review.items = [];
  const addPeer = (ms, host, agent = "agent #1", program = "helper") => {
    const id = frame.review.items.length + 1;
    const pid = 200 + id;
    frame.review.items.push({
      kind: "peer",
      id,
      agent,
      program,
      pid,
      chain: [[program, pid]],
      at: at - ms,
      resource: host + ":" + (5000 + id),
    });
  };
  for (let i = 0; i < 8; i++) addPeer(i * 500, "127.0.0.1");
  addPeer(4500, "127.0.0.1", "other #2");
  addPeer(4500, "127.0.0.1", "agent #1", "other");
  addPeer(4500, "198.51.100.9");
  addPeer(4500, "[::1]");
  addPeer(4700, "[::1]");
  addPeer(5100, "127.0.0.1");
  frame.review.total = frame.review.items.length;
  write("coverage.html");
}

async function view(page, id) {
  const link = page.locator('#sections [data-page="' + id + '"]');
  await link.click();
  assert.equal(await link.getAttribute("aria-current"), "page");
}

async function checkViews(page, open) {
  await open("scope.html");
  await language(page, "en");
  const scope = page.locator("#task-scope");
  assert.match(await scope.innerText(), /Sensitive path/);
  await scope.locator("summary").first().click();
  assert.match(await scope.innerText(), /192.0.2.1:443/);
  assert.equal(await scope.locator("test").count(), 0);
  await language(page, "zh-CN");
  assert.match(await scope.innerText(), /采样缺口/);
  assert.match(await scope.innerText(), /不能证明/);
  await page.setViewportSize({ width: 375, height: 844 });
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth + 1,
    ),
  );
  await page.setViewportSize({ width: 1280, height: 960 });
  await language(page, "en");
  await open("views.html");
  await language(page, "en");
  assert.equal(await page.locator("#sections a").count(), 8);
  const tasks = page.locator("#task-list");
  assert.match(await page.locator("#summary").innerText(), /TCP connection/);
  assert.match(await tasks.innerText(), /Python/);
  await page.locator("#task-more").click();
  for (const phrase of [
    "web request tool",
    "remote access or sync tool",
    "file or text utility",
    "archive tool",
    "ran a shell",
    "language runtime",
  ])
    assert((await tasks.innerText()).includes(phrase), phrase);
  assert.doesNotMatch(await tasks.innerText(), /HTTPS helper/);
  await page.locator("#task-filter").selectOption("all");
  await page.locator("#task-more").click();
  assert.match(await tasks.innerText(), /HTTPS helper/);
  await page.locator('#overview-links [href="#resources"]').click();
  const stats = page.locator(".resource-stats");
  assert.match(await stats.innerText(), /120.0%/);
  assert.match(await stats.innerText(), /1.0 MiB/);
  assert.match(await stats.innerText(), /4.0 KiB\/s/);
  assert.match(
    await page.locator("#resource-coverage").innerText(),
    /Of 4 processes, 2/,
  );
  await page.locator("#resource-app").selectOption("2");
  assert.deepEqual(await stats.locator("b").allTextContents(), [
    "—",
    "—",
    "—",
    "—",
  ]);
  await page.locator(".resource-row").nth(1).click();
  await stats.locator("button").nth(3).click();
  await page.waitForSelector("#resource-chart canvas");
  await language(page, "zh-CN");
  assert.match(
    await page.locator("#resources h2").first().innerText(),
    /Agent A · 磁盘写入/,
  );
  await page.reload();
  assert.equal(await page.locator("#resource-app").inputValue(), "1");
  assert.match(
    await page.locator("#resources h2").first().innerText(),
    /磁盘写入/,
  );
  await view(page, "settings");
  assert.match(await page.locator("#target-note").innerText(), /未运行/);
  assert.equal(await page.locator(".target-warning").count(), 0);
  await page.locator("#preferences button").click();
  assert(await page.locator("#rules").isVisible());
  await page.keyboard.press("Escape");
  await page.goBack();
  await page.waitForSelector("#resource-chart canvas");
  await language(page, "en");
  await page.setViewportSize({ width: 375, height: 844 });
  for (const id of [
    "sessions",
    "activity",
    "files",
    "network",
    "resources",
    "alerts",
    "settings",
    "overview",
  ]) {
    await view(page, id);
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
      id,
    );
  }
  await page.setViewportSize({ width: 1280, height: 960 });
  await page.locator('#overview-links [href="#alerts"]').click();
  const findings = page.locator(".alert-card");
  const tabs = page.locator(".alert-tabs button");
  assert.equal(await findings.count(), 5);
  assert.match(await findings.first().innerText(), /Sensitive path open/);
  const evidence = findings.first().locator(".detection-evidence");
  assert.match(await evidence.innerText(), /Observed/);
  assert.match(await evidence.innerText(), /helper holding/);
  assert.match(await evidence.innerText(), /Why flagged/);
  assert.match(await evidence.innerText(), /sensitive path rule/);
  const unread = page.locator(".unread-count");
  assert.equal(await unread.innerText(), "8");
  assert.match(await page.title(), /^\(8\) /);
  assert.equal(await findings.first().locator("button").count(), 2);
  await findings.first().locator(".mark-read").click();
  assert.equal(await unread.innerText(), "7");
  assert.equal(await tabs.first().innerText(), "Open · 8");
  await view(page, "sessions");
  const banner = page.locator(".unread-banner");
  assert.match(await banner.innerText(), /7 unread alerts/);
  await banner.click();
  assert.equal(await tabs.nth(5).getAttribute("aria-pressed"), "true");
  assert.equal(await findings.locator(".mark-read").count(), 5);
  assert(await banner.isHidden());
  await tabs.first().click();
  await page.locator("#alert-center > button").click();
  assert.equal(await findings.count(), 8);
  assert.equal(await findings.locator(".detection-evidence").count(), 8);
  const outside = findings.filter({
    hasText: "New path outside the workspace",
  });
  assert.match(await outside.innerText(), /outside the monitored workspaces/);
  assert.match(await outside.innerText(), /only to the latest finding/);
  assert.equal(await findings.locator("test").count(), 0);
  await findings.first().locator("button").click();
  await findings
    .filter({ hasText: "Unfamiliar TCP peer" })
    .locator("button")
    .last()
    .click();
  assert.equal(await tabs.nth(0).innerText(), "Open · 6");
  await tabs.nth(1).click();
  assert.equal(await findings.count(), 4);
  await language(page, "zh-CN");
  assert.match(await page.locator("#alert-center").innerText(), /持续高负载/);
  await page.reload();
  assert.equal(await findings.count(), 4);
  assert.equal(await tabs.nth(2).innerText(), "已核查 · 1");
  await tabs.nth(2).click();
  await findings.first().locator("button").click();
  await tabs.nth(3).click();
  assert.match(await findings.first().innerText(), /192.0.2.1:443/);
  await findings.first().locator("button").click();
  await tabs.first().click();
  assert.equal(await tabs.first().innerText(), "待核查 · 8");
  assert.equal(await unread.innerText(), "6");
  await page.locator(".mark-all-read").click();
  assert(await unread.isHidden());
  assert.equal(await tabs.first().innerText(), "待核查 · 8");
  await page.reload();
  assert(await unread.isHidden());
  assert(await banner.isHidden());
  await findings.first().locator("a").click();
  assert.equal(await page.locator("body").getAttribute("data-view"), "files");
  await language(page, "en");
  await open("yesterday.html");
  assert.match(await tasks.innerText(), /No activity retained/);
  await page.locator("#task-filter").selectOption("all");
  assert.match(await tasks.innerText(), /HTTPS helper/);
}

async function checkRiskLevels(page, open) {
  const tabs = page.locator(".alert-tabs");
  const tab = (key) => tabs.locator(`[data-filter="${key}"]`);
  const rows = page.locator("article.alert-card");
  const item = (id) =>
    page.locator(`article.alert-card[data-findings="${id}"]`);
  const count = page.locator(".unread-count");
  for (const lang of ["en", "zh-CN"]) {
    const zh = lang === "zh-CN";
    await open("risks.html");
    await language(page, lang);
    assert.equal(await count.innerText(), "3");
    assert.match(
      await page.locator(".unread-banner").innerText(),
      zh ? /2 条高优先级/ : /2 high priority/,
    );
    await view(page, "alerts");
    await tab("open").click();
    assert.equal(await rows.count(), 3);
    assert.equal(
      await rows.locator(".alert-feedback, [data-link-vote]").count(),
      0,
    );
    assert.equal(await item(20).getAttribute("data-risk"), "high");
    assert.equal(await item(21).getAttribute("data-risk"), "high");
    assert.equal(await item(22).getAttribute("data-risk"), "medium");
    assert.equal(await rows.locator(".risk-evidence").count(), 3);
    const edit = item(20);
    assert.match(
      await edit.locator(".alert-prompt").innerText(),
      /Read only\. Review theme\.css/,
    );
    assert.match(await edit.innerText(), zh ? /失败/ : /failed/i);
    assert.match(
      await item(21).locator(".alert-prompt").innerText(),
      /No network\. Inspect tests/,
    );
    assert.match(
      await item(21).locator(".detection-evidence").innerText(),
      zh ? /联网|网络/ : /network|offline/i,
    );
    assert.doesNotMatch(await item(22).innerText(), /No network|theme\.css/);
    const width = async () =>
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth + 1,
        ),
        lang + " risk cards",
      );
    await page.setViewportSize({ width: 375, height: 844 });
    await width();
    await edit.locator(".alert-prompt button").first().click();
    const selected = page.locator("#prompts .prompt-step.prompt-selected");
    assert.equal(await selected.getAttribute("data-observation"), "hook-1-1");
    assert.match(
      await selected.innerText(),
      zh ? /Edit.*失败/s : /Edit.*failed/is,
    );
    assert.match(await selected.locator(".audit-finding").innerText(), /#20\b/);
    await selected.locator(".audit-proof").click();
    assert.match(
      await selected.locator(".audit-reason").innerText(),
      zh ? /轮次 ID 一致/ : /same turn ID/i,
    );
    assert.equal(
      await page.locator(".prompt-health-ratio").innerText(),
      "2 / 3",
    );
    assert.match(
      await page.locator(".prompt-health-counts").innerText(),
      zh ? /轮次 ID 匹配 1/ : /Turn ID match 1/i,
    );
    await width();
    await selected.locator(".audit-open-alert").click();
    assert(
      await page
        .locator('.alert-card.prompt-target[data-findings="20"]')
        .isVisible(),
    );
    for (const [group, risks] of [
      ["low", ["low", "low", "normal"]],
      ["health", ["health", "health", "health"]],
    ]) {
      await tab(group).click();
      assert.deepEqual(
        await rows.evaluateAll((cards) =>
          cards.map((card) => card.dataset.risk).sort(),
        ),
        risks,
      );
      assert.equal(await rows.locator(".mark-read").count(), 0);
      assert.equal(await count.innerText(), "3");
      await width();
    }
    await page.setViewportSize({ width: 1280, height: 960 });
  }
  await tab("unread").click();
  await tabs.locator(".mark-all-read").click();
  assert(await count.isHidden());
  await tab("health").click();
  assert.equal(await rows.count(), 3);
}

async function checkAlertFeedback(page, open) {
  // This snapshot must stay live without contacting a real local monitor.
  await page.addInitScript((at) => {
    if (!location.pathname.endsWith("/feedback.html")) return;
    Date.now = () => at;
    window.commands = [];
    window.reply = 204;
    window.fetch = async (url, { method, body }) => {
      window.commands.push([url, method, body]);
      return new Response(null, { status: window.reply });
    };
  }, snapshotAt);
  await open("feedback.html");
  await language(page, "en");
  await view(page, "alerts");
  await page.locator("#screen-freeze").click();
  const item = (id) =>
    page.locator(`article.alert-card[data-findings="${id}"]`);
  const count = page.locator(".unread-count");
  assert.equal(await count.innerText(), "3");
  assert.equal(await page.locator("details.alert-feedback").count(), 3);
  assert.equal(await item(22).locator(".prompt-candidate").count(), 1);
  assert.equal(await item(22).locator("[data-link-vote]").count(), 0);
  const size = page.viewportSize();
  await page.setViewportSize({ width: 375, height: 844 });
  async function decisions(id) {
    const box = item(id).locator("details.alert-feedback");
    if (!(await box.evaluate((el) => el.open)))
      await box.locator("summary").click();
    return box;
  }
  for (const lang of ["zh-CN", "en"]) {
    await language(page, lang);
    await decisions(20);
    assert.match(
      await item(20).locator('[data-verdict="abnormal"]').innerText(),
      lang === "zh-CN" ? /[\u4e00-\u9fff]/ : /[a-z]/i,
    );
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
      lang + " alert feedback",
    );
  }
  await page.setViewportSize(size);
  const metric = async (name, numerator, total) => {
    const label = await page
      .locator(`#feedback-stats [data-metric="${name}"]`)
      .innerText();
    if (!total) return assert.match(label, /—/);
    assert(label.replace(/\s/g, "").includes(`${numerator}/${total}`), label);
    assert.match(
      label,
      new RegExp(`(?:^|\\D)${(100 * numerator) / total}(?:\\.0+)?\\s*%`),
    );
  };
  async function checkCommand(action) {
    const request = [
      "http://127.0.0.1:12345/rule",
      "POST",
      "test-only " + action,
    ];
    assert.deepEqual(
      await page.evaluate(() => window.commands.splice(0)),
      action ? [request] : [],
    );
  }
  async function vote(id, dimension, choice) {
    const verdict = dimension === "verdict";
    const box = verdict
      ? await decisions(id)
      : item(id).locator(
          `.alert-prompt[data-link-finding="${id}"][data-link-sample="${dimension}"]`,
        );
    const attribute = verdict ? "data-verdict" : "data-link-vote";
    await box.locator(`[${attribute}="${choice}"]`).click();
    await checkCommand(`feedback ${id} ${dimension} ${choice}`);
  }
  for (const name of ["expected", "abnormal", "correct"])
    await metric(name, 0, 0);
  await vote(20, 0, "correct");
  await vote(21, 1, "wrong");
  await metric("correct", 1, 2);
  await vote(20, 0, "wrong");
  await metric("correct", 0, 2);
  assert(await item(20).locator(".link-disputed").isVisible());
  await vote(21, 1, "clear");
  await metric("correct", 0, 1);
  assert.equal(await count.innerText(), "3");

  await page.locator('.alert-tabs [data-filter="unread"]').click();
  await vote(22, "verdict", "expected");
  assert.equal(await count.innerText(), "2");
  assert.equal(
    await page
      .locator('.alert-tabs [data-filter="open"]')
      .getAttribute("aria-pressed"),
    "true",
  );
  assert.equal(await item(22).locator(".mark-read").count(), 0);
  assert(await item(22).isVisible());
  await vote(20, "verdict", "abnormal");
  await language(page, "zh-CN");
  await metric("expected", 1, 2);
  await metric("abnormal", 1, 2);
  await language(page, "en");
  await vote(22, "verdict", "abnormal");
  await metric("abnormal", 2, 2);
  await vote(22, "verdict", "clear");
  await metric("abnormal", 1, 1);
  await metric("correct", 0, 1);

  // Only a separate, confirmed action may create a rule for future launches.
  const always = (await decisions(22)).getByRole("button", {
    name: "Always expected",
  });
  for (const accept of [false, true]) {
    let type;
    page.once("dialog", async (dialog) => {
      type = dialog.type();
      if (accept) await dialog.accept();
      else await dialog.dismiss();
    });
    await always.click();
    assert.equal(type, "confirm");
    await checkCommand(accept ? "expect " + "d".repeat(64) : null);
    assert.equal(await item(22).isVisible(), !accept);
  }
  await page.locator('.alert-tabs [data-filter="expected"]').click();
  assert(await item(22).isVisible());
  assert.equal(await item(22).locator(".alert-feedback").count(), 0);
  await item(22).getByRole("button", { name: "Forget rule" }).click();
  await checkCommand("forget " + "d".repeat(64));
  await page.locator('.alert-tabs [data-filter="open"]').click();
  assert(await item(22).isVisible());

  // A rejected verdict must leave the last unread finding and totals alone.
  await page.evaluate(() => {
    window.reply = 409;
  });
  await vote(21, "verdict", "expected");
  assert.match(await item(21).innerText(), /Not confirmed/);
  await metric("expected", 0, 1);
  assert.equal(await count.innerText(), "1");
  assert(await item(21).locator(".mark-read").isVisible());
  for (const tab of ["low", "health", "archive"]) {
    await page.locator(`.alert-tabs [data-filter="${tab}"]`).click();
    assert(await page.locator("article.alert-card").first().isVisible());
    assert.equal(
      await page.locator(".alert-feedback, [data-link-vote]").count(),
      0,
    );
  }
}

async function checkArchivedAlerts(page, open) {
  await open("live/index.html");
  await language(page, "en");
  const badge = page.locator(".unread-count");
  const archived = page.locator("article.alert-card.archived-alert");
  const current = page.locator(".alert-card:not(.archived-alert)");
  const archiveTab = page.locator('.alert-tabs [data-filter="archive"]');
  assert.equal(await badge.innerText(), "3");
  await view(page, "prompts");
  // Prior runs contribute to the inbox but never to current hook coverage.
  assert.equal(
    await page.locator("#prompts .prompt-health-ratio").innerText(),
    "0 / 1",
  );
  assert.match(
    await page.locator(".unread-banner").innerText(),
    /1 high priority/,
  );
  await page.locator(".unread-banner").click();
  assert.equal(await archived.count(), 2);
  assert.match(
    await page.locator(".alert-foot").innerText(),
    /This run · 1.*Earlier runs · 3/,
  );
  assert.equal(
    await archived
      .locator("button:not(.mark-read), .alert-prompts, .detection-evidence")
      .count(),
    0,
  );
  assert.equal(await current.count(), 1);
  assert.match(await current.innerText(), /192\.0\.2\.1:443/);
  const first = archived.filter({ hasText: "Previous agent" });
  const href = await first.locator("a.archive-report").getAttribute("href");
  const original = new URL(href, page.url());
  assert.equal(original.protocol, "file:");
  assert.match(
    original.href,
    /\/live-20261219-120000-123456789\/index\.html#page=alerts&finding=1$/,
  );
  await first.locator(".mark-read").click();
  await page.reload();
  assert.equal(await badge.innerText(), "2");
  assert.equal(await first.count(), 0);
  assert(await current.locator(".mark-read").isVisible());
  await archiveTab.click();
  assert.equal(await archived.count(), 3);
  assert.equal(await current.count(), 0);
  assert.equal(await archived.locator(".mark-read").count(), 1);
  assert.equal(
    await archived.locator('a.archive-report[href$="#page=unread"]').count(),
    1,
  );
  assert.match(
    await archived
      .locator('a.archive-report[href$="#page=unread"]')
      .innerText(),
    /time/i,
  );
  await language(page, "zh-CN");
  await page.setViewportSize({ width: 375, height: 844 });
  assert.match(await archived.locator(".mark-read").innerText(), /标为已读/);
  assert.match(
    await page.locator(".alert-foot").innerText(),
    /本轮保留 1 条.*历史监控 3 组/,
  );
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth + 1,
    ),
  );
  await page.locator(".mark-all-read").click();
  await page.reload();
  assert(await badge.isHidden());
  assert.equal(await archived.count(), 3);
  assert.equal(await archived.locator(".mark-read").count(), 0);
  await page.setViewportSize({ width: 1280, height: 960 });
  await language(page, "en");
  await page.goto(original.href);
  const target = page.locator(".alert-card.prompt-target");
  assert.equal(await target.count(), 1);
  assert.equal(await target.getAttribute("data-findings"), "1");
  assert.match(
    await target.locator(".detection-evidence").innerText(),
    /sensitive path rule/,
  );
}

async function checkSessions(page, open) {
  await open("turn-highlights.html");
  await language(page, "en");
  await view(page, "prompts");
  const turns = page.locator("#prompts details");
  const first = turns.first();
  assert.match(await first.innerText(), /Prompt text not saved/);
  assert.match(await first.innerText(), /Hook \+ OS sample/);
  assert.match(await first.innerText(), /sensitive file \.env/);
  assert.equal(await first.locator(".prompt-review").innerText(), "Review 2");
  await first.locator(".turn-highlight button").click();
  assert.equal(
    await first.locator(".prompt-selected").getAttribute("data-observation"),
    "46",
  );
  assert.match(await turns.nth(1).innerText(), /expired/);
  assert.equal(await turns.nth(1).locator(".turn-highlight").count(), 0);
  assert.match(await turns.last().innerText(), /<sample>.key failed/);
  assert.equal(await turns.last().locator("sample").count(), 0);
  await turns.last().locator(".turn-highlight button").click();
  assert.match(
    await turns.last().locator(".prompt-selected").innerText(),
    /failed/,
  );
  await open("retained-prompts.html");
  await language(page, "en");
  await view(page, "alerts");
  const cards = page.locator(".alert-card");
  const pinned = cards.first().locator(".alert-prompts");
  assert.equal(
    await cards.locator(":scope > .alert-prompts:first-child").count(),
    4,
  );
  assert.match(await pinned.innerText(), /File.*prompt/i);
  assert.match(await pinned.innerText(), /Inspect the stylesheet/);
  assert.match(
    await pinned.innerText(),
    /Bash.*same turn ID.*12\.4s.*received no result/,
  );
  assert.match(await pinned.innerText(), /Read.*200 ms.*Timing alone/);
  assert.match(
    await cards.first().locator(".detection-evidence").innerText(),
    /30-second window/,
  );
  assert.match(await pinned.innerText(), /Connection.*prompt/i);
  assert.match(await pinned.innerText(), /withheld/i);
  assert.doesNotMatch(await pinned.innerText(), /WITHHELD_TEST/);
  assert.match(await cards.nth(1).innerText(), /before the earliest/i);
  assert.match(await cards.nth(2).innerText(), /multiple samples/i);
  assert.match(await cards.nth(3).innerText(), /baseline/i);
  await pinned.locator("button").first().click();
  assert.match(
    await page.locator("#prompts details[open] summary").innerText(),
    /Inspect the stylesheet/,
  );
  // One linked file + peer pair counts once. The CPU aggregate is excluded.
  const ratio = page.locator("#prompts .prompt-health-ratio");
  assert.equal(await ratio.innerText(), "1 / 3");
  await open("metadata-prompts.html");
  assert.equal(await ratio.textContent(), "1 / 3");
  await view(page, "alerts");
  assert.match(await pinned.innerText(), /metadata only/i);
  await open("disabled-prompts.html");
  await view(page, "alerts");
  assert.match(await pinned.innerText(), /capture is off/i);
  await open("hook-files.html");
  await language(page, "en");
  await view(page, "alerts");
  const hookFiles = page.locator(".hook-files");
  assert.match(await hookFiles.innerText(), /Sensitive paths · Hook only · 1/);
  assert.equal(await hookFiles.locator("button").count(), 1);
  assert.match(
    await hookFiles.locator(".alert-prompt").innerText(),
    /Check <test>/,
  );
  await hookFiles.locator("button").click();
  assert.equal(
    await page.locator("#prompts [data-observation='46']").count(),
    1,
  );
  assert.equal(await page.locator("#prompts .paired-process").count(), 1);
  const selected = page.locator("#prompts .prompt-selected");
  assert.match(await selected.innerText(), /private.key/);
  assert.match(await selected.innerText(), /Hook only/);
  assert.match(await page.locator("#prompts").innerText(), /Hook \+ OS sample/);
  await language(page, "zh-CN");
  await view(page, "alerts");
  assert.match(await hookFiles.innerText(), /敏感路径 · 仅 Hook · 1/);
  assert.match(
    await cards.first().locator(".alert-prompts").innerText(),
    /当时的提示词/,
  );
  assert.equal(await cards.first().locator(".alert-prompts test").count(), 0);
  const evidence = cards.first().locator(".detection-evidence");
  assert.match(await evidence.innerText(), /如何发现/);
  assert.match(await evidence.innerText(), /告警原因/);
  assert.match(await evidence.innerText(), /环境变量文件/);
  assert.match(await cards.first().innerText(), /关联依据/);
  assert.match(
    await cards.first().innerText(),
    /Read.*轮次 ID.*4\.0 秒.*同一路径/,
  );
  await hookFiles.locator("button").click();
  assert.match(await selected.innerText(), /仅 Hook/);
  assert.match(
    await page.locator("#prompts").innerText(),
    /Hook 与系统采样一致/,
  );
  await open("prompts.html");
  await language(page, "en");
  await view(page, "prompts");
  const panel = page.locator("#prompts");
  await panel.locator('.audit-tabs [data-filter="deviations"]').click();
  assert.equal(await panel.locator("details[data-turn]:visible").count(), 1);
  await panel.locator('.audit-tabs [data-filter="alerts"]').click();
  assert.equal(await panel.locator("details[data-turn]:visible").count(), 0);
  await panel.locator('.audit-tabs [data-filter="all"]').click();
  const highlight = panel.locator("summary .turn-highlight");
  assert.equal(await highlight.count(), 1);
  assert.equal(await highlight.locator("button").count(), 1);
  await highlight.locator("span").click();
  assert.equal(await panel.locator("details[open]").count(), 1);
  await highlight.locator("span").click();
  assert.equal(await panel.locator("details[open]").count(), 0);
  assert.match(await highlight.innerText(), /192\.0\.2\.7:443/);
  assert.equal(await panel.locator("details[open]").count(), 0);
  assert.match(
    await panel.locator("summary").last().innerText(),
    /No linked activity/,
  );
  await highlight.locator("button").press("Enter");
  assert.equal(await selected.getAttribute("data-observation"), "48");
  assert(await selected.evaluate((node) => document.activeElement === node));
  await panel.locator("summary").first().click();
  assert.equal(await panel.locator("details[open]").count(), 0);
  await view(page, "alerts");
  const observation = page.locator("#findings .finding .alert-prompt");
  assert.equal(await observation.count(), 1);
  assert.match(await observation.innerText(), /Check <test>/);
  await observation.locator("button").click();
  assert.equal(await selected.getAttribute("data-observation"), "45");
  await view(page, "alerts");
  const origin = page.locator(".alert-card .alert-prompt");
  assert.equal(await origin.count(), 1);
  assert.match(await origin.innerText(), /Prompt/);
  assert.equal(await origin.locator("details").count(), 0);
  assert.match(await origin.innerText(), /Check <test>/);
  assert.equal(await origin.locator("test").count(), 0);
  assert.match(
    await page.locator(".prompt-missing:visible").first().innerText(),
    /No unique/,
  );
  await origin.locator("button").click();
  assert.match(
    await panel.locator(".prompt-selected").innerText(),
    /demo\/\.env/,
  );
  await panel.locator("summary").first().click();
  assert.match(await panel.innerText(), /Check <test>/);
  assert.equal(await panel.locator("test").count(), 0);
  await panel.locator("summary").first().click();
  assert.match(await panel.innerText(), /Turn ID/);
  assert.match(await panel.innerText(), /\/demo\/a.txt/);
  assert.match(await panel.innerText(), /Task match/);
  assert.match(await panel.innerText(), /High priority/);
  assert.equal(await panel.locator(".prompt-review").innerText(), "Review 3");
  await panel.locator(".prompt-filter").click();
  assert.equal(await panel.locator(".prompt-step:visible").count(), 3);
  await panel.locator(".prompt-filter").click();
  await language(page, "zh-CN");
  assert.match(await panel.innerText(), /核对任务范围/);
  assert.match(await panel.innerText(), /核对敏感路径/);
  assert.match(await panel.innerText(), /仅时间接近/);
  assert.match(await highlight.innerText(), /30 秒/);
  await highlight.locator("button").click();
  assert.equal(await selected.getAttribute("data-observation"), "48");
  assert.match(await panel.innerText(), /进程链/);
  await page.setViewportSize({ width: 375, height: 844 });
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth + 1,
    ),
  );
  await page.setViewportSize({ width: 1280, height: 960 });
  await panel.locator(".prompt-step button").first().click();
  assert(await page.locator("#replay-body").isVisible());
  const fromReplay = page.locator("#replay-events .prompt-origin").first();
  await fromReplay.locator("summary").click();
  assert.match(await fromReplay.innerText(), /查看当时的提示词/);
  await fromReplay.locator("button").click();
  assert(await panel.locator(".prompt-selected").isVisible());
  await open("sessions.html");
  await language(page, "en");
  await view(page, "alerts");
  assert.equal(await page.locator(".alert-card").count(), 2);
  assert.equal(
    await page.locator(".alert-card").first().locator(".launch-line").count(),
    2,
  );
  await page.locator(".view-session").first().click();
  const body = page.locator(".session-body");
  assert.equal(await page.locator(".session-row").count(), 2);
  assert.match(
    await page.locator("#common-launches summary").innerText(),
    /Recurring launch chains · 1/,
  );
  assert.match(await body.innerText(), /192.0.2.7:443/);
  assert.match(await body.innerText(), /Changes · 1/);
  assert.match(await body.innerText(), /Alerts · 2/);
  await body.locator('button[value="changes"]').click();
  assert.equal(await body.locator("li").count(), 1);
  await language(page, "zh-CN");
  assert.match(await body.locator("li").innerText(), /新增/);
  await page.locator("#session-filter").selectOption("network");
  assert.equal(await page.locator(".session-row").count(), 1);
  await page.locator(".session-heading").first().click();
  await body.getByText("回放关键观测").click();
  assert(await page.locator("#replay-body").isVisible());
  await language(page, "en");
}

async function checkPromptCandidates(page, open) {
  await open("candidate-prompts.html");
  await language(page, "en");
  await view(page, "alerts");
  const cards = page.locator(".alert-card > .alert-prompts:first-child");
  const linked = cards.first();
  const candidates = linked.locator(".alert-prompt");
  const timeline = page.locator("#prompts");
  assert.equal(await candidates.count(), 4);
  assert.equal(await linked.locator(".alert-prompt:visible").count(), 3);
  assert.match(await linked.innerText(), /Same-process candidate/i);
  assert.match(await linked.innerText(), /trigger unconfirmed/i);
  assert.match(
    await candidates.first().textContent(),
    /File.*Inspect <test> \.env/,
  );
  assert.match(await linked.innerText(), /Check styles/);
  assert.match(await candidates.last().textContent(), /Connection.*withheld/i);
  assert.equal(await linked.locator("test").count(), 0);
  assert.doesNotMatch(
    await linked.textContent(),
    /WITHHELD_TEST|Task match|Check sensitive path|Unknown|High priority/,
  );
  assert.doesNotMatch(await timeline.textContent(), /WITHHELD_TEST/);
  const toolOnly = cards.nth(1);
  assert.match(await toolOnly.innerText(), /Hook \+ OS sample/);
  assert.match(await toolOnly.innerText(), /prompt submission/i);
  assert.doesNotMatch(await toolOnly.innerText(), /candidate|Inspect <test>/i);
  assert.match(await cards.nth(3).innerText(), /already present/i);
  await linked.locator("details > summary").press("Enter");
  const extra = candidates.filter({ hasText: "Run tests" });
  assert(await extra.isVisible());
  await extra.getByRole("button", { name: /View turn #3/ }).click();
  const selected = timeline.locator("details[open] summary.prompt-selected");
  assert.equal(await selected.getAttribute("data-observation"), "turn-3");
  assert.match(await selected.innerText(), /Run tests/);
  const partial = timeline.locator('.audit-tabs [data-filter="unassigned"]');
  const health = timeline.locator(".prompt-health");
  assert.equal(
    await health.locator(".prompt-health-ratio").innerText(),
    "0 / 3",
  );
  await health.locator(".prompt-health-action").click();
  assert.equal(await partial.getAttribute("aria-pressed"), "true");
  const reasons = timeline.locator(".audit-orphan .audit-gap");
  assert.equal(await reasons.count(), 4);
  const reasonsText = (await reasons.allInnerTexts()).join(" ");
  assert.match(reasonsText, /candidate/i);
  assert.match(reasonsText, /baseline/i);
  assert.match(await timeline.innerText(), /prompt submission/i);
  await language(page, "zh-CN");
  await partial.click();
  assert.match(await timeline.innerText(), /未收到.*提示词/);
  await view(page, "alerts");
  assert.match(await linked.innerText(), /同进程候选/);
  assert.match(await linked.innerText(), /触发关系未确认/);
  assert.match(await linked.innerText(), /候选依据/);
  assert.match(await cards.nth(3).innerText(), /恢复采样时/);
  assert.match(await cards.nth(3).innerText(), /已存在/);
  assert.match(await toolOnly.innerText(), /未收到.*提示词/);
  await candidates
    .filter({ hasText: "Check styles" })
    .locator("button")
    .click();
  assert.equal(await selected.getAttribute("data-observation"), "turn-2");
  await open("candidate-metadata.html");
  await language(page, "en");
  await view(page, "alerts");
  assert.match(await linked.innerText(), /metadata only/i);
  for (const panel of [linked, timeline])
    assert.doesNotMatch(
      await panel.textContent(),
      /Inspect <test>|Check styles|Run tests|WITHHELD_TEST/,
    );
  await open("candidate-disabled.html");
  await view(page, "alerts");
  assert.equal(await candidates.count(), 0);
  assert.match(await linked.innerText(), /capture is off/i);
  await view(page, "prompts");
  assert(await health.isVisible());
  assert.equal(
    await health.locator(".prompt-health-ratio, .prompt-health-agent").count(),
    0,
  );
  await open("unmatched-prompts.html");
  await view(page, "alerts");
  for (const panel of [linked, timeline]) {
    assert.match(await panel.textContent(), /hook events/i);
    assert.match(await panel.textContent(), /prompt submission/i);
  }
}

async function checkPromptAudit(page, open) {
  const panel = page.locator("#prompts");
  const tab = (name) => panel.locator(`.audit-tabs [data-filter="${name}"]`);
  const turn = (id) => panel.locator(`details[data-turn="${id}"]`);
  const first = turn(1);
  const second = turn(2);
  const older = first.locator('.prompt-step[data-observation="77"]');
  const current = second.locator('.prompt-step[data-observation="78"]');
  const outside = second.locator('.prompt-step[data-observation="79"]');
  for (const lang of ["en", "zh-CN"]) {
    const zh = lang === "zh-CN";
    await open("prompt-audit.html");
    await language(page, lang);
    const nav = page.locator('#sections [data-page="prompts"]');
    assert.equal(await nav.innerText(), zh ? "提示词审计" : "Prompt audit");
    const shortcut = page.locator('#overview-links [href="#prompts"]');
    assert.match(await shortcut.innerText(), zh ? /2 条提示词/ : /2 prompts/);
    await shortcut.click();
    assert.equal(await nav.getAttribute("aria-current"), "page");
    assert(await panel.isVisible());
    assert(await page.locator("#sessions").isHidden());
    assert(await turn(3).isHidden());
    const health = panel.locator(".prompt-health");
    assert.equal(
      await health.locator(".prompt-health-ratio").innerText(),
      "2 / 2",
    );
    assert.match(
      await health
        .locator('.prompt-health-agent[data-agent="codex"]')
        .innerText(),
      zh ? /提示词 2.*工具请求 3/s : /Prompts 2.*Tool requests 3/s,
    );
    assert.match(
      await health
        .locator('.prompt-health-agent[data-agent="claude"]')
        .innerText(),
      zh ? /缺少提示词 1/ : /Missing submissions 1/,
    );
    for (const [row, count] of [
      [first, /1/],
      [second, /2/],
    ]) {
      const summary = row.locator("summary");
      assert.match(
        await summary.locator(".audit-alert-count").innerText(),
        count,
      );
      assert.match(
        await summary.locator(".audit-deviation-count").innerText(),
        /1/,
      );
    }
    await tab("unassigned").click();
    // Live monitors reload the whole document when no turn is open.
    await page.reload();
    assert.equal(await tab("unassigned").getAttribute("aria-pressed"), "true");
    assert(await first.isHidden());
    assert(await second.isHidden());
    assert(await turn(3).isVisible());
    assert.match(
      await turn(3).innerText(),
      zh ? /未收到.*提示词/ : /prompt submission/i,
    );
    assert.equal(
      await turn(3)
        .locator(".audit-alert-count, .audit-deviation-count")
        .count(),
      0,
    );
    for (const name of ["alerts", "deviations", "all"]) {
      await tab(name).click();
      assert(await first.isVisible());
      assert(await second.isVisible());
      assert(await turn(3).isHidden());
    }

    await first.locator("summary").click();
    assert.match(
      await first.locator(".audit-deviation").innerText(),
      zh ? /核对编辑请求/ : /Check edit request/,
    );
    assert.match(await older.locator(".audit-finding").innerText(), /#11\b/);
    assert.match(await older.innerText(), /\/demo\/\.env\b/);
    assert.doesNotMatch(await first.innerText(), /\.env\.local/);
    assert.equal(await older.locator(".audit-open-alert").count(), 0);
    const reason = older.locator(".audit-reason");
    assert(await reason.isHidden());
    await older.locator("button.audit-proof").click();
    assert(await reason.isVisible());
    assert.match(
      await reason.innerText(),
      zh ? /Read.*轮次 ID.*1\.2 秒/ : /Read.*same turn ID.*1\.2s/,
    );

    await second.locator("summary").click();
    assert.equal(await outside.count(), 1);
    assert.match(
      await outside.locator(".audit-deviation").innerText(),
      zh ? /核对任务范围/ : /Check task scope/,
    );
    assert.match(await current.locator(".audit-finding").innerText(), /#12\b/);
    await page.setViewportSize({ width: 375, height: 844 });
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
      lang + " prompt audit",
    );
    await page.setViewportSize({ width: 1280, height: 960 });
    await current.locator(".audit-open-alert").click();
    const target = page.locator(".alert-card.prompt-target");
    assert(await target.isVisible());
    assert.match(await target.innerText(), /\.env\.local/);
    assert.match(
      await target.locator(".alert-prompt").innerText(),
      /Check theme.css/,
    );
    await target
      .getByRole("button", { name: zh ? /定位到证据/ : /View evidence/ })
      .click();
    assert(await current.isVisible());
    assert.equal(
      await panel.locator(".prompt-selected").getAttribute("data-observation"),
      "78",
    );
  }
}

async function checkRepetition(page, open) {
  await open("repetition.html");
  await language(page, "en");
  await view(page, "alerts");
  const panel = page.locator("#repeats");
  const cards = page.locator(".repeat-card:visible");
  const curl = cards.filter({ hasText: "curl ×" });
  const toggle = page.locator("#repeat-switch");
  await panel.locator(":scope > summary").click();
  assert.equal(await cards.count(), 2);
  assert.equal(await cards.first().locator("button").count(), 0);
  assert.match(await cards.first().innerText(), /Sensitive path observed/);
  assert.match(await curl.innerText(), /curl × 6/);
  assert.match(await curl.innerText(), /ClashX/);
  await curl.locator("summary").click();
  assert.equal(await curl.locator("li").count(), 6);
  await language(page, "zh-CN");
  assert.match(await curl.innerText(), /查看证据/);
  assert(await curl.locator("li").first().isVisible());
  await page.setViewportSize({ width: 375, height: 844 });
  assert(await panel.evaluate((el) => el.scrollWidth <= el.clientWidth + 1));
  await page.setViewportSize({ width: 1280, height: 960 });
  await language(page, "en");
  await curl.getByText("Expected once").click();
  assert.equal(await cards.count(), 1);
  await open("new-repetition.html");
  await view(page, "alerts");
  await panel.locator(":scope > summary").click();
  assert.match(await curl.innerText(), /curl × 7/);
  await curl.getByText("Mute this pattern").click();
  await page.reload();
  await panel.locator(":scope > summary").click();
  assert.equal(await cards.count(), 1);
  await toggle.click();
  assert.equal(await cards.count(), 1);
  await curl.getByText("Undo").click();
  assert.equal(await cards.count(), 2);
  await page.locator('#inbox [value="routine"]').click();
  assert.match(
    await page.locator("#review-help").innerText(),
    /8 unreviewed entries in 3 groups/,
  );
  const group = page.locator("#findings .finding").filter({ hasText: "× 6" });
  await group.locator("summary").click();
  assert.equal(await group.locator("code").count(), 6);
  assert.match(await group.innerText(), /curl \(205\)/);
  assert.doesNotMatch(await page.locator("#findings").innerText(), /\.env/);
  await page.locator('#inbox [value="pending"]').click();
  assert.match(await page.locator("#findings").innerText(), /\.env/);
}
async function checkAudit(page) {
  await language(page, "en");
  const network = page.locator("#network-audit");
  const files = page.locator("#file-audit");
  await view(page, "network");
  await network.locator("summary").click();
  const body = await network.innerText();
  assert.match(body, /ClashX · PID 233 · Possible proxy/);
  assert.match(body, /Old listener · PID 190 · Wildcard/);
  assert.match(body, /Listener unknown/);
  assert.match(body, /helper \(102\)/);
  await view(page, "files");
  await files.locator(":scope > summary").click();
  const filter = page.locator("#change-filter");
  const rows = files.locator("details:visible");
  assert.equal(await rows.count(), 3);
  assert.equal(await files.locator("img").count(), 0);
  await filter.selectOption("4");
  assert.equal(await rows.count(), 1);
  assert.match(await rows.innerText(), /\.env/);
  await filter.selectOption("5");
  assert.equal(await rows.count(), 1);
  await rows.locator("summary").click();
  assert.match(await rows.innerText(), /12 B/);
  assert.match(await rows.innerText(), /\+13 B/);
  assert.match(await rows.innerText(), /cargo/);
  await language(page, "zh-CN");
  assert.equal(await filter.inputValue(), "5");
  assert.match(await rows.innerText(), /变更前/);
  await view(page, "network");
  assert.match(await network.innerText(), /可能经过代理/);
  await view(page, "files");
  const size = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  assert(
    await page
      .locator("#audit")
      .evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
  );
  await page.setViewportSize(size);
  await language(page, "en");
}

async function checkTasks(page) {
  await language(page, "en");
  const rows = page.locator(".task-heading");
  assert.equal(await rows.count(), 3);
  assert.match(
    await rows.first().innerText(),
    /Agent B had a sensitive path open/,
  );
  assert.match(await rows.last().innerText(), /used a headless browser/);
  assert.doesNotMatch(await rows.last().innerText(), /tests/);
  const filter = page.locator("#task-filter");
  const app = page.locator("#task-app");
  await filter.selectOption("sensitive");
  assert.equal(await rows.count(), 1);
  await app.selectOption("Agent A");
  assert.match(await page.locator("#task-list").innerText(), /No matching/);
  await filter.selectOption("all");
  assert.equal(await rows.count(), 2);
  const group = rows.first();
  assert.match(await group.innerText(), /Agent A may have run browser tests/);
  assert.match(await group.innerText(), /1 distinct file path/);
  assert.match(await group.innerText(), /ClashX/);
  await group.click();
  const detail = page.locator("#task-proof");
  assert.match(
    await detail.innerText(),
    /npm test.*node.*chrome-headless-shell/,
  );
  await detail.locator('[data-view="files"]').click();
  assert.equal(await detail.locator("li").count(), 2);
  assert.equal(await detail.locator("img").count(), 0);
  await language(page, "zh-CN");
  assert.equal(await app.inputValue(), "Agent A");
  assert.equal(await filter.inputValue(), "all");
  assert.equal(await detail.locator("li").count(), 2);
  assert.match(await group.innerText(), /可能运行了浏览器测试/);
  await detail.locator('[data-view="peers"]').click();
  assert.match(await detail.innerText(), /可能经过代理/);
  await page.setViewportSize({ width: 375, height: 844 });
  assert(
    await page
      .locator("#tasks")
      .evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
  );
  await page.setViewportSize({ width: 1280, height: 960 });
  await language(page, "en");
  await detail.getByText(/Replay this observation/).click();
  assert.equal(await page.locator("#replay-events li").count(), 3);
  assert.match(
    await page.locator("#replay-events").innerText(),
    /chrome-headless-shell/,
  );
  await view(page, "overview");
  await page.locator("#task-reset").click();
  assert.equal(await rows.count(), 3);
  assert.equal(await detail.count(), 0);
}

async function checkReplay(page) {
  await view(page, "activity");
  const title = page.locator("#replay-detail h3");
  const filter = page.locator("#replay-filter");
  const info = page.locator("#replay-detail");
  await page.locator("#replay-toggle").click();
  assert.match(await page.locator("#replay-help").innerText(), /8 of 520/);
  assert.match(await title.innerText(), /Headless browser/);
  await info.getByRole("button", { name: /View evidence/ }).click();
  assert.equal(await page.locator("#replay-events li").count(), 2);
  assert.equal(await page.locator("#replay-events img").count(), 0);
  assert.match(await info.innerText(), /<img onerror/);
  await language(page, "zh-CN");
  assert.match(await title.innerText(), /无头浏览器/);
  assert(await page.locator("#replay-events").isVisible());
  await page.locator("#replay-prev").click();
  assert.match(await info.innerText(), /用途未知/);
  await filter.selectOption("sensitive");
  assert.match(await title.innerText(), /敏感路径/);
  await info.getByRole("button", { name: /查看证据/ }).click();
  assert.match(await info.innerText(), /中断恢复时已可见/);
  await language(page, "en");
  await filter.selectOption("network");
  assert.match(await info.innerText(), /cannot distinguish fetch from push/);
  await info.getByRole("button", { name: "Mark expected" }).click();
  await page.reload();
  await page.locator("#replay-toggle").click();
  await filter.selectOption("expected");
  assert.match(await title.innerText(), /Git remote/);
  await info.getByRole("button", { name: "Undo expected" }).click();
  assert.match(await info.innerText(), /No matching observations/);
  await filter.selectOption("all");
  await page.locator("#replay-app").selectOption("Agent A");
  assert.equal(await page.locator("#replay-list button").count(), 4);
  await page.locator("#replay-play").click();
  assert.match(await title.innerText(), /Likely Rust compilation/);
  await page.waitForFunction(
    () => document.querySelector("#replay-position").innerText === "2 / 4",
  );
  await page.locator("#replay-play").click();
  assert.match(await title.innerText(), /Git remote/);
  await page.locator("#replay-next").click();
  assert.match(await info.innerText(), /Purpose unknown/);
  await page.setViewportSize({ width: 375, height: 844 });
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth + 1,
    ),
  );
  await page.setViewportSize({ width: 1280, height: 960 });
  await page.locator("#replay-toggle").click();
}

async function checkDaily(page) {
  await view(page, "overview");
  await page.locator("#daily-link").click();
  await page.waitForSelector("#hours canvas");
  assert.match(await page.locator("#lead").innerText(), /16 new observations/);
  assert.match(
    await page.locator("#recovered").innerText(),
    /6 older observations/,
  );
  await page.locator("#today").click();
  assert.match(await page.locator("#lead").innerText(), /10 new observations/);
  assert.match(await page.locator("#advice").innerText(), /30 seconds/);
  assert.match(
    await page.locator("#coverage").innerText(),
    /Samples with idle apps/,
  );
  assert.match(
    await page.locator("#coverage").innerText(),
    /Earlier unmatched samples/,
  );
  assert.match(
    await page.locator("#coverage").innerText(),
    /Resumes after sleep/,
  );
  await page.locator("#hour").selectOption("12");
  await language(page, "zh-CN");
  assert.equal(await page.locator("#day").inputValue(), "2026-12-16");
  assert.match(await page.locator("#hour-summary").innerText(), /本机 TCP 3/);
  assert.equal(await page.locator("canvas").count(), 1);
  await page.setViewportSize({ width: 375, height: 844 });
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth + 1,
    ),
  );
  await page.reload();
  assert.equal(await page.locator("#day").inputValue(), "2026-12-16");
  await page.locator("#yesterday").click();
  assert.match(await page.locator("#limitations").innerText(), /历史快照/);
  await language(page, "en");
  await page.setViewportSize({ width: 1280, height: 960 });
}

async function checkCoverage(page) {
  assert.match(
    await page.locator("#name").innerText(),
    /1\/2 targets at last check/i,
  );
  assert.match(
    await page.locator("#target-note").innerText(),
    /Other · Release changed/,
  );
  await view(page, "settings");
  await page.locator("#target-panel summary").click();
  assert.match(
    await page.locator("#target-rows").innerText(),
    /Following current · 2.1.0/,
  );
  await page.locator("#health summary").click();
  assert.match(
    await page.locator("#continuity").innerText(),
    /97.6% continuity while awake/,
  );
  assert.match(
    await page.locator("#time-budget").innerText(),
    /88.9% continuity overall.*2.0s unverified while awake/,
  );
  assert.equal(
    await page.locator("#priorities .priority-2 b").innerText(),
    "6",
  );
  await view(page, "alerts");
  const burst = page.locator("#findings .finding").filter({ hasText: "× 8" });
  await burst.locator("summary").click();
  assert.equal(await burst.locator("code").count(), 8);
  assert.match(await burst.innerText(), /helper \(208\)/);
  await burst.locator("button").click();
  await page.locator('#inbox [value="reviewed"]').click();
  await language(page, "zh-CN");
  assert.match(await page.locator("#target-note").innerText(), /发现新版本/);
  assert.match(await page.locator("#continuity").innerText(), /休眠 8.0 秒/);
  await burst.locator("summary").click();
  assert.match(await burst.innerText(), /127.0.0.1:5008/);
  await burst.locator("button").click();
  await page.locator('#inbox [value="pending"]').click();
  await page.locator("#more").click();
  assert.equal(await page.locator("#findings .finding").count(), 6);
  assert.match(await page.locator("#findings").innerText(), /198.51.100.9/);
  await page.setViewportSize({ width: 375, height: 844 });
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth + 1,
    ),
  );
  await language(page, "en");
  await page.setViewportSize({ width: 1280, height: 960 });
}

async function checkApplications(page) {
  const parent = page.locator("#app-list details").first();
  const copilot = page.locator("#app-list details").last();
  assert.match(await parent.innerText(), /agent #1/);
  assert.match(await parent.innerText(), /1 open path matches/);
  assert.match(await parent.innerText(), /2 TCP peers/);
  assert.match(await copilot.innerText(), /GitHub Copilot · VS Code/);
  assert.match(
    await copilot.innerText(),
    /Only logs, lock files, and session markers observed/,
  );
  assert.match(await copilot.innerText(), /No TCP peers observed/);
  await copilot.locator("summary").click();
  assert.match(await copilot.innerText(), /copilot-runtime #2 · PID 104/);
  await language(page, "zh-CN");
  assert.match(await copilot.innerText(), /会话占用标记/);
  assert.match(await copilot.innerText(), /为 VS Code 运行/);
  await copilot.locator("button").click();
  await page.waitForSelector("#rows details[open] td");
  const rows = page.locator("#rows details[open]");
  assert.equal(await rows.locator("tr").count(), 4);
  assert.match(await rows.innerText(), /inuse.105.hold/);
  assert.doesNotMatch(await rows.innerText(), /test.rs/);
  await language(page, "en");
  await page.waitForSelector("#rows details[open] td");
  assert.match(await rows.innerText(), /process.log/);
}

// Simulate the browser announcing a new preferred language while a report is open.
// Keep the emulated locale across reloads without relying on report storage.
async function language(page, lang) {
  await page.evaluate((value) => {
    sessionStorage.setItem("test-browser-locale", value);
    window.dispatchEvent(new Event("languagechange"));
  }, lang);
  assert.equal(await page.locator("html").getAttribute("lang"), lang);
  assert.equal(await page.locator("#language").count(), 0);
}

async function checkAutoLanguage(browser, root) {
  for (const [locale, expected] of [
    ["zh-CN", "zh-CN"],
    ["zh-TW", "zh-CN"],
    ["en-US", "en"],
    ["fr-FR", "en"],
  ]) {
    const page = await browser.newPage({ locale });
    try {
      await page.addInitScript(
        (oldValue) => {
          localStorage.setItem("flowveil-language", oldValue);
          history.replaceState({ flowveilLanguage: oldValue }, "");
        },
        expected === "en" ? "zh-CN" : "en",
      );
      for (const name of ["watch.html", "daily.html", "sample.html"]) {
        await page.goto(pathToFileURL(path.join(root, name)).href);
        assert.equal(
          await page.locator("html").getAttribute("lang"),
          expected,
          locale + " " + name,
        );
        assert.equal(await page.locator("#language").count(), 0);
      }
    } finally {
      await page.close();
    }
  }
}

async function checkWatchCharts(page) {
  assert.equal(await page.locator("html").getAttribute("lang"), "en");
  const original = await page.locator("#evidence-data").textContent();
  await language(page, "zh-CN");
  assert.equal(await page.locator("#state").innerText(), "采样中");
  assert.match(await page.locator("#daily").innerText(), /敏感路径/);
  assert.match(await page.locator("#continuity").innerText(), /采样连续率/);
  await page.locator("#policy").click();
  assert.match(await page.locator("#rules").innerText(), /白名单/);
  await page.locator("#rules button").click();
  await page.reload();
  assert.equal(await page.locator("html").getAttribute("lang"), "zh-CN");
  await view(page, "alerts");
  await page.locator('#chain-tabs [value="linked"]').click();
  assert.match(await page.locator("#trace-list").innerText(), /自定义敏感路径/);
  await language(page, "en");
  assert(await page.locator("#trace-panel").isVisible());
  await page.locator("#close-traces").click();
  assert.equal(await page.locator("#evidence-data").textContent(), original);
  assert.equal(await page.locator("canvas").count(), 4);
  assert.match(
    await page.locator("#daily").innerText(),
    /1 sensitive path observation/,
  );
  assert.match(
    await page.locator("#summary").innerText(),
    /helper .*4.0 seconds later/,
  );
  const details = page.locator("#trace-list");
  await page.locator('#chain-tabs [value="linked"]').click();
  assert.match(await details.innerText(), /agent \(101\) → helper \(102\)/);
  assert.match(await details.innerText(), /8080.*4\.0 s/);
  await page.locator('#chain-tabs [value="current"]').click();
  assert.match(await details.innerText(), /test.rs/);
  await page.locator('#chain-tabs [value="processes"]').click();
  assert.equal(await details.locator(".trace").count(), 3);
  await page.locator('#chain-tabs [value="sensitive"]').click();
  assert.match(await details.innerText(), /Configured sensitive path/);
  await page.locator("#close-traces").click();
  assert(await page.locator("#trace-panel").isHidden());
  await view(page, "settings");
  await page.locator("#health summary").click();
  assert.match(await page.locator("#health").innerText(), /88.9% continuity/);
  assert.match(await page.locator("#health").innerText(), /Manual pause/);
  await page.locator("#health summary").click();
  await view(page, "alerts");
  const findings = page.locator("#findings");
  assert.deepEqual(await page.locator("#priorities b").allTextContents(), [
    "1",
    "0",
    "2",
    "1",
  ]);
  await page.locator("#priorities .priority-3").click();
  assert.equal(await findings.locator(".finding").count(), 1);
  await findings.locator("summary").click();
  assert.equal(await findings.locator("code").count(), 14);
  assert.equal(await findings.locator(".trust").count(), 0);
  await findings.getByRole("button", { name: "Mark reviewed" }).click();
  assert.equal(await findings.locator(".finding").count(), 0);
  await page.locator('#inbox [value="reviewed"]').click();
  await findings.getByRole("button", { name: "Undo" }).click();
  await page.locator("#priorities .priority-0").click();
  assert.equal(await findings.locator(".finding").count(), 1);
  assert.match(await findings.innerText(), /Timing alone cannot confirm/);
  await page.locator('#inbox [value="pending"]').click();
  assert.match(await findings.innerText(), /agent \(101\) → helper \(102\)/);
  assert.match(await findings.innerText(), /New TCP peer/);
  assert.match(await page.locator("#profiles").innerText(), /2 of 7 days/);
  await page.locator('#range [value="month"]').click();
  await findings.getByRole("button", { name: "Mark reviewed" }).first().click();
  await page.reload();
  assert.match(await page.locator("#profiles").innerText(), /9 of 30 days/);
  assert.equal(await findings.locator(".finding").count(), 2);
  await page.locator('#inbox [value="reviewed"]').click();
  assert.match(await findings.innerText(), /8080/);
  await findings.getByRole("button", { name: "Undo" }).click();
  assert.match(await findings.innerText(), /No items reviewed/);
  await page.locator('#inbox [value="outside"]').click();
  assert.match(await findings.innerText(), /other\/base.txt/);
  await page.locator('#inbox [value="pending"]').click();
  assert.equal(await findings.locator(".finding").count(), 3);
  await view(page, "activity");
  await page.locator("#mode").selectOption("appeared");
  assert.match(await page.locator("#readout").innerText(), /Files 1/);
  await page.locator("#period button").first().click();
  await page.locator("#trend").press("Home");
  assert.match(await page.locator("#readout").innerText(), /Files 0/);
  await page.locator("#rank").selectOption("files");
  await page.locator("#scope").selectOption({ label: "helper (2)" });
  await page.locator("#type-list button").first().click();
  await page.waitForSelector("#rows details[open] td");
  assert.equal(await page.locator("#rows details[open] tr").count(), 3);
  assert(!(await page.locator("#rows").innerText()).includes("base.txt"));
  await page.locator("#scope").selectOption({ label: "helper · PID 102" });
  await page.locator("#port-list button").first().click();
  await page.waitForSelector("#rows details[open] td");
  assert.match(await page.locator("#rows details[open]").innerText(), /8080/);
  await language(page, "zh-CN");
  assert.equal(await page.locator("#mode").inputValue(), "appeared");
  assert.equal(await page.locator("#rank").inputValue(), "files");
  assert.match(
    await page.locator("#scope option:checked").innerText(),
    /helper · PID 102/,
  );
  await page.waitForSelector("#rows details[open] td");
  assert.match(await page.locator("#rows details[open]").innerText(), /8080/);
  assert.match(await page.locator("#readout").innerText(), /文件/);
  await language(page, "en");
  await page.locator("#reset").click();
  assert.equal(await page.locator("#type-list button").count(), 2);
  await page.setViewportSize({ width: 390, height: 844 });
  await language(page, "zh-CN");
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth + 1,
    ),
  );
  await language(page, "en");
  await page.setViewportSize({ width: 1280, height: 960 });
}

function fixtures(binary, root) {
  const repository = path.resolve(__dirname, "..");
  watchFixture(root, repository);
  const sample = path.join(repository, "samples", "synthetic-events.jsonl");
  const run = (...args) =>
    execFileSync(binary, args, {
      cwd: repository,
      encoding: "utf8",
      timeout: 30000,
      maxBuffer: 1024 * 1024,
    });
  const exportReport = (source, destination, ...args) =>
    run(
      "report",
      ...source,
      "--output",
      path.join(root, destination),
      "--format",
      "json",
      ...args,
    );
  const original = fs
    .readFileSync(sample, "utf8")
    .trim()
    .split("\n")
    .map(JSON.parse);
  exportReport(["--events", sample], "sample.html");
  const pilot = [
    "--events",
    path.join(repository, "samples", "synthetic-agent-audit.jsonl"),
    "--sensitive-path",
    "/synthetic/private",
  ];
  exportReport(pilot, "pilot.html");
  exportReport(pilot, "read-only.html", "--session", "read-only");

  const untrusted = structuredClone(original);
  const payload =
    '</script><script>globalThis.FLOWVEIL_INJECTED=true</script><img src="https://invalid.example/secret">';
  const controls = "\u001b[31m\n\u202e\\u202e";
  untrusted[0].resource = "/tmp/" + payload + controls;
  untrusted[0].event_id += controls;
  untrusted[0].application_id = payload + controls;
  untrusted[1].application_id = payload + controls;
  untrusted[1].event_type = "network.transfer";
  untrusted[1].attributes.bytes_sent = "EXACT_U64_MAX_TEST_VALUE";
  untrusted[2].attributes.source_sequence_gap = "EXACT_U64_MAX_TEST_VALUE";
  const untrustedPath = path.join(root, "untrusted.jsonl");
  fs.writeFileSync(
    untrustedPath,
    untrusted
      .map((event) =>
        JSON.stringify(event).replaceAll(
          '"EXACT_U64_MAX_TEST_VALUE"',
          "18446744073709551615",
        ),
      )
      .join("\n") + "\n",
  );
  exportReport(["--events", untrustedPath], "untrusted.html");

  const large = [];
  for (let index = 0; index < 10019; index++) {
    const event = structuredClone(original[0]);
    event.event_id = `browser-large-${index}`;
    event.timestamp = new Date(
      Date.parse(original[0].timestamp) + index,
    ).toISOString();
    event.source.session_id = "synthetic-browser-large";
    event.source.sequence = index + 1;
    large.push(JSON.stringify(event));
  }
  const largePath = path.join(root, "large.jsonl");
  fs.writeFileSync(largePath, large.join("\n") + "\n");
  exportReport(["--events", largePath], "large.html");

  // A generated envelope tests portable rendering of a declared cutoff. This
  // fixture is not a native capture or evidence of platform collection support.
  const capture = path.join(root, "cutoff-fixture");
  fs.mkdirSync(capture, { mode: 0o700 });
  const lifecycle = ["process.exec", "process.exit"].map((kind, index) => {
    const event = structuredClone(original[0]);
    event.event_id = `cutoff-fixture-${index}`;
    event.event_type = kind;
    event.timestamp = new Date(
      Date.parse(original[0].timestamp) + index * 1000,
    ).toISOString();
    event.application_id = "/fixture/recording";
    event.resource = "/fixture/recording";
    event.attributes = {};
    event.source = {
      collector: "linux.ptrace.command",
      session_id: "browser-cutoff-fixture",
      sequence: index + 1,
      synthetic: false,
    };
    event.process.executable = "/fixture/recording";
    return event;
  });
  const encoded = lifecycle.map(JSON.stringify).join("\n") + "\n";
  fs.writeFileSync(path.join(capture, "events.jsonl"), encoded);
  const manifest = {
    format_version: "1.0",
    scope: "command_and_descendants",
    capture: {
      collector: "linux.ptrace.command",
      session_id: "browser-cutoff-fixture",
      root_pid: 101,
      root_executable: "/fixture/recording",
      started_at: original[0].timestamp,
      finished_at: lifecycle[1].timestamp,
      stop_reason: "duration_limit",
      root_exit_code: null,
      root_exit_signal: 9,
      events_emitted: 2,
      metadata_failures: 2,
      tasks_observed: 1,
      elapsed_milliseconds: 1000,
    },
    limits: {
      duration_seconds: 1,
      max_tasks: 128,
      events: {
        max_events: 20000,
        max_bytes: 16777216,
        max_record_bytes: 262144,
      },
    },
    event_bytes: Buffer.byteLength(encoded),
    event_sha256: crypto.createHash("sha256").update(encoded).digest("hex"),
  };
  fs.writeFileSync(
    path.join(capture, "session.json"),
    JSON.stringify(manifest),
  );
  exportReport(
    ["--capture", capture],
    "empty.html",
    "--app",
    "no-matching-app",
  );
}

async function main() {
  if (!process.argv[2])
    throw new Error("Pass the built Flowveil binary as the first argument");
  const binary = path.resolve(process.argv[2]);
  const root = process.argv[3]
    ? path.resolve(process.argv[3])
    : fs.mkdtempSync(path.join(os.tmpdir(), "flowveil-browser-"));
  if (process.argv[3]) fs.mkdirSync(root, { mode: 0o700 });
  fixtures(binary, root);
  const browser = await chromium.launch({ headless: true });
  try {
    await checkAutoLanguage(browser, root);
    const page = await browser.newPage({
      viewport: { width: 1280, height: 960 },
    });
    await page.addInitScript(() => {
      const locale = () =>
        sessionStorage.getItem("test-browser-locale") || "en";
      Object.defineProperties(navigator, {
        language: { get: locale },
        languages: { get: () => [locale()] },
      });
    });
    const errors = [],
      requests = [];
    page.on("pageerror", (error) => errors.push(String(error)));
    page.on("console", (message) => {
      if (message.type() === "error") errors.push(message.text());
    });
    page.on("request", (request) => {
      if (/^https?:/.test(request.url())) requests.push(request.url());
    });
    const open = (name) =>
      page.goto(pathToFileURL(path.join(root, name)).href, {
        waitUntil: "load",
      });
    await checkRiskLevels(page, open);
    await checkAlertFeedback(page, open);
    await checkArchivedAlerts(page, open);
    await open("watch.html");
    await checkWatchCharts(page);
    await checkDaily(page);
    await checkViews(page, open);
    await checkSessions(page, open);
    await checkPromptCandidates(page, open);
    await checkPromptAudit(page, open);
    await checkRepetition(page, open);
    await open("audit.html");
    await checkAudit(page);
    await open("tasks.html");
    await checkTasks(page);
    await open("replay.html");
    await checkReplay(page);
    await open("applications.html");
    await checkApplications(page);
    await open("coverage.html");
    await checkCoverage(page);
    await open("sample.html");
    assert.equal(await page.locator("#event-count").innerText(), "3");
    assert.equal(await page.locator("#finding-count").innerText(), "1");
    await page
      .getByRole("button", { name: "Inspect evidence", exact: true })
      .click();
    assert.equal(await page.locator(".evidence-card").count(), 2);
    const evidence = await page.locator("#evidence-data").textContent();
    await language(page, "zh-CN");
    assert.equal(
      await page.locator(".finding-details").first().isVisible(),
      true,
    );
    assert.match(
      await page.locator(".finding-summary").first().innerText(),
      /敏感文件/,
    );
    assert.equal(await page.locator("#evidence-data").textContent(), evidence);
    await language(page, "en");
    await page
      .getByRole("button", { name: "Inspect metadata", exact: true })
      .first()
      .click();
    assert.equal(
      await page.locator("#event-dialog-title").innerText(),
      "evt-01",
    );
    assert(
      (await page.locator("#event-json").innerText()).includes(
        "private-document.pdf",
      ),
    );
    await page.getByRole("button", { name: "Close event details" }).click();
    await page
      .getByRole("button", { name: "View in timeline", exact: true })
      .first()
      .click();
    assert.equal(
      await page.locator("#tab-timeline").getAttribute("aria-selected"),
      "true",
    );
    assert.equal(await page.locator("#timeline-rows tr.focused").count(), 1);
    await page.locator("#search-filter").fill("example.net");
    await page.waitForFunction(
      () => document.querySelectorAll("#timeline-rows tr").length === 1,
    );
    await language(page, "zh-CN");
    assert.equal(
      await page.locator("#search-filter").inputValue(),
      "example.net",
    );
    assert.equal(await page.locator("#timeline-rows tr").count(), 1);
    assert.match(await page.locator("#timeline-rows").innerText(), /网络连接/);
    await language(page, "en");
    await page.locator("#kind-filter").selectOption("file.access");
    assert.equal(await page.locator("#timeline-rows tr").count(), 0);
    await page.locator("#reset-filters").click();
    assert.equal(await page.locator("#timeline-rows tr").count(), 3);
    await page.locator("#application-filter").selectOption("com.example.other");
    assert.equal(await page.locator("#timeline-rows tr").count(), 1);
    await page.locator("#tab-processes").click();
    assert.equal(await page.locator(".process-card").count(), 1);
    await page
      .getByRole("button", { name: "Inspect process timeline" })
      .click();
    assert.equal(await page.locator("#timeline-rows tr").count(), 1);
    await page.locator("#clear-process").click();
    assert.equal(await page.locator("#timeline-rows tr").count(), 3);
    await page.locator("#tab-coverage").click();
    assert(
      (await page.locator("#coverage-content").innerText()).includes(
        "Total missed events",
      ),
    );
    await page.locator("#tab-coverage").press("Home");
    assert.equal(
      await page.locator("#tab-findings").getAttribute("aria-selected"),
      "true",
    );
    await page
      .getByRole("button", { name: "Inspect evidence", exact: true })
      .click();
    await page.screenshot({
      path: path.join(root, "desktop.png"),
      fullPage: true,
    });

    await open("read-only.html");
    assert.equal(await page.locator("#finding-count").innerText(), "0");
    assert.equal(await page.locator("#tab-reads").count(), 1);
    assert.equal(
      await page.locator("#tab-reads").getAttribute("aria-selected"),
      "true",
    );
    const reads = page.locator("#reads-list .evidence-card");
    assert.equal(await reads.count(), 1);
    assert.match(await reads.first().innerText(), /64 bytes/);
    assert.match(await reads.first().innerText(), /read-only-agent/);
    await reads.getByText("Inspect metadata").click();
    assert.equal(
      await page.locator("#event-dialog-title").innerText(),
      "read-only-1",
    );
    await page.getByRole("button", { name: "Close event details" }).click();

    await open("pilot.html");
    assert.equal(await page.locator("#finding-count").innerText(), "1");
    assert.equal(await page.locator("#reads-tab-count").innerText(), "3");
    await page.locator("#tab-reads").click();
    assert.equal(await reads.count(), 3);
    await page.locator("#application-filter").selectOption("/synthetic/helper");
    assert.equal(await reads.count(), 1);
    assert.match(await reads.first().innerText(), /split-helper/);
    await reads.getByText("View in timeline").click();
    assert.equal(
      await page
        .locator("#timeline-rows tr.focused")
        .getAttribute("data-event-id"),
      "split-2",
    );

    assert.equal(await page.locator("#event-chart canvas").count(), 1);
    assert.equal(await page.locator("#time-bucket option").count(), 9);
    await page.locator("#time-bucket").selectOption({ index: 5 });
    assert.equal(await page.locator("#timeline-rows tr").count(), 1);
    assert.equal(
      await page.locator("#timeline-rows tr").getAttribute("data-event-id"),
      "split-2",
    );
    await page.locator("#reset-filters").click();
    assert.equal(await page.locator("#timeline-rows tr").count(), 8);
    await page
      .locator("#event-chart")
      .screenshot({ path: path.join(root, "timeline-chart.png") });
    await open("untrusted.html");
    assert.equal(
      await page.evaluate(() => globalThis.FLOWVEIL_INJECTED),
      undefined,
    );
    assert.equal(await page.locator("img").count(), 0);
    await page
      .getByRole("button", { name: "Inspect evidence", exact: true })
      .click();
    assert(
      (await page.locator(".evidence-card").nth(1).innerText()).includes(
        "18,446,744,073,709,551,615 bytes",
      ),
    );
    const displayed = await page.locator(".evidence-card").first().innerText();
    assert(displayed.includes("\\u{1b}[31m\\u{a}\\u{202e}\\\\u202e"));
    assert(!/[\u001b\u202e]/.test(await page.locator("body").innerText()));
    await page
      .getByRole("button", { name: "Inspect metadata", exact: true })
      .first()
      .click();
    const displayedJson = await page.locator("#event-json").innerText();
    assert(!/[\u001b\u202e]/.test(displayedJson));
    const exactEvent = JSON.parse(displayedJson);
    assert(exactEvent.resource.endsWith("\u001b[31m\n\u202e\\u202e"));
    assert(
      (await page.locator("#event-dialog-title").innerText()).includes(
        "\\u{202e}",
      ),
    );
    await page.getByRole("button", { name: "Close event details" }).click();
    await page
      .getByRole("button", { name: "Inspect metadata", exact: true })
      .nth(1)
      .click();
    assert(
      (await page.locator("#event-json").innerText()).includes(
        "18446744073709551615",
      ),
    );
    assert(
      !(await page.locator("#event-json").innerText()).includes(
        "18446744073709552000",
      ),
    );
    await page.getByRole("button", { name: "Close event details" }).click();
    await page.locator("#tab-coverage").click();
    assert(
      (await page.locator("#coverage-content").innerText()).includes(
        "18,446,744,073,709,551,615",
      ),
    );
    await page.locator("#tab-timeline").click();
    await page.locator("#search-filter").fill("\\u{202e}");
    await page.waitForFunction(
      () => document.querySelectorAll("#timeline-rows tr").length === 2,
    );

    await open("empty.html");
    assert.equal(await page.locator("#event-count").innerText(), "0");
    assert(
      (await page.locator("#coverage-status").innerText()).includes(
        "duration limit",
      ),
    );
    await page.locator("#tab-coverage").click();
    assert(
      (await page.locator("#coverage-content").innerText()).includes(
        "duration_limit",
      ),
    );
    assert(
      (await page.locator("#coverage-content").innerText()).includes(
        "no-matching-app",
      ),
    );

    await page.setViewportSize({ width: 390, height: 844 });
    await open("sample.html");
    await page
      .getByRole("button", { name: "Inspect evidence", exact: true })
      .click();
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
    );
    await page.screenshot({
      path: path.join(root, "mobile.png"),
      fullPage: true,
    });
    await page.locator("#tab-timeline").click();
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
    );

    await page.setViewportSize({ width: 1280, height: 960 });
    const started = Date.now();
    await open("large.html");
    assert.equal(await page.locator("#timeline-rows tr").count(), 50);
    assert(
      (await page.locator("#timeline-page").innerText()).includes("10,019"),
    );
    assert((await page.locator("#time-bucket option").count()) <= 61);
    const loadMs = Date.now() - started;
    await page.locator("#timeline-next").click();
    assert((await page.locator("#timeline-page").innerText()).startsWith("51"));
    const metrics = {
      load_ms: loadMs,
      load_and_next_page_ms: Date.now() - started,
      js_heap_bytes: await page.evaluate(
        () => performance.memory?.usedJSHeapSize ?? null,
      ),
      rendered_rows: await page.locator("#timeline-rows tr").count(),
    };
    // Local HTML files can run in browsers with storage disabled.
    await page.addInitScript(() => {
      Object.defineProperty(window, "localStorage", {
        get() {
          throw new DOMException("Storage disabled", "SecurityError");
        },
      });
    });
    await page.setViewportSize({ width: 390, height: 844 });
    await open("sample.html");
    await language(page, "zh-CN");
    await page.reload();
    assert.equal(await page.locator("html").getAttribute("lang"), "zh-CN");
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
    );
    await language(page, "en");
    assert.deepEqual(errors, []);
    assert.deepEqual(requests, []);
    fs.writeFileSync(
      path.join(root, "browser-validation.json"),
      JSON.stringify(
        {
          passed: true,
          cases: [
            "evidence links",
            "alert and prompt feedback controls with simulated responses",
            "sensitive reads without network activity",
            "metadata dialog",
            "visible controls and exact JSON metadata",
            "application/search/type/process filters",
            "keyboard tabs",
            "inert untrusted markup",
            "exact u64 display",
            "mobile layout",
            "English and Simplified Chinese with and without browser storage",
            "large recording pagination",
            "empty filtered cutoff context",
            "no HTTP requests",
          ],
          metrics,
        },
        null,
        2,
      ),
    );
    console.log(
      JSON.stringify({
        passed: true,
        root,
        metrics,
        http_requests: requests.length,
      }),
    );
  } finally {
    await browser.close();
  }
}
main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
