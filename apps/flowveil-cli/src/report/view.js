// Licensed under the Apache License, Version 2.0.
"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  let largeIntegers = false;
  // Keep exact integer evidence even when a JSON u64 exceeds Number precision.
  // Quoted strings are matched first and left untouched. Only presentation data
  // changes type; the embedded normalized JSON remains available verbatim.
  const raw = $("evidence-data").textContent;
  const data = JSON.parse(
    raw.replace(
      /"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g,
      (token) => {
        if (token[0] === '"' || /[.eE]/.test(token) || token.length < 16)
          return token;
        const integer = BigInt(token);
        if (integer >= -9007199254740991n && integer <= 9007199254740991n)
          return token;
        largeIntegers = true;
        return `"${token}"`;
      },
    ),
  );
  const state = {
    tab: data.findings.length
      ? "findings"
      : data.sensitive_reads.length
        ? "reads"
        : "timeline",
    app: "",
    search: "",
    process: "",
    kind: "",
    focus: "",
    bucket: "",
    pages: { findings: 0, reads: 0, timeline: 0, processes: 0 },
  };
  const pageSizes = { findings: 12, reads: 12, timeline: 50, processes: 12 };
  const visible = (value) =>
    String(value ?? "").replace(
      /[\\\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
      (character) =>
        character === "\\"
          ? "\\\\"
          : `\\u{${character.codePointAt(0).toString(16)}}`,
    );
  // JSON already escapes controls and backslashes. Escape directional/line
  // formatting as valid JSON too, preserving readable structural newlines.
  const jsonText = (value) =>
    JSON.stringify(value, null, 2).replace(
      /[\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
      (character) =>
        `\\u${character.codePointAt(0).toString(16).padStart(4, "0")}`,
    );
  const count = (value) =>
    typeof value === "string" && /^\d+$/.test(value)
      ? BigInt(value).toLocaleString("en-US")
      : Number(value || 0).toLocaleString("en-US");
  const text = (tag, value, className) => {
    const node = document.createElement(tag);
    node.textContent = visible(value);
    if (className) node.className = className;
    return node;
  };
  const button = (label, action, className) => {
    const node = text("button", label, className);
    node.type = "button";
    node.addEventListener("click", action);
    return node;
  };
  const tag = (label, style = "") => text("span", label, `tag ${style}`);
  const basename = (path) =>
    String(path).split(/[\\/]/).filter(Boolean).pop() || String(path);
  const readableType = (event) =>
    ({
      "file.access": `File ${event.attributes?.operation || "access"}`,
      "network.connect": "Network connect",
      "network.transfer": `Network ${event.attributes?.direction || "transfer"}`,
      "process.exec": "Process exec",
      "process.fork": "Process fork",
      "process.exit": "Process exit",
    })[event.event_type] || event.event_type;
  const time = (timestamp) => {
    const value = new Date(timestamp);
    return Number.isFinite(value.getTime())
      ? value.toISOString().replace("T", " ").replace("Z", " UTC")
      : timestamp;
  };
  const eventTime = (event) =>
    time(event.timestamp).split(" ")[1] || event.timestamp;
  const keyFor = (event) =>
    JSON.stringify([
      event.source?.session_id ?? null,
      event.process_instance_id,
      event.source ? null : event.application_id,
    ]);
  const eventById = new Map(
    data.events.map((event) => [event.event_id, event]),
  );
  const searchText = new Map(
    data.events.map((event) => {
      const raw = [
        event.event_id,
        event.resource,
        event.application_id,
        event.process_instance_id,
        event.process?.pid,
        event.event_type,
        event.outcome,
        event.source?.session_id,
      ].join(" ");
      const shown = visible(raw);
      return [
        event.event_id,
        (shown === raw ? raw : `${raw} ${shown}`).toLowerCase(),
      ];
    }),
  );
  const processes = new Map();
  for (const event of data.events) {
    const key = keyFor(event);
    if (!processes.has(key))
      processes.set(key, {
        key,
        id: event.process_instance_id,
        session: event.source?.session_id,
        context: event.process,
        aliases: new Set(),
        events: [],
        files: 0,
        network: 0,
        findings: new Set(),
      });
    const process = processes.get(key);
    process.events.push(event);
    process.aliases.add(event.application_id);
    if (event.process) process.context = event.process;
    process.files += event.event_type === "file.access" ? 1 : 0;
    process.network += event.event_type.startsWith("network.") ? 1 : 0;
  }
  for (const finding of data.findings) {
    for (const id of finding.evidence_event_ids) {
      const event = eventById.get(id);
      if (event) processes.get(keyFor(event)).findings.add(finding.finding_id);
    }
  }
  const applications = [
    ...new Set(data.events.map((event) => event.application_id)),
  ].sort();
  for (const application of applications) {
    const option = text("option", application);
    option.value = application;
    $("application-filter").append(option);
  }
  const recording = data.coverage.recording;
  $("generated-at").textContent = time(data.generated_at);
  $("report-subtitle").textContent = visible(
    recording
      ? `${recording.capture.root_executable} · command and descendants`
      : data.policy.scope.application_id ||
          "Imported observations · explicit audit scope",
  );
  $("event-count").textContent = count(data.events.length);
  $("finding-count").textContent = count(data.findings.length);
  $("findings-tab-count").textContent = count(data.findings.length);
  $("reads-tab-count").textContent = count(data.sensitive_reads.length);
  $("process-count").textContent = count(processes.size);
  $("footer-version").textContent =
    `Report ${data.format_version} · ${count(data.events.length)} admitted events`;
  const notices = [];
  if (recording && recording.capture.stop_reason !== "exited") {
    $("coverage-status").textContent =
      `Cut off: ${recording.capture.stop_reason.replaceAll("_", " ")}`;
    notices.push(
      `Capture ended by ${recording.capture.stop_reason.replaceAll("_", " ")}.`,
    );
  }
  if (recording?.capture.excluded_file_events)
    notices.push(
      `${count(recording.capture.excluded_file_events)} file events excluded by the recording allowlist.`,
    );
  if (recording && BigInt(recording.capture.metadata_failures) > 0n)
    notices.push(
      `${count(recording.capture.metadata_failures)} metadata observation(s) were omitted.`,
    );
  if (BigInt(data.coverage.observed_sequence_gaps || 0) > 0n)
    notices.push(
      `${count(data.coverage.observed_sequence_gaps)} observed sequence gap(s) remain relevant to this scope.`,
    );
  if (data.coverage.synthetic_events)
    notices.push(
      `${count(data.coverage.synthetic_events)} event(s) are synthetic test evidence.`,
    );
  if (!data.policy.sensitive_paths.length)
    notices.push(
      "No explicit sensitive paths were configured; only imported sensitivity labels can match.",
    );
  notices.push(
    "Candidate findings show temporal correlation, not verified content transfer. No findings does not establish safety.",
  );
  $("coverage-notice").textContent = notices.join(" ");

  function matches(event, includeKind = false) {
    if (state.app && event.application_id !== state.app) return false;
    if (state.process && keyFor(event) !== state.process) return false;
    if (includeKind && state.kind && event.event_type !== state.kind)
      return false;
    return (
      !state.search || searchText.get(event.event_id).includes(state.search)
    );
  }
  function page(items, name) {
    const size = pageSizes[name];
    const last = Math.max(0, Math.ceil(items.length / size) - 1);
    state.pages[name] = Math.min(state.pages[name], last);
    const start = state.pages[name] * size;
    $(`${name}-previous`).disabled = state.pages[name] === 0;
    $(`${name}-next`).disabled = state.pages[name] >= last;
    $(`${name}-page`).textContent = items.length
      ? `${count(start + 1)}–${count(Math.min(start + size, items.length))} of ${count(items.length)}`
      : "0 results";
    return items.slice(start, start + size);
  }
  function showEvent(event) {
    $("event-dialog-title").textContent = visible(event.event_id);
    $("event-dialog-note").textContent = visible(
      `${readableType(event)} · ${time(event.timestamp)}${largeIntegers ? ". Integers beyond JavaScript's exact range are shown as decimal strings." : ""}`,
    );
    $("event-json").textContent = jsonText(event);
    $("event-dialog").showModal();
  }
  function focusEvent(event) {
    clearTimeout(searchTimer);
    state.app = "";
    state.search = "";
    state.process = "";
    state.kind = "";
    state.bucket = "";
    state.focus = event.event_id;
    state.pages.timeline = Math.floor(
      data.events.indexOf(event) / pageSizes.timeline,
    );
    $("application-filter").value = "";
    $("search-filter").value = "";
    $("kind-filter").value = "";
    switchTab("timeline");
    const row = [...$("timeline-rows").children].find(
      (node) => node.dataset.eventId === event.event_id,
    );
    row?.scrollIntoView({ block: "center" });
    row?.querySelector("button")?.focus({ preventScroll: true });
  }
  function evidenceCard(event, label) {
    const card = text("div", "", "evidence-card");
    card.append(tag(label));
    card.append(text("p", event.resource, "resource"));
    const bytes =
      event.event_type === "file.access"
        ? event.attributes?.bytes_read
        : (event.attributes?.bytes_sent ?? event.attributes?.bytes_received);
    card.append(
      text(
        "p",
        `${time(event.timestamp)} · ${event.outcome}${bytes !== undefined ? ` · ${count(bytes)} bytes` : ""}`,
      ),
    );
    card.append(
      text("p", `${event.process_instance_id} · ${event.event_id}`, "mono"),
    );
    const actions = text("div", "", "actions");
    actions.append(
      button("Inspect metadata", () => showEvent(event)),
      button("View in timeline", () => focusEvent(event)),
    );
    card.append(actions);
    return card;
  }
  function renderReads() {
    const reads = data.sensitive_reads.filter((read) =>
      matches(eventById.get(read.event_id)),
    );
    const list = $("reads-list");
    list.replaceChildren();
    $("reads-result-count").textContent = `${count(reads.length)} in this view`;
    for (const read of page(reads, "reads")) {
      const event = eventById.get(read.event_id);
      const card = evidenceCard(
        event,
        read.sensitivity_basis === "configured_path"
          ? "Configured path"
          : "Imported sensitivity label",
      );
      card
        .querySelector(".resource")
        .after(
          text(
            "p",
            `${read.application_id} · PID ${event.process?.pid ?? "unknown"}`,
          ),
          text("p", `Session: ${read.session_id ?? "unknown"}`),
        );
      list.append(card);
    }
    $("reads-empty").hidden = reads.length !== 0;
    $("reads-empty").textContent = data.sensitive_reads.length
      ? "No reads match these filters. Reset the view to see all sensitive reads."
      : "No measured sensitive reads matched this policy. Check the timeline for opens or reads with missing byte counts.";
    announce(`${reads.length} sensitive reads in this view`);
  }
  function renderFindings() {
    const findings = data.findings.filter((finding) => {
      if (state.app && finding.application_id !== state.app) return false;
      const evidence = finding.evidence_event_ids
        .map((id) => eventById.get(id))
        .filter(Boolean);
      if (
        state.process &&
        !evidence.some((event) => keyFor(event) === state.process)
      )
        return false;
      if (!state.search) return true;
      return (
        [
          finding.finding_id,
          finding.summary,
          finding.application_id,
          finding.rule_id,
        ]
          .join(" ")
          .toLowerCase()
          .includes(state.search) ||
        evidence.some((event) =>
          searchText.get(event.event_id).includes(state.search),
        )
      );
    });
    const list = $("findings-list");
    list.replaceChildren();
    $("finding-result-count").textContent =
      `${count(findings.length)} in this view`;
    for (const finding of page(findings, "findings")) {
      const article = text("article", "", "finding");
      const head = text("div", "", "finding-head");
      const heading = text("div", "");
      const title = text("div", "", "finding-title");
      title.append(
        tag(
          `${finding.status} · ${finding.confidence} confidence`,
          "candidate",
        ),
        text("span", finding.rule_id, "rule"),
      );
      const cited = finding.evidence_event_ids
        .map((id) => eventById.get(id))
        .filter(Boolean);
      const context = cited
        .map((event) =>
          event.event_type === "file.access"
            ? basename(event.resource)
            : event.resource,
        )
        .join(" → ");
      heading.append(
        title,
        text("h3", context, "finding-context"),
        text("p", finding.summary, "finding-summary"),
        text("p", finding.application_id, "finding-app"),
      );
      const details = text("div", "", "finding-details");
      details.hidden = true;
      const toggle = button("Inspect evidence", () => {
        details.hidden = !details.hidden;
        toggle.textContent = details.hidden
          ? "Inspect evidence"
          : "Hide evidence";
        toggle.setAttribute("aria-expanded", String(!details.hidden));
      });
      toggle.setAttribute("aria-expanded", "false");
      head.append(heading, toggle);
      details.append(text("p", finding.limitation));
      const evidence = text("div", "", "evidence-pair");
      finding.evidence_event_ids.forEach((id, index) => {
        const event = eventById.get(id);
        evidence.append(
          event
            ? evidenceCard(event, `${index + 1} · ${readableType(event)}`)
            : text("p", `Referenced event unavailable: ${id}`),
        );
      });
      details.append(evidence);
      const foot = text("div", "", "detail-foot");
      foot.append(
        text(
          "span",
          `Sensitivity: ${finding.sensitivity_basis} · Severity: ${finding.severity}`,
        ),
        text("span", finding.finding_id, "mono"),
      );
      details.append(foot);
      article.append(head, details);
      list.append(article);
    }
    if (!findings.length)
      list.append(
        text(
          "div",
          data.findings.length
            ? "No candidate findings match these view filters. Reset the view to inspect the full admitted scope."
            : "No candidate findings matched this policy and input. Inspect the timeline and coverage before drawing conclusions; unsupported or missing observations can hide behavior.",
          "empty",
        ),
      );
    announce(`${findings.length} candidate findings in this view`);
  }
  // Keep the histogram bounded independently of the number of admitted events.
  // Use the same filtered collection as the table, before pagination.
  let activityChart;
  const bucketPicker = $("time-bucket");
  function chooseBucket(value) {
    state.bucket = value;
    state.pages.timeline = 0;
    state.focus = "";
    renderTimeline();
  }
  bucketPicker.onchange = () => chooseBucket(bucketPicker.value);
  function timelineActivity(events) {
    const box = $("event-activity");
    const stamps = events.map((e) => Date.parse(e.timestamp));
    box.hidden = !events.length || stamps.some((t) => !Number.isFinite(t));
    if (box.hidden) return events;
    let start = stamps[0],
      end = stamps[0];
    for (const stamp of stamps) {
      start = Math.min(start, stamp);
      end = Math.max(end, stamp);
    }
    const span = end - start;
    const step =
      [
        1, 10, 100, 1000, 5000, 10000, 30000, 60000, 300000, 900000, 3600000,
        86400000,
      ].find((ms) => span <= ms * 59) || Math.ceil(span / 59);
    const index = (i) => Math.floor((stamps[i] - start) / step);
    const groups = Array.from(
      { length: Math.floor(span / step) + 1 },
      (_, i) => {
        const utc = new Date(start + i * step).toISOString();
        const label =
          span >= 86400000
            ? utc.slice(0, 19).replace("T", " ")
            : utc.slice(11, step < 1000 ? 23 : 19);
        return { label, counts: [0, 0, 0], total: 0 };
      },
    );
    const types = ["File", "Network", "Process"];
    events.forEach((event, i) => {
      const bucket = groups[index(i)];
      const type = event.event_type.startsWith("file.")
        ? 0
        : event.event_type.startsWith("network.")
          ? 1
          : 2;
      bucket.counts[type]++;
      bucket.total++;
    });
    const period =
      step < 1000
        ? step + " ms"
        : step < 60000
          ? step / 1000 + " s"
          : step < 3600000
            ? step / 60000 + " min"
            : step < 86400000
              ? step / 3600000 + " h"
              : (step / 86400000).toFixed(1) + " days";
    $("event-resolution").textContent =
      groups.length === 1 ? "One timestamp · UTC" : period + " intervals · UTC";
    bucketPicker.replaceChildren(
      new Option("All intervals (" + count(events.length) + ")", ""),
    );
    groups.forEach((g, i) => {
      if (g.total)
        bucketPicker.add(
          new Option(g.label + " (" + count(g.total) + ")", String(i)),
        );
    });
    bucketPicker.value = state.bucket;
    if (!activityChart) {
      const node = $("event-chart");
      activityChart = echarts.init(node);
      new ResizeObserver(() => {
        if (node.clientWidth) activityChart.resize();
      }).observe(node);
      activityChart.on("click", (event) =>
        chooseBucket(
          String(event.dataIndex) === state.bucket
            ? ""
            : String(event.dataIndex),
        ),
      );
    }
    activityChart.setOption(
      {
        animation: false,
        color: ["#ffb374", "#60d8ce", "#a193ff"],
        grid: {
          top: 15,
          left: 48,
          right: 34,
          bottom: 29,
          outerBoundsMode: "none",
        },
        tooltip: {
          trigger: "axis",
          confine: true,
          renderMode: "richText",
          backgroundColor: "#20202c",
          borderColor: "#4c466a",
          textStyle: { color: "#efedff", fontSize: 12 },
        },
        xAxis: {
          type: "category",
          data: groups.map((g) => g.label),
          axisTick: { show: false },
          axisLabel: { color: "#aaa6bd", hideOverlap: true },
          axisLine: { lineStyle: { color: "#343344" } },
        },
        yAxis: {
          type: "value",
          minInterval: 1,
          splitNumber: 3,
          axisLabel: { color: "#aaa6bd" },
          splitLine: { lineStyle: { type: "dashed", color: "#302f3d" } },
        },
        series: types.map((name, i) => ({
          name,
          type: "bar",
          stack: "events",
          barMaxWidth: 38,
          data: groups.map((g, j) => ({
            value: g.counts[i],
            itemStyle: {
              opacity: state.bucket && String(j) !== state.bucket ? 0.26 : 1,
            },
          })),
        })),
      },
      true,
    );
    return state.bucket === ""
      ? events
      : events.filter((_, i) => index(i) === Number(state.bucket));
  }
  function renderTimeline() {
    const events = timelineActivity(
      data.events.filter((event) => matches(event, true)),
    );
    const body = $("timeline-rows");
    body.replaceChildren();
    for (const event of page(events, "timeline")) {
      const row = document.createElement("tr");
      row.dataset.eventId = event.event_id;
      if (state.focus === event.event_id) row.className = "focused";
      const date = text("td", eventTime(event));
      date.title = time(event.timestamp);
      date.append(text("span", event.timestamp.slice(0, 10), "row-subtitle"));
      const type = text("td", readableType(event));
      type.append(
        text(
          "span",
          event.source?.synthetic
            ? "synthetic"
            : event.source?.collector || "no provenance",
          "row-subtitle",
        ),
      );
      const resource = document.createElement("td");
      resource.append(
        button(event.resource, () => showEvent(event), "row-event"),
        text("span", event.event_id, "row-subtitle"),
      );
      const process = text(
        "td",
        event.process?.pid ? `PID ${event.process.pid}` : "PID unknown",
      );
      process.append(
        text("span", basename(event.application_id), "row-subtitle"),
      );
      const outcome = document.createElement("td");
      outcome.append(tag(event.outcome, event.outcome));
      row.append(date, type, resource, process, outcome);
      body.append(row);
    }
    $("timeline-empty").hidden = events.length !== 0;
    $("timeline-empty").textContent =
      "No events match this view. The report contains only its admitted audit scope; collection context remains available in Coverage & policy.";
    $("timeline-focus").hidden = !state.focus;
    $("timeline-focus").textContent = visible(
      state.focus
        ? `Referenced evidence: ${state.focus}. Surrounding rows are context, not additional proof of a causal relationship.`
        : "",
    );
    announce(`${events.length} events in this view`);
  }
  function renderProcesses() {
    const selected = [...processes.values()].filter((process) =>
      process.events.some((event) => matches(event)),
    );
    const list = $("process-list");
    list.replaceChildren();
    $("process-result-count").textContent =
      `${count(selected.length)} in this view`;
    for (const process of page(selected, "processes")) {
      const card = text("article", "", "process-card");
      const aliases = [...process.aliases];
      card.append(text("h3", aliases.map(basename).join(" → ")));
      for (const alias of aliases) card.append(text("p", alias, "mono"));
      card.append(
        text(
          "p",
          `PID ${process.context?.pid ?? "unknown"} · ${process.id}`,
          "mono",
        ),
      );
      card.append(
        text(
          "p",
          `Session: ${process.session || "unknown (legacy evidence)"}`,
          "mono",
        ),
      );
      if (process.context?.parent_instance_id)
        card.append(
          text(
            "p",
            `Reported parent: ${process.context.parent_instance_id}`,
            "mono",
          ),
        );
      const metrics = text("div", "", "process-metrics");
      metrics.append(
        tag(`${count(process.events.length)} admitted events`),
        tag(`${count(process.files)} file`),
        tag(`${count(process.network)} network`),
        tag(`${count(process.findings.size)} candidates`, "candidate"),
      );
      card.append(
        metrics,
        button("Inspect process timeline", () => {
          clearTimeout(searchTimer);
          state.process = process.key;
          state.app = "";
          state.search = "";
          state.kind = "";
          state.bucket = "";
          state.focus = "";
          state.pages.timeline = 0;
          $("application-filter").value = "";
          $("search-filter").value = "";
          $("kind-filter").value = "";
          switchTab("timeline");
        }),
      );
      list.append(card);
    }
    if (!selected.length)
      list.append(
        text("div", "No process instances match this view.", "empty"),
      );
    announce(`${selected.length} process instances in this view`);
  }
  function detailsList(rows) {
    const list = document.createElement("dl");
    for (const [name, value] of rows) {
      const row = document.createElement("div");
      row.append(
        text("dt", name),
        text(
          "dd",
          value === null || value === undefined ? "unknown" : String(value),
        ),
      );
      list.append(row);
    }
    return list;
  }
  function rawDetails(label, value) {
    const details = document.createElement("details");
    const pre = document.createElement("pre");
    pre.textContent = jsonText(value);
    details.append(text("summary", label), pre);
    return details;
  }
  function renderCoverage() {
    const root = $("coverage-content");
    root.replaceChildren();
    const policy = text("div", "", "coverage-card");
    policy.append(text("h3", "Audit policy & admitted scope"));
    policy.append(
      detailsList([
        ["Correlation window", `${data.policy.window_seconds} seconds`],
        [
          "Application",
          data.policy.scope.application_id || "all admitted applications",
        ],
        [
          "Process instance",
          data.policy.scope.process_instance_id || "all admitted instances",
        ],
        ["Session", data.policy.scope.session_id || "all admitted sessions"],
        ["From (inclusive)", data.policy.scope.since || "unbounded"],
        ["Until (exclusive)", data.policy.scope.until || "unbounded"],
        [
          "Sensitive paths",
          data.policy.sensitive_paths.join(" · ") ||
            "none configured; imported annotations only",
        ],
      ]),
    );
    policy.append(
      text(
        "p",
        "View filters do not rerun detection or expand this audit scope. File opens and byte observations do not prove content transfer.",
      ),
    );
    const observations = text("div", "", "coverage-card");
    observations.append(text("h3", "Available observations"));
    observations.append(
      detailsList([
        ["Admitted events", count(data.events.length)],
        ["Synthetic events", count(data.coverage.synthetic_events)],
        ["No provenance", count(data.coverage.events_without_provenance)],
        [
          "Observed gaps",
          `${count(data.coverage.observed_sequence_gaps)}${data.coverage.gap_count_saturated ? " (saturated lower bound)" : ""}`,
        ],
        ["Total missed events", "unknown"],
        [
          "Source",
          recording ? "recorded command bundle" : "imported observations",
        ],
      ]),
    );
    observations.append(text("p", data.coverage.sequence_gap_scope));
    root.append(policy, observations);
    if (recording) {
      const capture = text("div", "", "coverage-card wide");
      capture.append(text("h3", "Recording lifecycle"));
      capture.append(
        detailsList([
          ["Session", recording.capture.session_id],
          ["Collector", recording.capture.collector],
          ["Ended by", recording.capture.stop_reason],
          ["Root exit code", recording.capture.root_exit_code],
          ["Root exit signal", recording.capture.root_exit_signal],
          ["Detected omissions", count(recording.capture.metadata_failures)],
          [
            "Excluded file events",
            count(recording.capture.excluded_file_events),
          ],
          ["Tasks observed", count(recording.capture.tasks_observed)],
          ["Duration limit", `${recording.limits.duration_seconds} seconds`],
          ["Task limit", count(recording.limits.max_tasks)],
          ["Recorded event bytes", count(recording.event_bytes)],
          ["Event SHA-256", recording.event_sha256],
        ]),
      );
      capture.append(
        text(
          "p",
          "The bundle digest establishes file consistency, not source authenticity. Its lifecycle remains visible even when event filters select nothing.",
        ),
        rawDetails("Complete recording manifest", recording),
      );
      root.append(capture);
    }
    const limits = text("div", "", "coverage-card wide");
    limits.append(text("h3", "Limits of interpretation"));
    const list = document.createElement("ul");
    for (const limitation of data.coverage.limitations)
      list.append(text("li", limitation));
    limits.append(
      list,
      rawDetails("Complete capture context", data.coverage.capture_context),
      rawDetails("Complete policy", data.policy),
    );
    root.append(limits);
  }
  function announce(message) {
    $("result-announcement").textContent = message;
  }
  function render() {
    $("filters").hidden = state.tab === "coverage";
    $("active-process").hidden = !state.process || state.tab === "coverage";
    $("active-process-label").textContent = visible(
      state.process
        ? `Process: ${processes.get(state.process)?.id || "unknown"}`
        : "",
    );
    if (state.tab === "findings") return renderFindings();
    if (state.tab === "reads") return renderReads();
    if (state.tab === "timeline") return renderTimeline();
    if (state.tab === "processes") return renderProcesses();
    renderCoverage();
  }
  function switchTab(name) {
    state.tab = name;
    for (const tab of document.querySelectorAll("[data-tab]")) {
      const active = tab.dataset.tab === name;
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
      $(`panel-${tab.dataset.tab}`).hidden = !active;
    }
    render();
  }
  function resetPages() {
    state.bucket = "";
    for (const name of Object.keys(pageSizes)) state.pages[name] = 0;
    state.focus = "";
  }
  for (const tab of document.querySelectorAll("[data-tab]")) {
    tab.addEventListener("click", () => switchTab(tab.dataset.tab));
    tab.addEventListener("keydown", (event) => {
      const tabs = [...document.querySelectorAll("[data-tab]")];
      if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(event.key))
        return;
      event.preventDefault();
      let index = tabs.indexOf(tab);
      if (event.key === "Home") index = 0;
      if (event.key === "End") index = tabs.length - 1;
      if (event.key === "ArrowRight") index = (index + 1) % tabs.length;
      if (event.key === "ArrowLeft")
        index = (index + tabs.length - 1) % tabs.length;
      switchTab(tabs[index].dataset.tab);
      tabs[index].focus();
    });
  }
  $("application-filter").addEventListener("change", (event) => {
    state.app = event.target.value;
    resetPages();
    render();
  });
  let searchTimer;
  $("search-filter").addEventListener("input", (event) => {
    const value = event.target.value.toLowerCase().trim();
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.search = value;
      resetPages();
      render();
    }, 100);
  });
  $("kind-filter").addEventListener("change", (event) => {
    state.kind = event.target.value;
    resetPages();
    render();
  });
  $("reset-filters").addEventListener("click", () => {
    clearTimeout(searchTimer);
    state.app = "";
    state.search = "";
    state.process = "";
    state.kind = "";
    state.bucket = "";
    resetPages();
    $("application-filter").value = "";
    $("search-filter").value = "";
    $("kind-filter").value = "";
    render();
  });
  $("clear-process").addEventListener("click", () => {
    state.process = "";
    resetPages();
    render();
  });
  for (const name of Object.keys(pageSizes))
    for (const [direction, delta] of [
      ["previous", -1],
      ["next", 1],
    ])
      $(`${name}-${direction}`).addEventListener("click", () => {
        state.pages[name] += delta;
        render();
      });
  $("close-event").addEventListener("click", () => $("event-dialog").close());
  $("event-dialog").addEventListener("click", (event) => {
    if (event.target === $("event-dialog")) {
      const rect = event.target.getBoundingClientRect();
      if (
        event.clientX < rect.left ||
        event.clientX > rect.right ||
        event.clientY < rect.top ||
        event.clientY > rect.bottom
      )
        event.target.close();
    }
  });
  switchTab(state.tab);
})();
