// Licensed under the Apache License, Version 2.0.
"use strict";
mountViewer(({ zh, tr, previous }) => {
  const locale = zh ? "zh-CN" : "en-GB";
  const $ = (id) => document.getElementById(id);
  const data = JSON.parse($("evidence-data").textContent);
  const { series, processes, files, peers, recent, remaining } = data;
  const visible = (s) =>
    String(s).replace(
      /[\\\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
      (c) =>
        c === "\\" ? "\\\\" : "\\u{" + c.codePointAt(0).toString(16) + "}",
    );
  const text = (tag, s, cls = "") => {
    const el = document.createElement(tag);
    el.className = cls;
    el.textContent = visible(s);
    return el;
  };
  const time = (t) => new Date(t).toLocaleTimeString(locale, { hour12: false });
  const set = (id, value) => {
    $(id).textContent = visible(value);
  };
  const idle = ["Waiting", "Paused", "Unavailable"].includes(data.state);
  const stale = remaining > 0 && Date.now() - data.at > (idle ? 90000 : 12000);
  const live = remaining > 0 && !stale;
  const profiles = data.review?.profiles || [];
  const titles = new Map(Object.entries(data.review?.applications || {}));
  const appName = (agent) => titles.get(agent) || agent;
  const roles = new Map([
    [
      "GitHub Copilot · VS Code",
      "Runs GitHub Copilot agent sessions for VS Code.",
    ],
    [
      "GitHub Copilot · IntelliJ IDEA",
      "Provides GitHub Copilot language services for IntelliJ IDEA.",
    ],
    [
      "GitHub Copilot · JetBrains",
      "Provides GitHub Copilot language services for JetBrains IDEs.",
    ],
    ["Codex · ChatGPT", "Runs Codex tasks from ChatGPT."],
    ["Codex · App Server", "Runs the background service for Codex clients."],
    [
      "Codex CLI · npm",
      "Runs the command-line version of Codex installed via npm.",
    ],
    ["Codex · Desktop", "Runs tasks for the Codex desktop app."],
  ]);
  set(
    "name",
    profiles.length > 1
      ? zh
        ? profiles.length + " 个监控目标"
        : profiles.length + " monitored targets"
      : profiles.length
        ? appName(profiles[0].agent)
        : data.name,
  );
  function targetCoverage(targets) {
    if (!targets?.length) return;
    const matched = targets.filter((t) => t.active).length;
    const warning = (t) =>
      t.issue && !["Waiting for launch", "No longer running"].includes(t.issue);
    const issues = targets.filter(warning);
    const idleCount = targets.filter((t) => !t.active && !warning(t)).length;
    const count = matched + "/" + targets.length;
    const current = live && ["Sampling", "Waiting"].includes(data.state);
    set(
      "name",
      count + (current ? tr(" targets matched") : tr(" targets at last check")),
    );
    const panel = $("target-panel");
    panel.hidden = false;
    if (issues.length) {
      $("name").classList.add("target-warning");
      const first = issues[0];
      const extra = issues.length - 1;
      set(
        "target-note",
        first.name +
          " · " +
          tr(first.issue) +
          (extra
            ? zh
              ? " · 另有 " + extra + " 项提示"
              : " · " + extra + " more"
            : ""),
      );
      $("target-note").classList.add("target-warning");
    } else {
      set(
        "target-note",
        count +
          tr(" targets matched") +
          (idleCount
            ? zh
              ? " · " + idleCount + " 个未运行"
              : " · " + idleCount + " idle"
            : ""),
      );
    }
    for (const item of targets) {
      const row = text("div", "", "line");
      const state = [
        item.active
          ? tr("Matched")
          : warning(item)
            ? tr("Not matched")
            : zh
              ? "未运行"
              : "Idle",
      ];
      if (item.issue) state.push(tr(item.issue));
      if (item.following) state.push(tr("Following current"));
      if (item.version) state.push(item.version);
      row.append(
        text("b", item.name),
        text("span", state.join(" · "), warning(item) ? "target-warning" : ""),
      );
      $("target-rows").append(row);
    }
  }
  targetCoverage(data.targets);
  if (data.daily !== undefined && data.daily !== null) {
    $("daily-link").hidden = false;
    if (!data.daily) {
      $("daily-link").removeAttribute("href");
      set("daily-link", tr("Daily report unavailable"));
    }
  }
  set("files", files.length);
  set("net", peers.length);
  set("procs", Object.keys(processes).length);
  set("visits", series.length);
  set(
    "state",
    tr(stale ? "Last update" : data.state || (live ? "Sampling" : "Completed")),
  );
  set("time", time(data.at));
  document.querySelector(".status").classList.toggle("stopped", !live || idle);
  const partial = data.partial ? tr("Some snapshots may be incomplete. ") : "";
  const messages = {
    Waiting: tr(
      "Waiting for a matching program to start. The monitor will follow it and its child processes.",
    ),
    Paused: tr("Sampling is paused. The dashboard shows the last snapshot."),
    Stopped: tr(
      "Monitoring has stopped. No further activity is being collected.",
    ),
    Unavailable: tr(
      "The latest snapshot failed. The monitor will retry. Any data below is from an earlier snapshot.",
    ),
  };
  set(
    "summary",
    (stale &&
      tr("Updates have stopped. Check the monitor status in your terminal.")) ||
      messages[data.state] ||
      partial +
        (files.length
          ? zh
            ? "最近一次快照有 " +
              files.length +
              " 条打开文件记录。文件处于打开状态并不能证明发生了读取。"
            : "The last snapshot shows " +
              files.length +
              " open file " +
              (files.length === 1 ? "entry." : "entries.") +
              " An open file alone cannot confirm a read."
          : tr(
              "No open files were visible after filtering in the last snapshot. Short reads can go unseen.",
            )),
  );
  set(
    "note",
    live
      ? tr("Refresh pauses while inspecting details")
      : tr("Snapshot from ") + new Date(data.at).toLocaleString(locale),
  );
  set(
    "policy-summary",
    data.rules
      ? zh
        ? "本次监控配置了 " + data.rules + " 条文件排除规则。"
        : data.rules + " file exclusion rules were configured for this run."
      : tr("No file exclusion rules were configured."),
  );
  $("policy").onclick = () => $("rules").showModal();
  const iconPaths = [
    "M2 5h8l3 3h9v12H2zm0 6h20",
    "M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0m0 0h20M12 2c-6 5-6 15 0 20 6-5 6-15 0-20",
    "M2 3h20v18H2ZM7 9l3 3-3 3m6 0h4",
    "M3 11a9 9 0 1 1 1 6M3 5v6h6m3-4v5l4 2",
  ];
  function svg(tag, attrs, parent) {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    parent.append(el);
    return el;
  }
  function section(index, title, description, fields, rows) {
    const item = text("details", ""),
      summary = text("summary", ""),
      icon = text("span", "", "ico"),
      label = text("div", "");
    svg(
      "path",
      { d: iconPaths[index] },
      svg("svg", { viewBox: "0 0 24 24", "aria-hidden": true }, icon),
    );
    label.append(text("b", title), text("p", description));
    summary.append(icon, label, text("span", rows.length, "chip"));
    const panel = text("div", "", "details");
    item.append(summary, panel);
    $("rows").append(item);
    item.addEventListener("toggle", () => {
      if (!item.open || panel.childNodes.length) return;
      if (!rows.length) {
        panel.append(text("p", tr("No matching observations in this view.")));
        return;
      }
      const t = text("table", ""),
        head = text("tr", "");
      fields.forEach((s) => head.append(text("th", s)));
      t.append(head);
      panel.append(t);
      let start = 0;
      const more = text("button", tr("Show more"));
      function render() {
        for (const cells of rows.slice(start, start + 50)) {
          const tr = text("tr", "");
          cells.forEach((s) => tr.append(text("td", s)));
          t.append(tr);
        }
        start += 50;
        more.hidden = start >= rows.length;
      }
      more.onclick = render;
      panel.append(more);
      render();
    });
  }
  const palette = [
    "#a193ff",
    "#60d8ce",
    "#ffb374",
    "#66aaff",
    "#f38eae",
    "#8890aa",
  ];
  const metrics = [
    ["processes", tr("Processes")],
    ["connections", tr("TCP peers")],
    ["files", tr("Files")],
  ];
  const latest = series.at(-1);
  set(
    "interval",
    latest ? time(series[0].at) + " – " + time(latest.at) : tr("No samples"),
  );
  set(
    "sample-at",
    latest
      ? tr("Latest observation · ") + new Date(latest.at).toLocaleString(locale)
      : tr("Waiting for the first sample"),
  );
  metrics.forEach((_, i) =>
    set(
      "change-" + i,
      latest?.appeared
        ? "+" +
            latest.appeared[i] +
            " / −" +
            latest.disappeared[i] +
            tr(" vs prior")
        : tr("No comparison"),
    ),
  );
  let pages;
  const charts = new Map();
  function draw(id, option, click) {
    const node = $(id);
    let chart = charts.get(id);
    if (!option) {
      chart?.dispose();
      charts.delete(id);
      node.classList.add("empty-graph");
      set(id, latest ? tr("No matching observations") : tr("No samples yet"));
      return;
    }
    if (!chart) {
      node.replaceChildren();
      node.classList.remove("empty-graph");
      chart = echarts.init(node, null, { locale: zh ? "ZH" : "EN" });
      charts.set(id, chart);
    }
    chart.setOption(
      {
        animation: false,
        textStyle: { fontFamily: "-apple-system, Arial, sans-serif" },
        ...option,
      },
      true,
    );
    chart.off("click");
    if (click) chart.on("click", (event) => click(event.dataIndex));
    return chart;
  }
  const resize = new ResizeObserver(() =>
    charts.forEach((chart) => {
      if (chart.getDom().clientWidth) chart.resize();
    }),
  );
  for (const id of ["trend", "bars", "types", "ports"]) resize.observe($(id));

  const params = new URLSearchParams(previous.params ?? location.hash.slice(1));
  let minutes = [1, 5].includes(Number(params.get("min")))
    ? Number(params.get("min"))
    : 0;
  const mode = $("mode"),
    rank = $("rank");
  if (["appeared", "disappeared"].includes(params.get("mode")))
    mode.value = params.get("mode");
  if (metrics.some(([key]) => key === params.get("rank")))
    rank.value = params.get("rank");
  const enabled = metrics.map(
    (_, i) => !params.get("hide")?.includes(String(i)),
  );
  if (!enabled.some(Boolean)) enabled.fill(true);
  function chartSettings() {
    const hide = enabled.map((yes, i) => (yes ? "" : i)).join("");
    // Store only public chart controls, never paths or process identities.
    return new URLSearchParams({
      ...(pages ? { page: pages.current() } : {}),
      min: minutes,
      mode: mode.value,
      rank: rank.value,
      hide,
    });
  }
  function persist() {
    try {
      history.replaceState(history.state, "", "#" + chartSettings());
    } catch {}
  }
  metrics.forEach(([, label], i) => {
    const b = text("button", label);
    b.onclick = () => {
      if (enabled[i] && enabled.filter(Boolean).length === 1) return;
      enabled[i] = !enabled[i];
      persist();
      trend();
    };
    $("key").append(b);
  });
  for (const button of $("period").children)
    button.onclick = () => {
      minutes = Number(button.dataset.minutes);
      persist();
      trend();
    };
  mode.onchange = () => {
    persist();
    trend();
  };
  function trend() {
    Array.from($("key").children).forEach((button, i) =>
      button.setAttribute("aria-pressed", String(enabled[i])),
    );
    for (const b of $("period").children)
      b.setAttribute("aria-pressed", String(+b.dataset.minutes === minutes));
    const sample = minutes
      ? series.filter((s) => s.at >= latest.at - minutes * 60000)
      : series;
    const total = mode.value === "total";
    if (!sample.length || (!total && !sample.some((s) => s.appeared))) {
      draw("trend", null);
      set(
        "readout",
        total
          ? tr("Waiting for a snapshot.")
          : tr("Changes require two consecutive complete snapshots."),
      );
      $("trend").onkeydown = null;
      return;
    }
    const value = (s, i) =>
      total ? s[metrics[i][0]] : (s[mode.value]?.[i] ?? null);
    let position = sample.length - 1;
    function inspect(i) {
      if (!sample[i]) return;
      position = i;
      const values = metrics
        .map(([, name], j) =>
          enabled[j] ? name + " " + (value(sample[i], j) ?? "—") : "",
        )
        .filter(Boolean);
      set("readout", [time(sample[i].at), ...values].join("  ·  "));
    }
    const chart = draw("trend", {
      grid: {
        top: 12,
        bottom: 32,
        left: 42,
        right: 34,
        outerBoundsMode: "none",
      },
      tooltip: {
        trigger: "axis",
        renderMode: "richText",
        confine: true,
        backgroundColor: "#20202c",
        borderColor: "#4c466a",
        textStyle: { color: "#efedff", fontSize: 12 },
        axisPointer: { type: "line", lineStyle: { color: "#9e90ff" } },
      },
      xAxis: {
        type: "time",
        min: sample[0].at - (sample.length === 1 ? 1000 : 0),
        max: latest.at + (sample.length === 1 ? 1000 : 0),
        splitNumber: $("trend").clientWidth < 500 ? 3 : 6,
        axisLabel: { color: "#9794aa", formatter: time, hideOverlap: true },
        axisTick: { show: false },
        axisLine: { lineStyle: { color: "#353442" } },
      },
      yAxis: {
        type: "value",
        min: 0,
        minInterval: 1,
        max: ({ max }) => (max < 3 ? 3 : null),
        splitNumber: 4,
        axisLabel: { color: "#a6a4b9" },
        splitLine: { lineStyle: { type: "dashed", color: "#302f3d" } },
      },
      series: metrics.flatMap(([, name], i) => {
        if (!enabled[i]) return [];
        const points = [];
        sample.forEach((s, j) => {
          // Split the line across pauses, failed samples and long sleeps.
          if (total && j > 0 && (!s.appeared || s.at - sample[j - 1].at > 7000))
            points.push([(s.at + sample[j - 1].at) / 2, null]);
          points.push([s.at, value(s, i)]);
        });
        return [
          {
            name,
            type: total ? "line" : "bar",
            symbol: "circle",
            symbolSize: 6,
            showSymbol: sample.length < 25,
            barMaxWidth: 18,
            itemStyle: { color: palette[i] },
            lineStyle: { width: 2.4 },
            areaStyle: {
              color: {
                type: "linear",
                x: 0,
                y: 0,
                x2: 0,
                y2: 1,
                colorStops: [
                  { offset: 0, color: palette[i] + "4a" },
                  { offset: 1, color: palette[i] + "00" },
                ],
              },
            },
            data: points,
          },
        ];
      }),
    });
    inspect(position);
    chart.off("updateAxisPointer");
    chart.on("updateAxisPointer", (event) => {
      const at = event.axesInfo?.[0]?.value;
      if (at !== undefined)
        inspect(
          sample.reduce(
            (best, s, i) =>
              Math.abs(s.at - at) < Math.abs(sample[best].at - at) ? i : best,
            0,
          ),
        );
    });
    $("trend").onkeydown = (e) => {
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
      e.preventDefault();
      inspect(
        e.key === "Home"
          ? 0
          : e.key === "End"
            ? sample.length - 1
            : Math.min(
                sample.length - 1,
                Math.max(0, position + (e.key === "ArrowLeft" ? -1 : 1)),
              ),
      );
      chart.dispatchAction({
        type: "showTip",
        seriesIndex: 0,
        dataIndex: chart
          .getOption()
          .series[0].data.findIndex(([t]) => t === sample[position].at),
      });
    };
  }

  const scope = $("scope");
  const members = Object.entries(processes);
  // Match the collector's nearest selected ancestor. A nested agent owns
  // its own files, even if it shares a product name with its parent.
  const rootsByPid = new Map(),
    appByPid = new Map();
  const apps = profiles.map((profile) => {
    const app = { profile, ids: new Set(), paths: [], sensitive: 0 };
    for (const id of profile.roots) rootsByPid.set(String(id), app);
    return app;
  });
  for (const [pid] of members) {
    if (!apps.length) break;
    let id = pid;
    const visited = new Set();
    while (
      processes[id] &&
      !rootsByPid.has(id) &&
      !appByPid.has(id) &&
      !visited.has(id)
    ) {
      visited.add(id);
      id = String(processes[id][1]);
    }
    const app = rootsByPid.get(id) || appByPid.get(id);
    if (!app) continue;
    visited.add(pid);
    for (const member of visited) {
      appByPid.set(member, app);
      app.ids.add(member);
    }
  }
  const sensitive = new Set(data.review?.activity?.current.map(([i]) => i));
  files.forEach(([pid, path], index) => {
    const app = appByPid.get(String(pid));
    if (!app) return;
    app.paths.push(path);
    if (sensitive.has(index)) app.sensitive++;
  });
  const programs = new Map();
  const owners = new Map();
  for (const [pid, [name]] of members) {
    const agent = rootsByPid.get(pid)?.profile.agent;
    const key = titles.has(agent) ? rootsByPid.get(pid) : name;
    if (!programs.has(key))
      programs.set(key, {
        name: titles.get(agent) || name,
        ids: new Set(),
        files: 0,
        connections: 0,
        processes: 0,
      });
    const group = programs.get(key);
    group.ids.add(pid);
    group.processes++;
    owners.set(pid, group);
  }
  for (const [pid] of files) owners.get(String(pid)).files++;
  for (const [pid] of peers) owners.get(String(pid)).connections++;
  const options = [null];
  function choice(parent, label, ids) {
    const opt = text("option", label);
    opt.value = String(options.length);
    options.push(ids);
    parent.append(opt);
  }
  scope.append(new Option(tr("All programs"), "0"));
  const byName = document.createElement("optgroup"),
    byPid = document.createElement("optgroup");
  byName.label = tr("Programs");
  byPid.label = tr("Process IDs");
  for (const group of programs.values()) {
    group.index = options.length;
    choice(byName, group.name + " (" + group.processes + ")", group.ids);
  }
  for (const [pid, [name]] of members)
    choice(
      byPid,
      (titles.get(rootsByPid.get(pid)?.profile.agent) || name) +
        " · PID " +
        pid,
      new Set([pid]),
    );
  scope.append(byName, byPid);
  // Keep the host visible on the narrow chart axis.
  const shortLabels = new Map([
    ["GitHub Copilot · VS Code", "Copilot · VS Code"],
    ["GitHub Copilot · IntelliJ IDEA", "Copilot · IDEA"],
    ["GitHub Copilot · JetBrains", "Copilot · JetBrains"],
  ]);
  function ranking() {
    const key = rank.value,
      color = palette[metrics.findIndex(([id]) => id === key)];
    const top = [...programs.values()]
      .filter((p) => p[key] > 0)
      .sort((a, b) => b[key] - a[key])
      .slice(0, 7);
    draw(
      "bars",
      top.length && {
        grid: {
          top: 6,
          bottom: 5,
          left: 114,
          right: 35,
          outerBoundsMode: "none",
        },
        xAxis: { type: "value", show: false },
        yAxis: {
          type: "category",
          inverse: true,
          axisTick: { show: false },
          axisLine: { show: false },
          axisLabel: {
            color: "#d6d4e5",
            width: 102,
            overflow: "truncate",
            interval: 0,
          },
          data: top.map((p) => visible(shortLabels.get(p.name) || p.name)),
        },
        series: [
          {
            type: "bar",
            data: top.map((p) => p[key]),
            itemStyle: { color, borderRadius: 4 },
            barMaxWidth: 14,
            showBackground: true,
            backgroundStyle: { color: "#252532", borderRadius: 4 },
            label: { show: true, position: "right", color: "#dedcee" },
          },
        ],
      },
      (i) => {
        scope.value = String(top[i].index);
        updateScope();
        $("breakdown").scrollIntoView();
      },
    );
  }
  rank.onchange = () => {
    persist();
    ranking();
  };

  const fileType = (path) => {
    const file = path.split("/").pop(),
      dot = file.lastIndexOf(".");
    if (dot === 0) return tr("Dotfiles");
    if (dot < 0 || dot === file.length - 1) return tr("No extension");
    const ext = file.slice(dot + 1);
    return /^[a-z0-9_+-]{1,12}$/i.test(ext)
      ? "." + ext.toLowerCase()
      : tr("Other suffixes");
  };
  const port = (peer) =>
    tr("Port ") + (peer.match(/:(\d+)$/)?.[1] || tr("unknown"));
  let frozen = false;
  let selected = null;
  const inScope = ([pid]) =>
    !options[scope.value] || options[scope.value].has(String(pid));
  function distribution(id, listId, items, groupBy, index) {
    const counts = new Map();
    for (const [, item] of items) {
      const label = groupBy(item);
      counts.set(label, (counts.get(label) || 0) + 1);
    }
    const groups = [...counts]
      .sort((a, b) => b[1] - a[1])
      .map(([name, value]) => ({ name, value, labels: new Set([name]) }));
    if (groups.length > 6) {
      const rest = groups.splice(5);
      groups.push({
        name: tr("Other"),
        value: rest.reduce((sum, g) => sum + g.value, 0),
        labels: new Set(rest.map((g) => g.name)),
      });
    }
    const legend = $(listId);
    legend.replaceChildren();
    legend.hidden = !groups.length;
    function pick(i, scroll = true) {
      const group = groups[i];
      selected = {
        index,
        position: i,
        label: group.name,
        matches: ([, value]) => group.labels.has(groupBy(value)),
      };
      evidence();
      $("rows").children[index].open = true;
      if (scroll) $("evidence").scrollIntoView();
    }
    draw(
      id,
      groups.length && {
        color: palette,
        series: [
          {
            type: "pie",
            radius: ["59%", "85%"],
            padAngle: groups.length > 1 ? 2 : 0,
            label: {
              show: true,
              position: "center",
              formatter: ({ dataIndex }) =>
                dataIndex === 0 ? String(items.length) : "",
              fontSize: 24,
              fontWeight: 600,
              color: "#f2f1fc",
            },
            emphasis: { scaleSize: 4 },
            labelLine: { show: false },
            data: groups.map(({ name, value }) => ({ name, value })),
          },
        ],
      },
      pick,
    );
    if (previous.selection?.index === index) {
      pick(previous.selection.position, false);
      previous.selection = null;
    }
    groups.forEach(({ name, value }, i) => {
      const b = text("button", "");
      const mark = text("i", "");
      mark.style.backgroundColor = palette[i];
      b.append(mark, text("span", name), text("b", value));
      b.onclick = () => pick(i);
      b.title = name + " · " + ((100 * value) / items.length).toFixed(1) + "%";
      legend.append(b);
    });
  }
  function evidence() {
    $("rows").replaceChildren();
    const filter = (rows, index) =>
      rows
        .filter(inScope)
        .filter((row) => selected?.index !== index || selected.matches(row));
    const entries = (rows) =>
      rows.map(([pid, path]) => [processes[pid][0], pid, path]);
    $("clear").hidden = !selected;
    if (selected) set("clear", selected.label + "  ×");
    for (const [i, id] of ["type-list", "port-list"].entries())
      for (const b of $(id).children)
        b.setAttribute(
          "aria-pressed",
          String(
            i === selected?.index &&
              b.querySelector("span").textContent === selected.label,
          ),
        );
    section(
      0,
      tr("Open files"),
      tr(
        "Each path is counted once per process. Open files may never be read.",
      ),
      [tr("Program"), "PID", tr("File")],
      entries(filter(files, 0)),
    );
    section(
      1,
      tr("TCP endpoints"),
      tr(
        "One entry per process and peer. A connection cannot establish an upload.",
      ),
      [tr("Program"), "PID", tr("Peer")],
      entries(filter(peers, 1)),
    );
    section(
      2,
      tr("Running processes"),
      tr("Programs visible in the latest snapshot."),
      [tr("Program"), "PID", tr("Parent PID")],
      members
        .filter(inScope)
        .map(([pid, [name, parent]]) => [name, pid, parent]),
    );
    section(
      3,
      tr("Newly visible files"),
      tr(
        "All programs · Up to 12 recent appearances, independent of snapshot filters.",
      ),
      [tr("Local time"), tr("Program"), tr("File")],
      recent.map(([at, name, path]) => [time(at), name, path]),
    );
  }
  function updateScope() {
    selected = null;
    distribution("types", "type-list", files.filter(inScope), fileType, 0);
    distribution("ports", "port-list", peers.filter(inScope), port, 1);
    evidence();
    if (live && !frozen)
      set(
        "note",
        scope.value !== "0"
          ? tr("Refresh paused · Reset to follow live")
          : tr("Refresh pauses while inspecting details"),
      );
  }
  $("clear").onclick = () => {
    const index = selected.index;
    selected = null;
    evidence();
    $("rows").children[index].open = true;
  };
  scope.onchange = updateScope;
  $("reset").onclick = () => {
    scope.value = "0";
    updateScope();
  };
  const chainText = (chain) =>
    chain
      .map(([name, pid]) => (pid ? name + " (" + pid + ")" : name))
      .join(" → ");
  function describeFiles(app) {
    const n = app.paths.length;
    if (app.sensitive)
      return zh
        ? app.sensitive + " 条打开的路径匹配敏感规则"
        : app.sensitive +
            (app.sensitive === 1 ? " open path matches" : " open paths match") +
            " sensitive rules";
    if (!n) return tr("No open files observed");
    const kinds = new Set();
    for (const path of app.paths) {
      if (/\.log$/i.test(path)) kinds.add(tr("logs"));
      else if (/\.lock$/i.test(path)) kinds.add(tr("lock files"));
      else if (
        /\/\.copilot\/session-state\/[^/]+\/inuse\.\d+\.hold$/.test(path)
      )
        kinds.add(tr("session markers"));
      else
        return zh
          ? n + " 条打开文件记录"
          : n + (n === 1 ? " open file entry" : " open file entries");
    }
    const list = new Intl.ListFormat(zh ? "zh-CN" : "en").format([...kinds]);
    return zh ? "仅见" + list : "Only " + list + " observed";
  }
  function showApplications() {
    if (!apps.length) return;
    $("applications").hidden = false;
    const filter = document.createElement("optgroup");
    filter.label = tr("Applications");
    scope.append(filter);
    for (const app of apps) {
      const { profile, ids } = app;
      const title = appName(profile.agent);
      const index = options.length;
      choice(filter, title, ids);
      const row = text("details", ""),
        summary = text("summary", "");
      const peers = profile.counts[2];
      const network = peers
        ? zh
          ? peers + " 条 TCP 对端记录"
          : peers + (peers === 1 ? " TCP peer" : " TCP peers")
        : tr("No TCP peers observed");
      summary.append(
        text("b", title),
        text("span", describeFiles(app), app.sensitive ? "matched" : ""),
        text("span", network, peers ? "connected" : ""),
      );
      const body = text("div", "", "app-info");
      const role = roles.get(titles.get(profile.agent));
      if (role) body.append(text("p", tr(role)));
      body.append(
        text("code", profile.agent + " · PID " + profile.roots.join(", ")),
      );
      if (role)
        body.append(
          text(
            "small",
            tr("Identified by installation path. Signature not checked."),
          ),
        );
      const inspect = text("button", tr("View files and connections"), "quiet");
      inspect.onclick = () => {
        row.open = false;
        pages?.go("activity");
        scope.value = String(index);
        updateScope();
        const sections = $("rows").children;
        sections[0].open = app.paths.length > 0;
        sections[1].open = peers > 0;
        sections[2].open = !app.paths.length && !peers;
        $("evidence").scrollIntoView();
        $("rows")
          .querySelector("details[open] summary")
          .focus({ preventScroll: true });
      };
      body.append(inspect);
      row.append(summary, body);
      $("app-list").append(row);
    }
  }
  function activitySummary(r) {
    showApplications();
    const a = r.activity;
    $("brief").hidden = false;
    const units = {
      "complete sample": "次完整采样",
      "child program": "个子程序",
      "outside path": "条工作区外路径",
      "TCP peer": "个 TCP 对端",
      "sensitive path observation": "条敏感路径记录",
      case: "条记录",
    };
    const count = (n, label) =>
      zh ? n + " " + units[label] : n + " " + label + (n === 1 ? "" : "s");
    const missing =
      a.gaps || data.state === "Unavailable" || r.incomplete || r.unavailable;
    set(
      "coverage",
      a.date +
        (zh ? " · 开始于 " : " · Since ") +
        time(a.since) +
        " · " +
        count(a.samples, "complete sample") +
        (missing ? tr(" · Gaps in coverage") : ""),
    );
    const discoveries = [
      [a.programs, "child program"],
      [a.outside, "outside path"],
      [a.peers, "TCP peer"],
    ]
      .filter(([n]) => n)
      .map(([n, label]) => count(n, label));
    const summary = discoveries.length
      ? zh
        ? "与基线相比，新发现 " +
          new Intl.ListFormat("zh-CN").format(discoveries) +
          "。"
        : "New for the monitored agents — " +
          new Intl.ListFormat("en").format(discoveries) +
          "."
      : tr(
          "No new child programs, outside paths or TCP peers recorded against the baseline.",
        );
    let note = a.matches
      ? zh
        ? "共匹配 " + count(a.matches, "sensitive path observation") + "。"
        : count(a.matches, "sensitive path observation") + "."
      : tr("No sensitive paths matched in complete samples.");
    if (a.linked)
      note += zh
        ? "其中有 " +
          a.linked +
          " 条记录显示，同一进程在随后 30 秒内出现了新的 TCP 对端。"
        : " In " +
          count(a.linked, "case") +
          ", a TCP peer appeared on the same process within 30 seconds.";
    set(
      "daily",
      a.samples
        ? summary + " " + note
        : tr(
            "Waiting for a complete snapshot. Current file matches may be incomplete.",
          ),
    );
    // Lead with a concrete observation. Keep stale, paused and error messages.
    if (
      !stale &&
      data.state === "Sampling" &&
      !r.incomplete &&
      !r.unavailable
    ) {
      const trace = a.traces.find((t) => t.peer) || a.traces[0];
      const latest = r.items.find(
        (i) =>
          i.at >= a.since &&
          !(i.kind === "peer" && loopback(i.resource)) &&
          (i.kind !== "outside" || i.hint || !routineFolder(i.resource)),
      );
      if (trace) {
        const [name, pid] = trace.chain[trace.chain.length - 1];
        const follow = trace.peer
          ? zh
            ? ((trace.peer[0] - trace.at) / 1000).toFixed(1) +
              " 秒后出现了新的 TCP 对端。仅凭这一点无法确认发生了传输。"
            : " A TCP peer appeared " +
              ((trace.peer[0] - trace.at) / 1000).toFixed(1) +
              " seconds later. This does not confirm a transfer."
          : tr(
              " Inspect Sensitive paths to see why it matched. An open file alone cannot confirm a read.",
            );
        set(
          "summary",
          time(trace.at) +
            " · " +
            name +
            " (PID " +
            pid +
            tr(") had a file open that matched a sensitive path rule.") +
            follow,
        );
      } else if (latest) {
        const what = {
          peer: tr(" had a newly observed TCP peer."),
          outside: tr(" had a newly observed file open outside the workspace."),
          program: tr(" appeared as a new child program."),
        };
        set(
          "summary",
          time(latest.at) +
            " · " +
            appName(latest.agent) +
            " · " +
            latest.program +
            " (PID " +
            latest.pid +
            ")" +
            what[latest.kind] +
            tr(" See Activity review for the process chain."),
        );
      }
    }
    const caps =
      a.matches > a.traces.length
        ? zh
          ? "仅保留最近 " + a.traces.length + " 条记录。"
          : " Only the latest " +
            a.traces.length +
            " observations are retained."
        : "";
    const roots = new Set(r.profiles.flatMap((p) => p.roots));
    function currentChain(pid) {
      const chain = [];
      while (processes[pid]) {
        if (chain.length === 12) {
          chain.push(["…", 0]);
          break;
        }
        const [program, parent] = processes[pid];
        chain.push([program, pid]);
        if (roots.has(pid)) break;
        pid = parent;
      }
      return chain.reverse();
    }
    const panels = {
      sensitive: [
        a.matches,
        tr("Sensitive path observations"),
        tr(
          "Matched by path only. A file may already have been open at startup or after a sampling gap. No file contents were inspected.",
        ) + caps,
      ],
      linked: [
        a.linked,
        tr("Open file followed by a TCP peer"),
        tr(
          "A later sample showed a newly visible peer on the same process within 30 seconds. Check whether both belong to the task. Timing cannot establish a read, a transfer or its direction.",
        ) + caps,
      ],
      current: [
        a.current.length,
        tr("Sensitive paths open now"),
        tr(
          "One entry per process and matching path in the latest snapshot. Names can suggest sensitive data but cannot confirm it.",
        ),
      ],
      processes: [
        Object.keys(processes).length,
        tr("Process chains"),
        tr(
          "Latest snapshot · Parent to child, with process IDs. Each row ends at one observed process. Shared processes may serve other tasks.",
        ),
      ],
    };
    const buttons = Array.from($("chain-tabs").children);
    let active = null;
    function show(tab) {
      active = active === tab ? null : tab;
      for (const b of buttons)
        b.setAttribute("aria-expanded", b.value === active);
      $("trace-panel").hidden = !active;
      set(
        "trace-status",
        active
          ? tr("Refresh paused while inspecting")
          : a.linked
            ? tr("Review timing · No transfer confirmed")
            : tr("Path rules · Local analysis"),
      );
      if (!active) return;
      const [, title, help] = panels[active];
      set("trace-title", title);
      set("trace-help", help);
      const list = $("trace-list");
      list.replaceChildren();
      const entries =
        active === "processes"
          ? Object.keys(processes).map(Number)
          : active === "current"
            ? a.current
            : active === "linked"
              ? a.traces.filter((t) => t.peer)
              : a.traces;
      let offset = 0;
      function appendRows() {
        for (const entry of entries.slice(offset, offset + 8)) {
          const row = text("div", "", "trace");
          if (active === "processes") {
            row.append(text("code", chainText(currentChain(entry))));
          } else if (active === "current") {
            const [index, hint] = entry,
              [pid, path] = files[index];
            row.append(
              text("b", tr(hint)),
              text("small", chainText(currentChain(pid))),
              text("code", path),
            );
          } else {
            row.append(
              text("b", tr(entry.hint)),
              text("small", chainText(entry.chain)),
              text("code", time(entry.at) + tr("   Open file · ") + entry.path),
            );
            if (entry.peer) {
              const [at, peer] = entry.peer;
              row.append(
                text(
                  "code",
                  time(at) +
                    tr("   TCP peer · ") +
                    peer +
                    "   (+" +
                    ((at - entry.at) / 1000).toFixed(1) +
                    tr(" s)"),
                  "follow-up",
                ),
              );
            }
          }
          list.append(row);
        }
        offset += 8;
        $("trace-more").hidden = offset >= entries.length;
      }
      if (!entries.length)
        list.append(
          text(
            "p",
            tr("No matching observations in this view."),
            "empty-review",
          ),
        );
      $("trace-more").onclick = appendRows;
      appendRows();
    }
    for (const b of buttons) {
      b.firstElementChild.textContent = panels[b.value][0];
      b.onclick = () => show(b.value);
    }
    $("close-traces").onclick = () => show(null);
    show(previous.trace || null);
  }
  function monitorHealth(h) {
    if (!h) return;
    $("health").hidden = false;
    const duration = (ms) =>
      ms >= 3600000
        ? Math.floor(ms / 3600000) +
          (zh ? " 小时 " : "h ") +
          Math.floor((ms % 3600000) / 60000) +
          (zh ? " 分" : "m")
        : zh
          ? ms >= 60000
            ? Math.floor(ms / 60000) +
              " 分 " +
              Math.floor((ms % 60000) / 1000) +
              " 秒"
            : (ms / 1000).toFixed(1) + " 秒"
          : ms >= 60000
            ? Math.floor(ms / 60000) +
              "m " +
              Math.floor((ms % 60000) / 1000) +
              "s"
            : (ms / 1000).toFixed(1) + "s";
    const missing =
      h.gap_ms + (h.open ? Math.max(0, data.at - h.open.from) : 0);
    const span = h.continuous_ms + missing;
    const rate = span
      ? ((100 * h.continuous_ms) / span).toFixed(1) +
        (zh ? "% 采样连续率" : "% continuity")
      : tr("Collecting");
    const sleep = Math.min(
      missing,
      (h.sleep_ms || 0) + (h.open?.sleep_ms || 0),
    );
    const awake = span - sleep;
    const awakeRate = awake
      ? ((100 * h.continuous_ms) / awake).toFixed(1) +
        (zh ? "% 清醒期间采样连续率" : "% continuity while awake")
      : tr("Collecting");
    const adjusted = h.sleep_ms !== undefined;
    set(
      "continuity",
      adjusted
        ? [
            awakeRate,
            tr("System sleep") + " " + duration(sleep),
            zh ? h.failed + " 次采样失败" : h.failed + " failed samples",
          ].join(" · ")
        : rate + " · " + duration(missing) + tr(" unverified"),
    );
    set(
      "time-budget",
      [
        rate + (zh ? "（全时段）" : " overall"),
        zh ? h.gaps + " 次中断" : h.gaps + (h.gaps === 1 ? " gap" : " gaps"),
        duration(missing - sleep) +
          (adjusted ? tr(" unverified while awake") : tr(" unverified")),
      ].join(" · "),
    );
    set(
      "health-stats",
      tr("This run · ") +
        h.complete +
        tr(" complete · ") +
        h.partial +
        tr(" partial · ") +
        h.failed +
        tr(" failed · Last complete ") +
        (h.last_complete
          ? new Date(h.last_complete).toLocaleString(locale)
          : "—"),
    );
    const list = $("interruptions");
    if (h.gaps)
      list.append(
        text("p", tr("Latest interruptions · First observed reason")),
      );
    for (const g of [...(h.open ? [h.open] : []), ...h.recent]) {
      const row = text("div", "", "line");
      row.append(
        text(
          "small",
          new Date(g.from).toLocaleString(locale) +
            " → " +
            (h.open === g ? tr("ongoing") : time(g.to)),
        ),
        text(
          "span",
          tr(g.reason) +
            (g.sleep_ms ? " · " + duration(g.sleep_ms) + tr(" asleep") : ""),
        ),
        text(
          "b",
          duration(Math.max(0, (h.open === g ? data.at : g.to) - g.from)),
        ),
      );
      list.append(row);
    }
  }
  monitorHealth(data.health);
  const controls = data.controls;
  let updating = false;
  const canChange =
    controls && live && window === window.top && location.protocol === "file:";
  async function submitControl(button, action, refresh) {
    if (updating) return;
    updating = true;
    button.disabled = true;
    try {
      const response = await fetch(
        "http://127.0.0.1:" + controls.port + "/rule",
        {
          method: "POST",
          credentials: "omit",
          referrerPolicy: "no-referrer",
          redirect: "error",
          body: controls.nonce + " " + action,
          signal: AbortSignal.timeout(5000),
        },
      );
      if (response.status !== 204) throw new Error();
      refresh();
    } catch {
      button.textContent = tr("Not confirmed · Reload to check");
    } finally {
      updating = false;
    }
  }
  function trustButton(id, refresh) {
    if (!id || !canChange) return null;
    const revoke = Object.hasOwn(controls.rules, id);
    const button = text(
      "button",
      revoke ? tr("Undo trust") : tr("Trust exact file"),
      "quiet trust",
    );
    button.title = revoke
      ? tr("Resume future collection")
      : tr("Exclude only this executable and exact path from future samples");
    button.onclick = () =>
      submitControl(button, (revoke ? "undo " : "trust ") + id, () => {
        if (revoke) delete controls.rules[id];
        else controls.rules[id] = Date.now();
        refresh();
      });
    return button;
  }
  // Sensitive observations never enter routine groups.
  function routineFolder(path) {
    if (/^\/(?:private\/)?(?:tmp|var\/(?:tmp|folders))\//.test(path))
      return tr("Temporary files");
    if (/^\/(?:Users\/[^/]+\/)?Library\/Caches\//.test(path))
      return tr("Cache files");
    return null;
  }
  const loopback = (peer) => /^(?:127(?:\.\d{1,3}){3}|\[::1\]):\d+$/.test(peer);
  function reviewGroups(r) {
    const bursts = new Map(),
      folders = new Map();
    const rows = new Map();
    const traces = r.activity?.traces || [];
    const key = (at, pid, file) => JSON.stringify([at, pid, file]);
    const sensitive = new Set(traces.map((t) => key(t.at, t.pid, t.path)));
    for (const t of traces) {
      const local = t.peer && loopback(t.peer[1]);
      const escalated = t.peer && !local;
      const id = "trace-" + key(t.at, t.pid, t.path);
      // Never use a raw path as a stored review mark.
      const event =
        "trace-" +
        t.at +
        "-" +
        t.pid +
        "-" +
        (t.serial ?? traces.indexOf(t)) +
        "-" +
        (escalated ? 1 : 0);
      rows.set(id, {
        level: escalated ? 0 : 1,
        title: tr(t.hint),
        help: t.peer
          ? tr(
              "A TCP peer appeared on the same process within 30 seconds. Check both observations. Timing alone cannot confirm a transfer.",
            )
          : tr(
              "Check whether the task needs this file. A name match cannot confirm a read.",
            ),
        entries: [
          {
            id: event,
            chain: t.chain,
            at: t.at,
            resource: t.path,
            peer: t.peer,
          },
        ],
      });
    }
    for (const i of r.items) {
      const file = i.kind === "outside";
      if (file && sensitive.has(key(i.at, i.pid, i.resource))) continue;
      const local = i.kind === "peer" && loopback(i.resource);
      if (local) {
        // Fixed five-second windows, not a sliding chain. Ports and PIDs can
        // vary, but never combine separate apps, programs or loopback hosts.
        const key = JSON.stringify([
          i.agent,
          i.program,
          i.resource.slice(0, i.resource.lastIndexOf(":")),
        ]);
        let group = bursts.get(key);
        if (
          !group ||
          group.entries[0].at - i.at > 5000 ||
          group.entries[0].at < i.at
        ) {
          group = {
            level: 2,
            local: true,
            title: tr("New local TCP peers"),
            help: tr(
              "These endpoints are on this device. This group does not show an external destination.",
            ),
            entries: [],
          };
          bursts.set(key, group);
          rows.set(i.id, group);
        }
        group.entries.push(i);
        continue;
      }
      const folder = file && !i.hint && routineFolder(i.resource);
      const level = i.hint ? 1 : folder ? 3 : 2;
      let k = i.id;
      if (folder) {
        // Only siblings in the same directory and a fixed five-minute window.
        const family = observationFamily(
          i,
          !data.remaining && r.replay?.generation === undefined,
        );
        const key = JSON.stringify([
          i.agent,
          i.program,
          family || [i.at, i.pid],
          i.resource.slice(0, i.resource.lastIndexOf("/")),
        ]);
        let group = folders.get(key);
        if (!group || group.at < i.at || group.at - i.at > 300000) {
          group = { at: i.at, id: i.id };
          folders.set(key, group);
        }
        k = group.id;
      }
      const labels = {
        outside: [
          tr("Outside workspace"),
          tr("Check whether this task needs a file in another directory."),
        ],
        peer: [
          tr("New TCP peer"),
          tr(
            "Check whether this service is expected. An address can change for a familiar service.",
          ),
        ],
        program: [
          tr("New child program"),
          tr("Check whether the task needs this executable."),
        ],
      };
      if (!rows.has(k))
        rows.set(k, {
          level,
          routine: !!folder,
          title: tr(i.hint) || folder || labels[i.kind][0],
          help: folder
            ? tr(
                "Grouped by program, parent chain and directory for up to five minutes. Check each path before trusting it.",
              )
            : labels[i.kind][1],
          entries: [],
        });
      rows.get(k).entries.push(i);
    }
    return [...rows.values()].sort(
      (a, b) => a.level - b.level || b.entries[0].at - a.entries[0].at,
    );
  }
  let reviewState = previous.review;
  function reviewActivity(r) {
    if (r.activity) activitySummary(r);
    $("review").hidden = $("review-link").hidden = false;
    const storageKey = "flowveil-review-" + r.started;
    let saved = {};
    try {
      saved = JSON.parse(sessionStorage.getItem(storageKey)) || {};
    } catch {
      /* Local file storage may be disabled. */
    }
    if (reviewState) saved = reviewState;
    const groups = reviewGroups(r);
    const done = new Set(
      groups
        .flatMap((g) => g.entries)
        .filter((i) => Array.isArray(saved.done) && saved.done.includes(i.id))
        .map((i) => i.id),
    );
    const levels = [
      tr("High priority"),
      tr("Needs attention"),
      tr("Unusual"),
      tr("Routine"),
    ];
    let tab = ["reviewed", "routine", "outside"].includes(saved.tab)
      ? saved.tab
      : "pending";
    let filter =
      [0, 1, 2].includes(saved.filter) && tab === "pending"
        ? saved.filter
        : null;
    let period = saved.period === "month" ? "month" : "week";
    let limit =
      Number.isSafeInteger(saved.limit) && saved.limit > 0 ? saved.limit : 4;
    function selectTab(next, level = null) {
      tab = next;
      filter = level;
      limit = 4;
      render();
    }
    function renderRules() {
      const box = $("trusted");
      box.replaceChildren();
      if (!controls) return;
      box.append(
        text(
          "b",
          tr("Exact file rules · ") + Object.keys(controls.rules).length,
        ),
        text(
          "p",
          tr(
            "Rules match one executable path and one file path. Rule fingerprints are stored locally. Sensitive matches are ineligible.",
          ),
        ),
      );
      for (const [id, at] of Object.entries(controls.rules)) {
        const row = text("div", "", "line");
        row.append(
          text(
            "small",
            id.slice(0, 10) + " · " + new Date(at).toLocaleString(locale),
          ),
        );
        const undo = trustButton(id, render);
        if (undo) row.append(undo);
        box.append(row);
      }
    }
    function fileRow(entry) {
      const line = text("div", "", "rule-row");
      line.append(text("code", entry.resource));
      const action = trustButton(entry.rule, render);
      if (action) {
        action.title += " · " + entry.rule.slice(0, 10);
        line.append(action);
      }
      if (entry.peer)
        line.append(
          text(
            "code",
            time(entry.peer[0]) + tr(" · TCP peer ") + entry.peer[1],
            "follow-up",
          ),
        );
      return line;
    }
    function finding(group) {
      const items = group.entries,
        first = items[0],
        row = text("div", "", "finding"),
        info = text("div", ""),
        title = text("div", "", "line");
      title.append(
        text(
          "b",
          levels[group.level] +
            " · " +
            (group.local && items.length === 1
              ? tr("New local TCP peer")
              : group.title) +
            (items.length > 1 ? " × " + items.length : ""),
          "priority-" + group.level,
        ),
        text(
          "time",
          (group.local || group.routine) && items.at(-1).at !== first.at
            ? new Date(items.at(-1).at).toLocaleString(locale) +
                " – " +
                time(first.at)
            : new Date(first.at).toLocaleString(locale),
        ),
      );
      if (items.length === 1) prompts?.observation(info, first);
      info.append(
        title,
        text(
          "small",
          (first.agent ? appName(first.agent) + " · " : "") +
            ((group.local || group.routine) && items.length > 1
              ? first.program
              : chainText(first.chain)),
        ),
      );
      if (items.length > 1) {
        const detail = text("details", "", "bundle");
        detail.append(
          text(
            "summary",
            zh
              ? "查看 " +
                  items.length +
                  (group.local ? " 条本机连接记录" : " 条路径")
              : "Inspect " +
                  items.length +
                  (group.local ? " local endpoints" : " paths"),
          ),
        );
        for (const item of items) {
          if (group.local || group.routine)
            detail.append(
              text("small", time(item.at) + " · " + chainText(item.chain)),
            );
          prompts?.observation(detail, item);
          detail.append(fileRow(item));
        }
        info.append(detail);
      } else info.append(fileRow(first));
      info.append(text("p", group.help));
      row.append(info);
      const action = text(
        "button",
        tab === "reviewed" ? tr("Undo") : tr("Mark reviewed"),
        "quiet",
      );
      action.onclick = () => {
        for (const item of items) {
          if (tab === "reviewed") done.delete(item.id);
          else done.add(item.id);
        }
        render();
      };
      row.append(action);
      return row;
    }
    function owner(pid) {
      const app = appByPid.get(String(pid));
      return app ? appName(app.profile.agent) + " → " : "";
    }
    function render() {
      renderRules();
      const outside = tab === "outside";
      const buckets = { pending: [], reviewed: [], routine: [] };
      const totals = [0, 0, 0, 0];
      for (const group of groups) {
        const reviewed = group.entries.filter((i) => done.has(i.id));
        const open = group.entries.filter((i) => !done.has(i.id));
        if (reviewed.length)
          buckets.reviewed.push({ ...group, entries: reviewed });
        if (open.length) {
          totals[group.level]++;
          buckets[group.level === 3 ? "routine" : "pending"].push({
            ...group,
            entries: open,
          });
        }
      }
      const cards = $("priorities");
      cards.replaceChildren();
      levels.forEach((label, index) => {
        const b = text("button", "", "priority-" + index);
        b.append(text("span", label), text("b", totals[index]));
        b.setAttribute(
          "aria-pressed",
          index === 3
            ? tab === "routine"
            : tab === "pending" && filter === index,
        );
        b.onclick = () => {
          if (index === 3) selectTab("routine");
          else selectTab("pending", filter === index ? null : index);
          $("review").scrollIntoView({ block: "nearest" });
        };
        cards.append(b);
      });
      for (const button of $("inbox").children) {
        button.setAttribute("aria-pressed", button.value === tab);
        button.firstElementChild.textContent =
          button.value === "outside"
            ? r.workspaces.length
              ? r.outside.length
              : "—"
            : buckets[button.value].length;
      }
      set(
        "discovered",
        zh
          ? "本次新发现 " +
              r.total +
              " 条" +
              (r.total > r.items.length
                ? " · 显示最近 " + r.items.length + " 条"
                : "")
          : (r.total > r.items.length
              ? "Latest " + r.items.length + " of "
              : "") +
              r.total +
              " discoveries this run",
      );
      set(
        "review-help",
        outside
          ? r.workspaces.length
            ? tr("Latest snapshot · One entry per process and open path.")
            : tr("Start with --workspace to check project boundaries.")
          : tab === "routine"
            ? zh
              ? "临时与缓存路径按程序、父进程链和目录合并。" +
                buckets.routine.reduce((n, g) => n + g.entries.length, 0) +
                " 条未审查记录合并为 " +
                buckets.routine.length +
                " 组，展开可查看原始记录。"
              : "Temporary and cache paths grouped by program, parent chain and directory. " +
                buckets.routine.reduce((n, g) => n + g.entries.length, 0) +
                " unreviewed entries in " +
                buckets.routine.length +
                " groups. Expand to inspect the originals."
            : tab === "reviewed"
              ? tr(
                  "Reviewed in this tab. Undo returns a group to its previous priority.",
                )
              : filter !== null
                ? levels[filter] +
                  tr(" only · Select Needs review to see all priorities.")
                : tr(
                    "Prioritized groups from recent discoveries and sensitive path observations. Routine groups are separate.",
                  ),
      );
      const list = $("findings");
      list.replaceChildren();
      const items = outside
        ? r.outside
        : buckets[tab].filter((g) => filter === null || g.level === filter);
      const size = items.length;
      for (const item of items.slice(0, limit)) {
        if (outside) {
          const [pid, path] = files[item];
          const row = text("div", "", "finding"),
            info = text("div", "");
          info.append(
            text("small", owner(pid) + processes[pid][0] + " · PID " + pid),
            fileRow({ resource: path, rule: r.candidates?.[item] }),
          );
          row.append(info);
          list.append(row);
        } else list.append(finding(item));
      }
      if (!size && (!outside || r.workspaces.length))
        list.append(
          text(
            "div",
            outside
              ? tr("No outside files in this snapshot.")
              : tab === "reviewed"
                ? tr("No items reviewed in this tab.")
                : tab === "routine"
                  ? tr("No unreviewed routine groups.")
                  : filter !== null
                    ? tr("No unreviewed items at this priority.")
                    : tr("No new observations awaiting review."),
            "empty-review",
          ),
        );
      if (!size && tab === "pending" && r.outside.length) {
        const inspect = text(
          "button",
          tr("Inspect open files outside the workspace →"),
          "quiet",
        );
        inspect.onclick = () =>
          $("inbox").querySelector('[value="outside"]').click();
        list.append(inspect);
      }
      $("more").hidden = size <= limit;
      let note = outside
        ? tr("An open file does not confirm a read.")
        : tr(
            "Review marks stay in this tab. They do not change the allowlist.",
          );
      reviewState = { done: [...done], tab, filter, period, limit };
      try {
        sessionStorage.setItem(storageKey, JSON.stringify(reviewState));
      } catch {
        note = tr("Tab storage unavailable. Review marks reset on reload.");
      }
      set(
        "review-note",
        note +
          (controls
            ? tr(
                " Trust excludes this exact file for this executable from future samples. Undo in Allowlist.",
              )
            : ""),
      );
      for (const b of $("range").children)
        b.setAttribute("aria-pressed", b.value === period);
      const panel = $("profiles");
      panel.replaceChildren();
      set(
        "baseline-help",
        tr("Latest snapshot / active-minute average · ") +
          (r.persistent ? tr("Saved locally") : tr("This run only")),
      );
      const warning = r.incomplete
        ? tr("Incomplete snapshot. Learning skipped.")
        : r.unavailable
          ? tr("Baseline unavailable. New observations could not be checked.")
          : "";
      if (warning) {
        panel.append(text("div", warning, "empty-review"));
        if (!outside)
          set("review-help", warning + tr(" Showing previous discoveries."));
      } else if (!r.profiles.length)
        panel.append(
          text(
            "div",
            tr("Waiting for a complete agent snapshot."),
            "empty-review",
          ),
        );
      for (const profile of r.profiles) {
        const w = profile[period],
          header = text("div", "", "line"),
          stats = text("div", "", "stats");
        header.append(
          text(
            "b",
            appName(profile.agent) +
              (profile.roots.length === 1
                ? " · PID " + profile.roots[0]
                : " · " + profile.roots.length + tr(" instances")),
          ),
          text(
            "small",
            zh
              ? "覆盖 " +
                  w.days +
                  " / " +
                  (period === "week" ? 7 : 30) +
                  " 天 · " +
                  w.samples +
                  " 分钟"
              : w.days +
                  " of " +
                  (period === "week" ? 7 : 30) +
                  " days · " +
                  w.samples +
                  " min",
          ),
        );
        [tr("Processes"), tr("Open files"), tr("TCP peers")].forEach(
          (label, i) => {
            const cell = text("div", "");
            cell.append(
              text("p", label),
              text("b", profile.counts[i]),
              text("small", " / " + w.mean[i].toFixed(1)),
            );
            stats.append(cell);
          },
        );
        panel.append(header, stats);
      }
      set(
        "boundary",
        r.workspaces.length
          ? tr("Workspace · ") + r.workspaces.join(" · ")
          : tr("Workspace boundary off"),
      );
    }
    for (const b of $("inbox").children)
      b.onclick = () => {
        selectTab(b.value);
      };
    for (const b of $("range").children)
      b.onclick = () => {
        period = b.value;
        render();
      };
    $("more").onclick = () => {
      limit += 10;
      render();
    };
    render();
  }
  const prompts = promptLookup(
    data.review,
    zh,
    text,
    time,
    (id) => {
      pages?.go("prompts");
      sessions.openPrompt(id);
    },
    series,
  );
  if (data.review) reviewActivity(data.review);
  const learn = mountLearning({
    data,
    zh,
    $,
    text,
    submit: canChange ? submitControl : null,
  });
  const repetition = mountRepetition({
    learn,
    data,
    zh,
    $,
    text,
    time,
    chainText,
    previous: previous.repetition,
  });
  const audit =
    data.review &&
    mountAudit({
      data,
      zh,
      $,
      text,
      time,
      chainText,
      appByPid,
      appName,
      loopback,
      previous: previous.audit,
    });
  const replay =
    data.review &&
    mountReplay({
      prompts,
      review: data.review,
      zh,
      tr,
      $,
      text,
      set,
      visible,
      time,
      appName,
      chainText,
      loopback,
      routineFolder,
      previous: previous.replay,
      live,
    });
  if (data.review?.task) drawTaskScope(data.review.task, {zh, tr, live, state:data.state});
  const sessions = mountSessions({
    data,
    zh,
    $,
    text,
    visible,
    time,
    chainText,
    loopback,
    learn,
    previous: previous.sessions,
    openAlert: (id) => {
      pages?.go("alerts");
      alerts?.open(id);
    },
    openActivity: (group) => {
      pages?.go("activity");
      replay.inspect(group);
    },
  });
  const openSession = (key) => {
    pages?.go("sessions");
    sessions.open(key);
  };
  const tasks = mountTasks({
    openSession,
    openActivity: () => pages?.go("activity"),
    data,
    zh,
    tr,
    $,
    text,
    time,
    visible,
    chainText,
    routineFolder,
    loopback,
    replay,
    previous: previous.tasks,
  });
  scope.value = previous.scope || "0";
  trend();
  ranking();
  updateScope();
  $("refresh").hidden = remaining === 0;
  $("refresh").onclick = () => {
    if (frozen) {
      location.reload();
      return;
    }
    frozen = true;
    set("refresh", tr("Resume live"));
    set("screen-freeze", tr("Resume live"));
    set("note", tr("View frozen · Collection continues independently"));
  };
  if (previous.frozen) $("refresh").onclick();
  if (previous.expanded) {
    const details = document.querySelectorAll("details");
    for (const i of previous.expanded) if (details[i]) details[i].open = true;
  }
  const resources =
    data.review &&
    mountResources({
      data,
      zh,
      $,
      text,
      visible,
      time,
      draw,
      previous: previous.resources,
      resize,
    });
  pages = mountNavigation({
    data,
    zh,
    $,
    text,
    set,
    charts,
    resources,
    chartSettings,
    previous: previous.page,
    live,
  });
  const alerts = mountAlerts({
    time,
    tr,
    prompts,
    learn,
    sessions,
    openSession,
    data,
    zh,
    $,
    text,
    chainText,
    previous: previous.alerts,
    submit: canChange ? submitControl : null,
    live,
  });
  const shown = (id) => $(id).getClientRects().length > 0;
  let timer;
  if (live || (data.state && remaining > 0))
    timer = setInterval(() => {
      if (
        !frozen &&
        !updating &&
        !shown("trace-panel") &&
        !shown("replay-body") &&
        !(shown("tasks") && tasks?.busy()) &&
        !(shown("sessions") && sessions?.busy()) &&
        !(shown("scope") && (selected || scope.value !== "0")) &&
        !Array.from(
          document.querySelectorAll(
            "dialog[open],details[open],.chart:hover,#trend:focus,select:focus",
          ),
        ).some((el) => el.getClientRects().length) &&
        !window.getSelection().toString()
      )
        location.reload();
    }, 4000);
  return () => {
    clearInterval(timer);
    resize.disconnect();
    charts.forEach((chart) => chart.dispose());
    return {
      params: chartSettings(),
      page: pages?.dispose(),
      resources: resources?.state?.(),
      scope: scope.value,
      selection: selected,
      frozen,
      review: reviewState,
      alerts: alerts?.save(),
      replay: replay?.dispose(),
      audit: audit?.(),
      repetition: repetition?.(),
      tasks: tasks?.save(),
      sessions: sessions?.save(),
      trace: $("chain-tabs").querySelector('[aria-expanded="true"]')?.value,
      expanded: Array.from(document.querySelectorAll("details")).flatMap(
        (el, i) => (el.open ? [i] : []),
      ),
    };
  };
});
