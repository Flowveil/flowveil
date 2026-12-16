// Licensed under the Apache License, Version 2.0.
"use strict";
(() => {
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
  const time = (t) =>
    new Date(t).toLocaleTimeString("en-GB", { hour12: false });
  const set = (id, value) => {
    $(id).textContent = visible(value);
  };
  const idle = ["Waiting", "Paused", "Unavailable"].includes(data.state);
  const stale = remaining > 0 && Date.now() - data.at > (idle ? 90000 : 12000);
  const live = remaining > 0 && !stale;
  set("name", data.name);
  set("files", files.length);
  set("net", peers.length);
  set("procs", Object.keys(processes).length);
  set("visits", series.length);
  set("state", stale ? "Last update" : data.state || (live ? "Sampling" : "Completed"));
  set("time", time(data.at));
  document.querySelector(".status").classList.toggle("stopped", !live || idle);
  const partial = data.partial
    ? "Some snapshots may be incomplete. "
    : "";
  const messages = {
    Waiting: "Waiting for a matching program to start. The monitor will follow it and its child processes.",
    Paused: "Sampling is paused. The dashboard shows the last snapshot.",
    Stopped: "Monitoring has stopped. No further activity is being collected.",
    Unavailable: "The latest snapshot failed. The monitor will retry. Any data below is from an earlier snapshot.",
  };
  set(
    "summary",
    (stale && "Updates have stopped. Check the monitor status in your terminal.") ||
      messages[data.state] ||
      partial +
      (files.length
        ? "The last snapshot shows " +
          files.length +
          " open file " +
          (files.length === 1 ? "entry." : "entries.") +
          " An open file alone cannot confirm a read."
        : "No open files were visible after filtering in the last snapshot. Short reads can go unseen."),
  );
  set(
    "note",
    live
      ? "Refresh pauses while inspecting details"
      : "Snapshot from " + new Date(data.at).toLocaleString("en-GB"),
  );
  set(
    "policy-summary",
    data.rules
      ? data.rules + " file exclusion rules were configured for this run."
      : "No file exclusion rules were configured.",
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
        panel.append(text("p", "No matching observations in this view."));
        return;
      }
      const t = text("table", ""),
        head = text("tr", "");
      fields.forEach((s) => head.append(text("th", s)));
      t.append(head);
      panel.append(t);
      let start = 0;
      const more = text("button", "Show more");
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
  const entries = (items) =>
    items.map(([pid, path]) => [processes[pid][0], pid, path]);
  section(
    0,
    "Open files",
    "Each file is counted once per process. Permissions and intent are unknown.",
    ["Program", "PID", "File"],
    entries(files),
  );
  section(
    1,
    "TCP endpoints",
    "One entry per process and peer. A connection cannot establish an upload.",
    ["Program", "PID", "Peer"],
    entries(peers),
  );
  section(
    2,
    "Running processes",
    "The selected program and its visible descendants.",
    ["Program", "PID", "Parent PID"],
    Object.entries(processes).map(([id, [name, parent]]) => [name, id, parent]),
  );
  section(
    3,
    "Newly visible files",
    "Up to 12 recent appearances since the first snapshot.",
    ["Local time", "Program", "File"],
    recent.map(([t, name, path]) => [time(t), name, path]),
  );
  const counts = new Map();
  for (const [program] of Object.values(processes))
    counts.set(program, (counts.get(program) || 0) + 1);
  const groups = [...counts].sort((a, b) => b[1] - a[1]);
  if (groups.length > 5)
    groups.push([
      "Other programs",
      groups.splice(4).reduce((a, v) => a + v[1], 0),
    ]);
  for (const [label, n] of groups) {
    const bar = text("div", "", "bar"),
      line = text("div", ""),
      meter = document.createElement("meter");
    line.append(text("span", label), text("b", n));
    meter.min = 0;
    meter.max = Object.keys(processes).length;
    meter.value = n;
    meter.setAttribute("aria-label", visible(label));
    bar.append(line, meter);
    $("bars").append(bar);
  }
  if (!groups.length)
    $("bars").append(text("p", series.length ? "No matching processes in this snapshot." : "No snapshot available."));
  const metrics = [
    ["processes", "Processes", "#a193ff"],
    ["connections", "TCP endpoints", "#60d8ce"],
    ["files", "Files", "#ffb374"],
  ];
  if (live || (data.state && remaining > 0))
    setInterval(() => {
      if (
        !document.querySelector(
          "dialog[open],details[open],#trend:hover,#trend:focus",
        ) &&
        !window.getSelection().toString()
      )
        location.reload();
    }, 4000);
  if (!series.length) {
    set("readout", "No samples available yet.");
    return;
  }
  const chart = $("trend"),
    first = series[0].at,
    last = series[series.length - 1].at;
  set("interval", time(first) + " – " + time(last));
  let active = new Set(metrics.map((m) => m[0]));
  const param = location.hash.slice(1).split("-");
  if (param[0] === "chart" && metrics.some(([id]) => param.includes(id)))
    active = new Set(
      metrics.filter(([id]) => param.includes(id)).map((m) => m[0]),
    );
  for (const [id, label] of metrics) {
    const button = text("button", label);
    button.setAttribute("aria-pressed", active.has(id));
    button.onclick = () => {
      if (active.has(id)) {
        if (active.size === 1) return;
        active.delete(id);
      } else active.add(id);
      button.setAttribute("aria-pressed", active.has(id));
      draw();
      try {
        history.replaceState(null, "", "#chart-" + [...active].join("-"));
      } catch {}
    };
    $("key").append(button);
  }
  let selected = series.length - 1;
  function draw() {
    chart.replaceChildren();
    const width = chart.clientWidth,
      height = chart.clientHeight,
      left = 28,
      right = width - 9,
      bottom = height - 24,
      top = 10;
    const shown = metrics.filter(([id]) => active.has(id));
    const max =
      4 *
      Math.ceil(
        Math.max(1, ...series.flatMap((s) => shown.map(([id]) => s[id]))) / 4,
      );
    const x = (s) =>
      left + ((right - left) * (s.at - first)) / Math.max(1, last - first);
    const y = (v) => bottom - ((bottom - top) * v) / max;
    const label = (v, px, py, anchor) => {
      svg("text", { x: px, y: py, "text-anchor": anchor }, chart).textContent =
        v;
    };
    for (let i = 0; i <= 4; i++) {
      const v = (i * max) / 4;
      svg(
        "line",
        {
          x1: left,
          x2: right,
          y1: y(v),
          y2: y(v),
          stroke: "#302f3b",
          "stroke-dasharray": "3 4",
        },
        chart,
      );
      label(v, left - 8, y(v) + 4, "end");
    }
    const ticks = Math.min(series.length, width < 420 ? 3 : 5);
    for (let i = 0; i < ticks; i++) {
      const point =
        series[Math.round((i * (series.length - 1)) / Math.max(1, ticks - 1))];
      label(
        time(point.at),
        x(point),
        height - 3,
        i === 0 ? "start" : i === ticks - 1 ? "end" : "middle",
      );
    }
    const defs = svg("defs", {}, chart);
    for (const [id, , color] of shown) {
      const gradient = svg(
        "linearGradient",
        { id: "fill-" + id, x1: "0%", x2: "0%", y1: "0%", y2: "100%" },
        defs,
      );
      svg(
        "stop",
        { offset: "0%", "stop-color": color, "stop-opacity": 0.22 },
        gradient,
      );
      svg(
        "stop",
        { offset: "100%", "stop-color": color, "stop-opacity": 0 },
        gradient,
      );
      let segment = [];
      function flush() {
        if (!segment.length) return;
        const path = segment
          .map((s, i) => (i ? "L" : "M") + x(s) + " " + y(s[id]))
          .join(" ");
        svg(
          "path",
          {
            d:
              path +
              " L" +
              x(segment[segment.length - 1]) +
              " " +
              bottom +
              " L" +
              x(segment[0]) +
              " " +
              bottom +
              " Z",
            fill: "url(#fill-" + id + ")",
          },
          chart,
        );
        svg(
          "path",
          {
            d: path,
            stroke: color,
            "stroke-width": 2.3,
            "stroke-linejoin": "round",
            fill: "none",
          },
          chart,
        );
        if (segment.length === 1)
          svg(
            "circle",
            { cx: x(segment[0]), cy: y(segment[0][id]), r: 3, fill: color },
            chart,
          );
        segment = [];
      }
      for (const s of series) {
        if (segment.length && s.at - segment[segment.length - 1].at > 5000)
          flush();
        segment.push(s);
      }
      flush();
    }
    const guide = svg(
      "line",
      { y1: top, y2: bottom, stroke: "#878495", "stroke-dasharray": "2 4" },
      chart,
    );
    const dots = shown.map(([, , color]) =>
      svg(
        "circle",
        { r: 4, fill: color, stroke: "#17151f", "stroke-width": 1.5 },
        chart,
      ),
    );
    function inspect(i) {
      selected = i;
      const s = series[i];
      guide.setAttribute("x1", x(s));
      guide.setAttribute("x2", x(s));
      shown.forEach(([id], k) => {
        dots[k].setAttribute("cx", x(s));
        dots[k].setAttribute("cy", y(s[id]));
      });
      set(
        "readout",
        [time(s.at), ...shown.map(([id, name]) => name + " " + s[id])].join(
          "  ·  ",
        ),
      );
    }
    chart.onpointermove = (e) => {
      let best = 0;
      const pos = e.clientX - chart.getBoundingClientRect().left;
      for (let i = 1; i < series.length; i++)
        if (Math.abs(x(series[i]) - pos) < Math.abs(x(series[best]) - pos))
          best = i;
      inspect(best);
    };
    chart.onpointerleave = () => inspect(series.length - 1);
    chart.onkeydown = (e) => {
      if (["ArrowLeft", "ArrowRight"].includes(e.key)) {
        e.preventDefault();
        inspect(
          Math.max(
            0,
            Math.min(
              series.length - 1,
              selected + (e.key === "ArrowRight" ? 1 : -1),
            ),
          ),
        );
      }
    };
    inspect(selected);
  }
  new ResizeObserver(draw).observe(chart);
})();
