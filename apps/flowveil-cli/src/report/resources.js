// Licensed under the Apache License, Version 2.0.
"use strict";

function mountResources({
  data,
  zh,
  $,
  text,
  visible,
  time,
  draw,
  previous,
  resize,
}) {
  const usage = data.review?.usage;
  const lang = (en, cn) => (zh ? cn : en);
  const root = $("resources");
  if (!usage?.points?.length) {
    root.append(
      text(
        "p",
        lang(
          "Resource counters are unavailable for this snapshot.",
          "当前快照没有资源采样数据。",
        ),
      ),
    );
    return {};
  }
  const { points, names } = usage;
  const latest = points.at(-1);
  const bytes = (n, rate) => {
    const i = Math.max(
      0,
      Math.min(4, Math.floor(Math.log2(Math.max(n, 1)) / 10)),
    );
    return (
      (n / 1024 ** i).toFixed(i ? 1 : 0) +
      " " +
      ["B", "KiB", "MiB", "GiB", "TiB"][i] +
      (rate ? "/s" : "")
    );
  };
  const format = (k, n) =>
    n == null
      ? "—"
      : k === "cpu"
        ? (n > 0 && n < 0.05 ? "<0.1" : n.toFixed(1)) + "%"
        : bytes(n, k !== "rss");
  const fields = [
    ["cpu", "CPU", "#b2a2ff"],
    ["rss", lang("Resident memory", "常驻内存"), "#74ddc5"],
    ["read", lang("Disk read", "磁盘读取"), "#80bbff"],
    ["written", lang("Disk write", "磁盘写入"), "#ffb87a"],
  ];
  function aggregate(point, id) {
    const rows = id
      ? [point.apps[id]].filter(Boolean)
      : Object.values(point.apps);
    const sum = (k) => rows.reduce((n, row) => n + row[k], 0);
    const measured = sum("measured"),
      paired = sum("paired");
    const values = { processes: sum("processes"), measured, paired };
    for (const [k] of fields)
      values[k] = (k === "rss" ? measured : paired) ? sum(k) : null;
    return values;
  }
  const total = aggregate(latest);
  const toolbar = text("div", "", "line");
  const select = text("select", "");
  select.id = "resource-app";
  select.setAttribute(
    "aria-label",
    lang("Resource usage by application", "按应用查看资源用量"),
  );
  select.append(new Option(lang("All applications", "全部应用"), ""));
  for (const [id, name] of Object.entries(names))
    select.append(new Option(visible(name), id));
  // Keep only a numeric ordinal and a metric in the tab through live reloads.
  const key = "flowveil-usage-" + data.review.started;
  let saved = previous;
  try {
    saved ??= JSON.parse(sessionStorage.getItem(key));
  } catch {}
  if (Object.hasOwn(names, saved?.id)) select.value = saved.id;
  let field = fields.find((f) => f[0] === saved?.metric) || fields[0];
  const state = () => ({ id: select.value, metric: field[0] });
  toolbar.append(
    text(
      "small",
      lang("Last complete sample · ", "最近完整采样 · ") +
        new Date(latest.at).toLocaleString(zh ? "zh-CN" : "en-GB"),
    ),
    select,
  );
  const stats = text("div", "", "resource-stats");
  const plot = text("div", "", "chart");
  const chart = text("div", "");
  chart.id = "resource-chart";
  chart.setAttribute("role", "img");
  const info = text("p", "");
  info.id = "resource-coverage";
  const title = text("h2", "");
  plot.append(title, chart, info);
  root.append(toolbar, stats, plot);
  const table = text("div", "", "resource-table");
  const head = text("div", "", "resource-row");
  for (const label of [
    lang("Application", "应用"),
    ...fields.map((f) => f[1]),
    lang("Paired / total", "可比 / 总进程"),
  ])
    head.append(text("span", label));
  table.append(head);
  const buttons = new Map();
  for (const id of Object.keys(latest.apps).sort(
    (a, b) => latest.apps[b].rss - latest.apps[a].rss,
  )) {
    const row = text("button", "", "resource-row");
    row.append(text("b", names[id]));
    const values = aggregate(latest, id);
    for (const [k, label] of fields) {
      const cell = text("span", format(k, values[k]));
      cell.dataset.label = label;
      row.append(cell);
    }
    const pair = text("span", values.paired + " / " + values.processes);
    pair.dataset.label = lang("Paired / total", "可比 / 总进程");
    row.append(pair);
    row.onclick = () => {
      select.value = select.value === id ? "" : id;
      render();
    };
    table.append(row);
    buttons.set(id, row);
  }
  root.append(
    text("h2", lang("By application", "各应用资源用量")),
    table,
    text(
      "p",
      lang(
        "100% CPU is one logical core. Resident memory can include shared pages more than once. Rates use matching processes across consecutive samples. New, exited or inaccessible processes can leave gaps or lower totals. Disk counters reflect physical I/O, not file sizes.",
        "CPU 100% 表示一个逻辑核心。常驻内存可能重复计算共享页。速率只统计相邻两次采样中可比的进程，新启、退出或无权限的进程可能使总量偏低或出现缺口。磁盘计数表示实际 I/O，与文件大小可能不同。",
      ),
      "resource-note",
    ),
  );
  if (latest.omitted)
    root.append(
      text(
        "p",
        lang(
          "Processes beyond the application limit · ",
          "超出应用上限的进程数 · ",
        ) + latest.omitted,
      ),
    );
  function render() {
    const id = select.value;
    try {
      sessionStorage.setItem(key, JSON.stringify(state()));
    } catch {}
    const values = aggregate(latest, id);
    for (const [i, row] of buttons) row.setAttribute("aria-pressed", i === id);
    stats.replaceChildren();
    for (const f of fields) {
      const [k, label, color] = f;
      const b = text("button", "");
      b.setAttribute("aria-pressed", field === f);
      b.style.setProperty("--metric", color);
      b.append(text("span", label), text("b", format(k, values[k])));
      b.onclick = () => {
        field = f;
        render();
        stats
          .querySelector('[aria-pressed="true"]')
          .focus({ preventScroll: true });
      };
      stats.append(b);
    }
    const [k, label, color] = field;
    title.textContent = visible(
      (names[id] || lang("All applications", "全部应用")) + " · " + label,
    );
    info.textContent = zh
      ? "共 " +
        values.processes +
        " 个进程，" +
        values.measured +
        " 个可测内存，" +
        values.paired +
        " 个可计算速率。"
      : "Of " +
        values.processes +
        " processes, " +
        values.measured +
        " have memory readings and " +
        values.paired +
        " have comparable rates.";
    const series = [];
    for (const [i, p] of points.entries()) {
      if (i && !p.continuous) series.push([p.at - 1, null]);
      series.push([p.at, aggregate(p, id)[k]]);
    }
    chart.setAttribute(
      "aria-label",
      title.textContent + " · " + format(k, values[k]),
    );
    draw(
      "resource-chart",
      series.some((v) => v[1] != null) && {
        grid: { left: 12, right: 22, top: 24, bottom: 12, containLabel: true },
        tooltip: {
          trigger: "axis",
          renderMode: "richText",
          confine: true,
          formatter: (args) =>
            args.length
              ? time(args[0].value[0]) + "   " + format(k, args[0].value[1])
              : "",
        },
        xAxis: {
          type: "time",
          axisLabel: { color: "#aaa8bc", formatter: time, hideOverlap: true },
          axisLine: { lineStyle: { color: "#403e50" } },
          splitNumber: 6,
        },
        yAxis: {
          type: "value",
          min: 0,
          axisLabel: { color: "#aaa8bc", formatter: (n) => format(k, n) },
          splitLine: { lineStyle: { color: "#2e2c3b" } },
        },
        series: [
          {
            type: "line",
            data: series,
            showSymbol: points.length < 12,
            symbolSize: 5,
            connectNulls: false,
            lineStyle: { width: 2, color },
            itemStyle: { color },
            areaStyle: { color, opacity: 0.13 },
          },
        ],
      },
    );
  }
  select.onchange = render;
  resize.observe(chart);
  return {
    render,
    state,
    total: format("cpu", total.cpu) + " · " + format("rss", total.rss),
  };
}
