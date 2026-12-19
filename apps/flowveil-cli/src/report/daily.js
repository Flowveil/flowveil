// Licensed under the Apache License, Version 2.0.
"use strict";
mountViewer(({ zh, tr, previous }) => {
  const $ = (id) => document.getElementById(id);
  const data = JSON.parse($("evidence-data").textContent);
  const { today, yesterday, days } = data;
  const locale = zh ? "zh-CN" : "en-GB";
  const num = (n) => n.toLocaleString(locale);
  const sum = (arr) => arr.reduce((a, b) => a + b, 0);
  const set = (id, value) => {
    $(id).textContent = value;
  };
  const node = (tag, value) => {
    const el = document.createElement(tag);
    el.textContent = value;
    return el;
  };
  const clock = (ms) =>
    new Date(ms).toLocaleTimeString(locale, {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
    });
  const labels = [
    "Child programs",
    "Outside paths",
    "Local TCP",
    "Other TCP",
  ].map(tr);
  const colors = ["#ad9bff", "#78c6ff", "#68dec6", "#ffc484"];
  const hourName = (h) => String(h).padStart(2, "0") + ":00";
  const dates = [...new Set([today, yesterday, ...Object.keys(days)])]
    .sort()
    .reverse();
  let date = dates.includes(previous.date)
    ? previous.date
    : dates.includes(location.hash.slice(1))
      ? location.hash.slice(1)
      : days[yesterday]
        ? yesterday
        : today;
  let hour = previous.hour ?? -1;
  const chart = echarts.init($("hours"), null, { locale: zh ? "ZH" : "EN" });
  const resize = new ResizeObserver(() => chart.resize());
  resize.observe($("hours"));
  dates.forEach((d) => $("day").append(new Option(d, d)));
  $("hour").append(new Option(tr("All hours"), "-1"));
  for (let h = 0; h < 24; h++)
    $("hour").append(new Option(hourName(h), String(h)));
  labels.forEach((l, i) => {
    const mark = node("span", l);
    mark.style.setProperty("--tone", colors[i]);
    $("legend").append(mark);
  });
  function selectHour(h) {
    hour = h;
    $("hour").value = String(h);
    const d = days[date];
    if (h === -1) {
      const counts = d.hours.map(sum);
      const peak = Math.max(...counts);
      set(
        "hour-summary",
        peak
          ? (zh ? "记录最多的时段 " : "Peak hour ") +
              hourName(counts.indexOf(peak)) +
              " · " +
              num(peak) +
              (zh ? " 条" : " discoveries")
          : tr("Select a bar to inspect the hour."),
      );
      return;
    }
    const details = labels.map((label, i) => label + " " + num(d.hours[h][i]));
    set(
      "hour-summary",
      d.scans[h] || sum(d.hours[h])
        ? details.join(" · ")
        : zh
          ? "该小时没有可用的完整采样记录。"
          : "No complete samples available for this hour.",
    );
  }
  chart.on("click", (e) => selectHour(e.dataIndex));
  $("hour").onchange = () => selectHour(Number($("hour").value));
  function show() {
    const d = days[date];
    $("day").value = date;
    $("today").setAttribute("aria-pressed", date === today);
    $("yesterday").setAttribute("aria-pressed", date === yesterday);
    set(
      "date",
      new Date(date + "T12:00:00").toLocaleDateString(locale, {
        weekday: "long",
        month: "long",
        day: "numeric",
        year: "numeric",
      }),
    );
    $("content").hidden = !d;
    $("empty").hidden = !!d;
    if (!d) return;
    const counts = labels.map((_, i) => sum(d.hours.map((hour) => hour[i])));
    const [programs, paths, local, other] = counts;
    const [olderPrograms, olderPaths, olderPeers] = d.unassigned;
    const missing = sum(d.unassigned);
    const total = sum(counts) + missing;
    const entries = Object.entries(d.apps).sort(
      (a, b) => sum(b[1]) - sum(a[1]),
    );
    const appLabel = (name) =>
      name === "Other applications"
        ? tr(name)
        : name.replace(
            /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
            "�",
          );
    const top = entries[0];
    const leader = top && sum(top[1]) ? appLabel(top[0]) : null;
    const summary = zh
      ? "共发现 " + num(total) + " 条新活动"
      : num(total) + (total === 1 ? " new observation" : " new observations");
    const leading = leader
      ? zh
        ? "，其中 " + num(sum(top[1])) + " 条来自 " + leader
        : " · " + leader + " accounted for " + num(sum(top[1]))
      : "";
    set(
      "lead",
      !d.samples && !total ? tr("No complete samples.") : summary + leading,
    );
    const advice = [];
    if (d.linked)
      advice.push(
        zh
          ? d.linked +
              " 次敏感路径匹配后，30 秒内同一进程出现了新的 TCP 对端。请核对任务是否需要这些连接。"
          : d.linked +
              " sensitive path matches were followed by a new TCP peer on the same process within 30 seconds. Check whether those connections fit the task.",
      );
    else if (d.matches)
      advice.push(
        zh
          ? "请优先核对 " + d.matches + " 次敏感路径匹配是否符合任务需要。"
          : "Review " + d.matches + " sensitive path matches against the task.",
      );
    else if (!d.recovered && d.samples)
      advice.push(
        zh
          ? "完整采样中未发现敏感路径匹配。"
          : "No sensitive paths matched in complete samples.",
      );
    if (d.temp_or_cache)
      advice.push(
        zh
          ? "工作区外路径中" +
              (olderPaths ? "至少有 " : "有 ") +
              num(d.temp_or_cache) +
              " 条位于临时或缓存目录。"
          : (olderPaths ? "At least " : "") +
              num(d.temp_or_cache) +
              " outside paths were in temporary or cache directories.",
      );
    if (local + other + olderPeers) {
      advice.push(
        zh
          ? "新增 TCP 对端中，" +
              local +
              " 个为本机回环，" +
              other +
              " 个为非回环" +
              (olderPeers ? "，" + olderPeers + " 个无法分类" : "") +
              "。"
          : local +
              " loopback and " +
              other +
              " non-loopback TCP peers were new" +
              (olderPeers
                ? ". " + olderPeers + " more could not be classified"
                : "") +
              ".",
      );
    }
    if (d.gaps || d.recovered || d.issue_samples)
      advice.push(
        zh
          ? "观测范围有限，请结合采样情况解读。"
          : "Coverage was limited. Check the observation window below.",
      );
    set("advice", advice.join(zh ? "" : " "));
    $("totals").replaceChildren();
    const metrics = [
      ["New child programs", programs + olderPrograms],
      ["New outside paths", paths + olderPaths],
      ["New TCP peers", local + other + olderPeers],
      ["Sensitive path matches", d.matches],
    ];
    const known = (n) =>
      d.recovered || !d.samples ? (n ? "≥ " + num(n) : tr("Unknown")) : num(n);
    metrics.forEach(([label, value], i) => {
      const box = node("div", "");
      const n = node(
        "strong",
        i === 3 ? known(value) : d.samples || total ? num(value) : "—",
      );
      n.style.color = colors[i];
      box.append(n, node("small", tr(label)));
      $("totals").append(box);
    });
    $("coverage").replaceChildren();
    const observations = [
      ["Observation window", clock(d.first) + " – " + clock(d.last)],
      [
        "Complete samples",
        d.recovered ? "≥ " + num(d.samples) : num(d.samples),
      ],
      ["Partial samples", d.recovered ? known(d.partial) : num(d.partial)],
      ["Failed samples", d.recovered ? known(d.failed) : num(d.failed)],
      ...(d.wakeups ? [["Resumes after sleep", num(d.wakeups)]] : []),
      ...(d.idle_samples === undefined
        ? []
        : [
            ["Samples with idle apps", num(d.idle_samples)],
            ["Samples with target issues", num(d.issue_samples)],
          ]),
      ...(d.missed
        ? [["Earlier unmatched samples (reason unknown)", known(d.missed)]]
        : []),
      ["Followed by TCP", known(d.linked)],
    ];
    observations.forEach(([k, v]) =>
      $("coverage").append(node("dt", tr(k)), node("dd", v)),
    );
    set(
      "limitations",
      [
        d.recovered ? tr("Reconstructed from archived snapshots") : "",
        d.gaps ? tr("Gaps in coverage") : "",
      ]
        .filter(Boolean)
        .join(" · "),
    );
    $("apps").replaceChildren();
    function row(values) {
      const group = node("div", "");
      group.className = "app";
      values.forEach((v, i) => {
        const cell = node("span", v);
        if (i) cell.dataset.label = labels[i - 1];
        group.append(cell);
      });
      $("apps").append(group);
    }
    row([zh ? "应用" : "Application", ...labels]);
    for (const [name, arr] of entries) row([appLabel(name), ...arr.map(num)]);
    if (!entries.length)
      $("apps").append(node("p", tr("No matching applications")));
    set(
      "recovered",
      missing
        ? zh
          ? missing +
            " 条历史记录仅保留了分类总数，已计入顶部指标，未计入每小时和应用明细。"
          : missing +
            " older observations are included in the totals only. Their hours and applications are unavailable."
        : "",
    );
    chart.resize();
    chart.setOption(
      {
        animation: false,
        grid: { top: 12, left: 38, right: 10, bottom: 28 },
        tooltip: { trigger: "axis", renderMode: "richText", confine: true },
        xAxis: {
          type: "category",
          data: d.hours.map((_, h) => hourName(h)),
          axisLabel: { color: "#aaa8c2", interval: 3 },
          axisTick: { show: false },
          axisLine: { lineStyle: { color: "#46435a" } },
        },
        yAxis: {
          type: "value",
          minInterval: 1,
          splitNumber: 3,
          axisLabel: { color: "#aaa8c2" },
          splitLine: { lineStyle: { color: "#2f2d3d" } },
        },
        series: labels.map((name, i) => ({
          name,
          type: "bar",
          stack: "events",
          barMaxWidth: 20,
          itemStyle: { color: colors[i] },
          data: d.hours.map((a, h) => (d.scans[h] || sum(a) ? a[i] : null)),
        })),
      },
      true,
    );
    selectHour(hour);
  }
  function choose(d) {
    date = d;
    hour = -1;
    show();
    try {
      history.replaceState(history.state, "", "#" + date);
    } catch {}
  }
  $("day").onchange = () => choose($("day").value);
  $("today").onclick = () => choose(today);
  $("yesterday").onclick = () => choose(yesterday);
  $("print").onclick = () => window.print();
  set(
    "stamp",
    (zh ? "生成于 " : "Generated ") +
      new Date(data.generated).toLocaleString(locale),
  );
  set(
    "store",
    tr(
      data.save_failed
        ? "Daily history could not be saved."
        : data.persistent
          ? "Saved locally"
          : "This run only",
    ),
  );
  $("store").classList.toggle("warning", data.save_failed);
  show();
  return () => {
    resize.disconnect();
    chart.dispose();
    return { date, hour };
  };
});
