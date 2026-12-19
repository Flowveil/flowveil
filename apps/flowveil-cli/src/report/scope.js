// Licensed under the Apache License, Version 2.0.
"use strict";

// The dashboard and each self-contained report use the same evidence labels.
function drawTaskScope(task, { zh, tr, archive = false, live, state }) {
  const section = document.getElementById("task-scope");
  section.hidden = false;
  const lang = (en, cn) => (zh ? cn : en);
  const el = (tag, label = "", cls = "") => {
    const node = document.createElement(tag);
    node.className = cls;
    node.textContent = String(label).replace(
      /[\\\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
      (c) =>
        c === "\\" ? "\\\\" : "\\u{" + c.codePointAt(0).toString(16) + "}",
    );
    return node;
  };
  const stamp = (ms) =>
    new Date(ms).toLocaleString(zh ? "zh-CN" : "en-GB", { hour12: false });
  const { inside, outside, routine, sensitive, linked, agents } = task;
  const review = sensitive.count + outside.count;
  const label = task.ended
    ? lang("Completed", "已结束")
    : !live
      ? lang("Last snapshot", "最后快照")
      : state === "Paused"
        ? lang("Paused", "已暂停")
        : lang("In progress", "进行中");
  const head = el("div", "", "head");
  head.append(el("h2", lang("Task scope", "任务边界") + " · " + label));
  if (!archive && task.ended && Number.isSafeInteger(task.started)) {
    const link = el(
      "a",
      lang("Open saved report ↗", "查看已保存的报告 ↗"),
      "button quiet",
    );
    link.href = "task-" + task.started + ".html";
    head.append(link);
  }
  section.append(head);
  const box = el("div", "", "list");
  const hero = el("div", "", "scope-intro");
  const names = Object.entries(agents);
  const verdict = review
    ? lang(
        review + " file observations to review",
        "有 " + review + " 条文件记录需要核对",
      )
    : !task.comparisons
      ? lang("No comparable samples", "没有可比较的采样")
      : !names.length
        ? lang("No monitored agents observed", "未观测到受监控的 Agent")
        : lang(
            "No new files flagged for review",
            "未发现需要核对的新增文件记录",
          );
  hero.append(
    el(
      "small",
      stamp(task.started) + (task.ended ? "  →  " + stamp(task.ended) : ""),
    ),
    el("h3", verdict),
    el("code", task.workspace),
  );
  if (names.length)
    hero.append(
      el(
        "p",
        lang("New file observations by agent", "各 Agent 新增文件记录") +
          " · " +
          names.map(([agent, n]) => agent + " (" + n + ")").join("   /   "),
      ),
    );
  if (task.gaps)
    hero.append(
      el(
        "p",
        lang(
          "Sampling gaps may hide activity. Comparisons restart after a gap.",
          "存在采样缺口，可能遗漏活动。恢复采样后重新建立比较基线。",
        ),
        "scope-warning",
      ),
    );
  const buckets = [
    [
      "linked",
      linked,
      lang(
        "Sensitive path followed by a TCP connection",
        "敏感路径后出现 TCP 连接",
      ),
      lang(
        "Also counted under sensitive paths. The same process had a new non-loopback peer within 30 seconds. Timing cannot prove a transfer.",
        "已计入敏感路径。同一进程在 30 秒内新增非本机回环连接，时间先后不能证明传输了文件。",
      ),
    ],
    [
      "sensitive",
      sensitive,
      lang("Sensitive paths", "敏感路径"),
      lang(
        "Check whether the task needed this file, even if it sits inside the folder.",
        "即使文件位于任务目录内，也请核对任务是否需要它。",
      ),
    ],
    [
      "outside",
      outside,
      lang("Outside the folder", "任务目录之外"),
      lang(
        "Check why the process needed a different directory. Past activity does not exempt this path.",
        "核对进程为何需要其他目录。历史上出现过的路径仍会列出。",
      ),
    ],
    [
      "routine",
      routine,
      lang("Known cache locations", "常见缓存路径"),
      lang(
        "These paths match cache conventions outside the folder. This does not establish trust.",
        "这些路径符合目录外常见的缓存位置，不代表已获信任。",
      ),
    ],
    [
      "inside",
      inside,
      lang("Inside the folder", "任务目录之内"),
      lang(
        "The observed path is under the selected folder.",
        "观测到的路径位于所选目录下。",
      ),
    ],
  ];
  const bar = el("div", "", "scope-bar");
  bar.setAttribute("aria-hidden", "true");
  const total = review + routine.count + inside.count;
  if (total) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + total + " 1");
    svg.setAttribute("preserveAspectRatio", "none");
    let offset = 0;
    for (const [key, group] of buckets.slice(1)) {
      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("class", "scope-" + key);
      rect.setAttribute("x", offset);
      rect.setAttribute("width", group.count);
      rect.setAttribute("height", "1");
      svg.append(rect);
      offset += group.count;
    }
    bar.append(svg);
    hero.append(bar);
  }
  box.append(hero);
  for (const [key, group, title, help] of buckets) {
    if (!group.count) continue;
    const detail = el("details", "", "scope-" + key);
    const summary = el("summary");
    summary.append(el("i"), el("b", title), el("strong", group.count));
    detail.append(summary, el("p", help));
    if (group.count > group.rows.length)
      detail.append(
        el(
          "p",
          lang(
            "Showing the latest " + group.rows.length + " observations.",
            "仅展示最近 " + group.rows.length + " 条记录。",
          ),
        ),
      );
    for (const row of group.rows) {
      const line = el("div", "", "scope-row");
      const chain =
        row.agent +
        " #" +
        row.root +
        (row.pid === row.root ? "" : " → " + row.program + " #" + row.pid);
      line.append(
        el("small", stamp(row.at) + "  ·  " + chain),
        el("code", row.path),
      );
      if (row.hint) line.append(el("span", tr(row.hint)));
      if (row.peer)
        line.append(el("code", stamp(row.peer[0]) + "  →  " + row.peer[1]));
      detail.append(line);
    }
    box.append(detail);
  }
  section.append(
    box,
    el(
      "p",
      lang(
        "Counts cover newly observed open files across all monitored agents, including concurrent tasks. Sampling may miss short events. An open file cannot prove a read or identify a prompt.",
        "统计所有受监控 Agent 新出现的打开文件记录，可能包含并行任务。短暂活动可能漏采。文件处于打开状态不能证明发生了读取，也无法确定对应的提示词。",
      ),
    ),
  );
}
