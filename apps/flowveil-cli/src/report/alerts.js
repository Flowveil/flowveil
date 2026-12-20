// Licensed under the Apache License, Version 2.0.
"use strict";

function alertExplanation(text, label, message, evidence = false) {
  const line = text("div", "", "alert-explanation");
  line.append(text("strong", label), text(evidence ? "code" : "span", message));
  return line;
}

function mountAlerts({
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
  previous,
  submit,
  live,
}) {
  const center = data.review?.alerts;
  if (!center) return;
  const l = (en, cn) => (zh ? cn : en);
  const panel = $("alert-center");
  panel.hidden = false;
  const { items, inbox = [], notifications: n } = center;
  $("observation-key").append(
    text("h2", l("Individual observations", "逐条观测记录")),
    text(
      "p",
      l(
        "These counts cover sensitive traces and baseline discoveries. Review marks here are separate from alert groups.",
        "这里按敏感路径轨迹和基线新发现统计，核查标记与上方的告警分组相互独立。",
      ),
    ),
  );
  const quiet = (i) => ["low", "normal", "health"].includes(i.risk);
  const levels = {
    critical: l("Critical", "严重风险"),
    high: l("High risk", "高风险"),
    medium: l("Review", "中风险"),
    low: l("Low risk", "低风险"),
    normal: l("Normal", "正常"),
    health: l("Runtime health", "运行健康"),
  };
  const evidenceLabels = {
    aggregate: l("Aggregate measurements", "采样汇总"),
    hook: l("Request matched by turn ID", "工具请求 · 轮次 ID 匹配"),
    process: l(
      "System sample · Process link estimated",
      "系统采样 · 按进程推测关联",
    ),
    timing: l("Timing estimate", "仅按时间推测"),
    sample: l("System sample", "系统采样"),
    sequence: l("Same process · Time sequence only", "同一进程 · 仅时间先后"),
  };
  const key = "flowveil-alerts-" + data.review.started;
  let state = previous;
  try {
    state ??= JSON.parse(sessionStorage.getItem(key));
  } catch {}
  const reviewed = new Set(
    items
      .filter((i) => Array.isArray(state?.done) && state.done.includes(i.id))
      .map((i) => i.id),
  );
  const read = new Set(
    [...items, ...inbox]
      .filter(
        (i) =>
          i.read || (Array.isArray(state?.read) && state.read.includes(i.id)),
      )
      .map((i) => i.id),
  );
  const token = (i) => i.agent + "-" + i.kind;
  const muted = new Set(
    Array.isArray(state?.muted)
      ? state.muted
          .filter((s) => /^\d+-(outside|peer|repeat)$/.test(s))
          .slice(-128)
      : [],
  );
  let tab = ["high", "reviewed", "muted", "expected", "unread"].includes(
    state?.tab,
  )
    ? state.tab
    : "open";
  if (state?.tab === "archive" && inbox.length) tab = "archive";
  if (
    state?.tab === "low" &&
    items.some((i) => ["normal", "low"].includes(i.risk))
  )
    tab = "low";
  if (state?.tab === "health" && items.some((i) => i.risk === "health"))
    tab = "health";
  if (!previous && location.hash === "#page=unread") {
    tab = "unread";
    try {
      history.replaceState(history.state, "", "#page=alerts");
    } catch {}
  }
  let limit = Number.isInteger(previous?.limit) ? previous.limit : 5;
  const save = () => ({
    done: [...reviewed],
    muted: [...muted],
    read: [...read],
    tab,
  });
  const date = (ts) =>
    new Date(ts).toLocaleString(zh ? "zh-CN" : "en-GB", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  const pages = {
    prompts: l("Open prompt audit", "查看提示词审计"),
    files: l("Inspect files", "查看文件"),
    network: l("Inspect connections", "查看连接"),
    resources: l("Inspect usage", "查看用量"),
    activity: l("Open activity", "查看活动"),
  };
  // The timestamp and process chain refer to the newest discovery in a
  // group. Earlier paths must not inherit that observation's prompt.
  function observation(i) {
    const process = i.chain.at(-1)?.[0] || i.name;
    const stamp = time(i.last);
    const filename = i.samples[0]?.split("/").pop();
    switch (i.kind) {
      case "edit": {
        const outcome =
          i.outcome === "failed"
            ? l("The tool reported that the request failed.", "工具报告失败。")
            : i.outcome === "returned"
              ? l("The tool returned.", "工具已返回。")
              : l("No outcome recorded.", "尚未记录结果。");
        return l(
          stamp +
            " · Tool request · " +
            i.tool +
            ". " +
            outcome +
            " A file change is unconfirmed.",
          stamp +
            "，" +
            i.tool +
            " 请求编辑。" +
            outcome +
            "无法确认文件是否发生变化。",
        );
      }
      case "linked": {
        const first = time(alertSampleTime(i, 0));
        return l(
          `${first} · ${process} had ${filename} open. At ${stamp} the same process had a new TCP connection.`,
          `${first}，系统发现 ${process} 正打开 ${filename}。到 ${stamp}，同一进程出现新 TCP 连接。`,
        );
      }
      case "outside":
      case "sensitive":
        return l(
          `${stamp} · The OS sample showed ${process} holding ${filename} open. A read is unconfirmed.`,
          `${stamp}，系统采样发现 ${process} 正打开 ${filename}。无法确认是否读取了内容。`,
        );
      case "peer":
        return l(
          `${stamp} · The OS sample showed a TCP connection between ${process} and ${i.samples[0]}.`,
          `${stamp}，系统采样发现 ${process} 与 ${i.samples[0]} 之间存在 TCP 连接。`,
        );
      case "repeat":
        return l(
          `${stamp} · Flowveil observed another ${process} process under the same parent chain.`,
          `${stamp}，系统在同一父进程链下又发现了一个 ${process} 进程。`,
        );
      case "burst":
        return l(
          `Workspace snapshots showed ${i.value} file changes in 30 seconds.`,
          `对比工作区快照，30 秒内发现 ${i.value} 次文件变更。`,
        );
      case "cpu":
      case "memory": {
        const metric =
          i.kind === "cpu" ? "CPU" : l("resident memory", "常驻内存");
        const unit = i.kind === "cpu" ? "%" : " MiB";
        return l(
          `The lowest ${metric} reading for ${i.name} over 60 seconds was ${i.value.toFixed(1)}${unit}.`,
          `连续 60 秒采样中，${i.name} 的 ${metric} 最低值为 ${i.value.toFixed(1)}${unit}。`,
        );
      }
    }
  }
  function sensitiveRule(i) {
    const hint = data.review.replay?.events.find(
      (e) =>
        e.at === i.last &&
        e.resource === i.samples[0] &&
        e.hint &&
        JSON.stringify(e.chain) === JSON.stringify(i.chain),
    )?.hint;
    if (i.reason === "project-config")
      return l(
        "A project environment file was open. It may contain sensitive configuration. No read is confirmed.",
        "项目内的环境配置文件处于打开状态，可能含敏感信息。无法确认是否读取。",
      );
    if (i.reason === "sensitive")
      return hint
        ? l(
            "The open path matched “" +
              tr(hint) +
              "”. The sample does not confirm a read.",
            "打开的路径命中「" + tr(hint) + "」规则。采样无法确认是否读取。",
          )
        : l(
            "An open path matched a sensitive path rule. Check the task and the file.",
            "打开的路径命中敏感路径规则，请核对任务与文件。",
          );
    return hint
      ? l(
          `The path matched “${tr(hint)}”. This is the first detection of this path for the app in this run.`,
          `路径命中「${tr(hint)}」规则。本次监控首次在该应用中发现这一敏感路径。`,
        )
      : l(
          "This is the first time this app matched the sensitive path rule for this file in this run.",
          "该路径命中敏感文件规则，本次监控首次在该应用中发现这一敏感路径。",
        );
  }
  function describe(i) {
    const val = Number(i.value).toFixed(1),
      unit = i.kind === "cpu" ? "%" : " MiB";
    switch (i.kind) {
      case "edit":
        return [
          l("Edit requested during read-only work", "只读任务中的编辑请求"),
          l(
            "A read-only instruction and an edit request shared the same turn ID.",
            "同一轮次收到只读指令和编辑请求。",
          ),
          l(
            "Check the tool result and the file diff before deciding whether anything changed.",
            "请核对工具结果和文件差异，再判断是否实际改动。",
          ),
          "prompts",
        ];
      case "linked":
        return [
          l(
            "New TCP peer after a sensitive path",
            "敏感路径出现后观察到新连接",
          ),
          l(
            `The new non-loopback connection appeared ${val}s later, within the 30-second window. This does not establish a transfer.`,
            `新连接指向非回环地址，与敏感文件采样相隔 ${val} 秒，落在 30 秒内。无法证明发生了数据传输。`,
          ),
          l(
            "Check the process and whether the endpoint belongs to the task.",
            "核对进程和连接地址是否与任务有关。",
          ),
          "network",
        ];
      case "sensitive":
        return [
          l("Sensitive path open", "发现敏感路径"),
          sensitiveRule(i),
          l(
            "Check whether the task needs this file. Pause the agent if unexpected.",
            "确认任务是否需要该文件。如不符合预期，可暂停对应的 Agent。",
          ),
          "files",
        ];
      case "peer":
        if (i.reason === "no-network")
          return [
            l(
              "Connection during a network restriction",
              "限制联网期间出现连接",
            ),
            l(
              "The prompt restricted network access. A non-loopback TCP peer appeared in the associated process tree. The trigger and any transfer are unknown.",
              "提示词限制联网，关联进程树中出现了非回环 TCP 对端。无法确认由该任务触发，也无法确认是否传输了数据。",
            ),
            l(
              "Check the address and process. The agent itself may be using a model service or proxy.",
              "核对地址和进程，Agent 自身也可能连接模型服务或代理。",
            ),
            "network",
          ];
        return [
          l("Unfamiliar TCP peer", "陌生 TCP 连接"),
          l(
            "This non-loopback endpoint is new to the app’s recorded baseline. It may be a service or proxy.",
            "该非回环地址首次出现在应用的行为基线中，可能是服务或代理。",
          ),
          l(
            "Compare the address and port with the services in use.",
            "对照当前使用的服务核实地址和端口。",
          ),
          "network",
        ];
      case "outside":
        if (i.reason === "outside-task")
          return [
            l("New path outside the task folder", "任务目录外的新路径"),
            l(
              "The open path is new to this app and lies outside both the selected task folder and monitored workspaces.",
              "该应用首次出现这个打开路径，位置同时位于指定任务目录和监控工作区之外。",
            ),
            l(
              "Check whether the task relies on this file or an external dependency.",
              "核对任务是否需要这个文件或外部依赖。",
            ),
            "files",
          ];
        return [
          l("New path outside the workspace", "工作区外的新路径"),
          l(
            "The file is outside the monitored workspaces and this app’s recorded history has no earlier entry for this path.",
            "文件在监控的工作区之外，且该应用此前的记录中没有这条路径。",
          ),
          l(
            "Check the task scope. Trust an exact path only if it is expected.",
            "核对任务范围，确认符合预期后再信任具体路径。",
          ),
          "files",
        ];
      case "burst":
        return [
          l("Rapid workspace changes", "工作区集中变更"),
          l(
            `The threshold is ${i.threshold} changes in 30 seconds. Other apps can also change these files.`,
            `达到 30 秒内 ${i.threshold} 次的告警阈值。其他程序也可能修改这些文件。`,
          ),
          l(
            "Review changed paths and check for a build or checkout.",
            "查看变更路径，确认是否在构建或切换代码分支。",
          ),
          "files",
        ];
      case "repeat":
        if (i.reason === "launch-growth")
          return [
            l("Persistent repeated launches", "持续反复启动"),
            l(
              "At least 24 launches across six or more samples in ten minutes under the same parent chain.",
              "同一父进程链在 10 分钟内启动至少 24 次，分布在至少 6 次采样中。",
            ),
            l(
              "Check for a retry loop or a build that is still making progress.",
              "核对是否在循环重试，或正在正常构建。",
            ),
            "activity",
          ];
        return [
          l("Repeated launches", "程序反复启动"),
          l(
            `At least 6 new instances appeared across 3 or more samples in 10 minutes, with no gap over 45 seconds between launches.`,
            `10 分钟内至少 3 次采样共发现至少 6 个新实例，相邻启动间隔不超过 45 秒。`,
          ),
          l(
            "Check progress before interrupting the task.",
            "查看任务进度后再决定是否中断。",
          ),
          "activity",
        ];
      case "cpu":
      case "memory":
        return [
          i.kind === "cpu"
            ? l("Sustained CPU load", "CPU 持续高负载")
            : l("Sustained resident memory use", "常驻内存持续偏高"),
          l(
            `Every reading during that minute reached the threshold of ${i.threshold.toFixed(1)}${unit}.`,
            `这一分钟内每次采样都达到 ${i.threshold.toFixed(1)}${unit} 的告警阈值。`,
          ),
          l(
            "Check whether the app is still making progress or running a build.",
            "确认应用是否仍在推进任务或执行构建。",
          ),
          "resources",
        ];
    }
  }
  const top = text("div", "", "alert-top"),
    status = text("div", "", "alert-delivery"),
    tabs = text("div", "", "alert-tabs"),
    list = text("div", "", "list"),
    foot = text("p", "", "alert-foot"),
    more = text("button", l("Show more", "查看更多"), "quiet"),
    storage = text("small", "");
  top.append(text("h2", l("Alert center", "告警中心")), status);
  const archiveNote = text("p", "", "archive-note");
  panel.append(top, tabs, archiveNote, list, more, foot, storage);
  const feedback = mountFeedback({
    state: previous?.feedback ?? center.feedback,
    text,
    l,
    submit,
    top,
    learn,
    chainText,
    onChange(id, acknowledge) {
      if (acknowledge) read.add(id);
      if (acknowledge && tab === "unread") open(id);
      else draw();
    },
  });
  if (center.archive_incomplete)
    panel.insertBefore(
      text(
        "p",
        l(
          "Some earlier alerts could not be restored. Check your archived reports. Up to 256 earlier groups are retained.",
          "部分历史告警未能恢复，请查看归档报告。最多保留 256 组历史告警。",
        ),
        "alert-advice",
      ),
      list,
    );
  // Hook-only paths have no descriptor evidence. They must not participate
  // in alert grouping, read state, notifications or persistent exclusions.
  const targets = [];
  if (prompts) {
    for (const turn of data.review.prompts.turns)
      turn.tools.forEach((tool, index) => {
        if (
          tool.result === "returned" &&
          tool.file?.sensitive &&
          tool.file.observation == null
        )
          targets.push({ turn, tool, index });
      });
  }
  if (targets.length) {
    const box = text("details", "", "hook-files");
    box.open = targets.length <= 3;
    box.append(
      text(
        "summary",
        l("Sensitive paths · Hook only · ", "敏感路径 · 仅 Hook · ") +
          targets.length,
      ),
      text(
        "p",
        l(
          "These tools returned without a matching open file in OS samples. A return cannot confirm file access. These entries do not count as unread alerts.",
          "工具已返回，系统采样未匹配到打开的文件。无法确认是否读写，不计入未读告警。",
        ),
      ),
    );
    targets.sort((a, b) => b.tool.at - a.tool.at);
    for (const { turn, tool, index } of targets) {
      const row = text("div", "");
      const button = text(
        "button",
        l("View in timeline ↗", "定位到时间线 ↗"),
        "quiet",
      );
      button.onclick = () => prompts.openTool(turn, index);
      row.append(
        prompts.hook(turn, tool),
        text(
          "small",
          date(tool.at) +
            " · " +
            (turn.agent === "codex" ? "Codex" : "Claude Code") +
            " · " +
            tool.name,
        ),
        text("code", tool.file.path),
        button,
      );
      box.append(row);
    }
    top.after(box);
  }
  function delivery() {
    status.replaceChildren(
      text(
        "span",
        !live
          ? l("Snapshot", "历史快照")
          : n.enabled
            ? l("macOS notifications on", "macOS 通知已开启")
            : l("macOS notifications off", "macOS 通知已关闭"),
      ),
    );
    if (submit) {
      const b = text(
        "button",
        n.enabled ? l("Turn off", "关闭通知") : l("Turn on", "开启通知"),
        "quiet",
      );
      b.onclick = () =>
        submit(b, "notifications " + (n.enabled ? "off" : "on"), () => {
          n.enabled = !n.enabled;
          delivery();
        });
      status.append(b);
    }
    if (n.failed)
      status.append(
        text("small", l("Failed attempts · ", "发送失败 · ") + n.failed),
      );
  }
  delivery();
  const explanation = text("details", "", "alert-info");
  explanation.append(
    text("summary", l("How alerts and notifications work", "告警与通知规则")),
    text(
      "p",
      l(
        "Alerts identify activity worth checking. New addresses and paths use each app’s recorded baseline of up to 30 days. The first complete observation seeds the baseline. Sensitive paths are checked immediately.",
        "告警是核查线索，不能证明违规。新地址和路径按每个应用最长 30 天的基线判断，首次完整采样建立基线。敏感路径立即检查。",
      ),
    ),
    text(
      "p",
      l(
        "Only new high-priority groups can notify macOS. At most one generic notification every five minutes. Check system permissions if banners are missing.",
        "只有新出现的高优先级分组会触发 macOS 通知。每五分钟最多一次，正文不含观测数据。未看到横幅时请检查系统通知权限。",
      ),
    ),
    text(
      "p",
      l("Submitted · ", "已提交 · ") +
        n.submitted +
        l("   Rate limited · ", "   限频 · ") +
        n.limited +
        l("   Failed · ", "   失败 · ") +
        n.failed,
    ),
    text(
      "p",
      l(
        "Review marks and muted categories apply in this tab. New evidence reopens reviewed groups. Muting leaves sampling and high-priority alerts active.",
        "已核查和静音仅对本标签页生效。新证据会重新打开已核查的分组。静音不影响采样或高优先级告警。",
      ),
    ),
  );
  explanation.append(
    text(
      "p",
      l(
        "Runtime health and low-risk activity stay out of the unread count. Resource pressure requires a full minute of elevated usage. With 30 earlier samples, CPU uses 3× the previous median (100–200%) and memory uses 2× (1–4 GiB). With less history, the upper thresholds apply.",
        "运行健康和低风险活动不计入未读。资源持续偏高满一分钟才生成记录。有至少 30 次更早的连续采样时，CPU 阈值取此前中位数的 3 倍（100% 至 200%），常驻内存取 2 倍（1 至 4 GiB）。历史不足时采用上限。",
      ),
    ),
  );
  if (!submit && live)
    explanation.append(
      text(
        "code",
        "flowveil monitor notifications --output DIRECTORY on|off|test",
      ),
    );
  explanation.append(
    text(
      "p",
      l(
        "Always expected applies across restarts to repeat alerts with the same executable paths. It never excludes evidence. Manage saved rules in Settings.",
        "“始终符合预期”跨重启生效，只影响相同可执行路径链的重复启动告警，原始证据始终保留。可在设置中管理规则。",
      ),
    ),
  );
  panel.append(explanation);
  const nav = $("sections").querySelector('[data-page="alerts"]');
  const badge = text("span", "", "unread-count");
  badge.setAttribute("aria-hidden", "true");
  nav.append(badge);
  const banner = text("a", "", "unread-banner");
  banner.href = "#alerts";
  $("sections").after(banner);
  const baseTitle = document.title;
  const unread = (group) => group.some((i) => !quiet(i) && !read.has(i.id));
  const selectUnread = () => {
    tab = "unread";
    limit = 5;
    draw();
  };
  banner.onclick = selectUnread;
  function mark(button, members, after = () => {}) {
    const ids = members.filter((i) => !read.has(i.id)).map((i) => i.id);
    function finish() {
      for (const id of ids) read.add(id);
      after();
      draw();
    }
    if (submit && ids.length) submit(button, "read " + ids.join(","), finish);
    else finish();
  }
  function showUnread(groups) {
    const count = groups.length;
    const high = groups.filter((group) => group[0].high).length;
    const label = l(
      count + (count === 1 ? " unread alert" : " unread alerts"),
      count + " 条未读告警",
    );
    const level = high ? l(high + " high priority", high + " 条高优先级") : "";
    badge.hidden = banner.hidden = count === 0;
    badge.textContent = count;
    badge.classList.toggle("high", high > 0);
    nav.setAttribute(
      "aria-label",
      l("Alerts", "告警") + (count ? " · " + label : ""),
    );
    nav.onclick = count
      ? selectUnread
      : () => {
          tab = "open";
          limit = 5;
          draw();
        };
    document.title = (count ? "(" + count + ") " : "") + baseTitle;
    banner.classList.toggle("high", high > 0);
    banner.replaceChildren(
      text("strong", label),
      text("span", level),
      text("b", l("View alerts →", "查看告警 →")),
    );
  }
  explanation.append(
    text(
      "p",
      submit
        ? l(
            "Read marks sync with the menu. Only unread groups carry over when a managed monitor restarts. New evidence makes an alert unread again.",
            "已读状态与菜单栏同步。托管监控重启时只带回未读分组，新增证据会再次提醒。",
          )
        : l(
            "Read status stays in this tab. New evidence makes an alert unread again.",
            "已读状态仅保存在此标签页，新增证据会再次提醒。",
          ),
    ),
  );
  const shortcut = $("overview-links").querySelector('[href="#alerts"]');
  const button = (label, act) => {
    const b = text("button", label, "quiet");
    b.onclick = () => {
      act();
      draw();
    };
    return b;
  };
  function archiveCard(i) {
    const pending = !read.has(i.id);
    const row = text("article", "", "alert-card archived-alert");
    row.classList.toggle("unread", pending);
    row.classList.toggle("severe", i.high);
    const head = text("div", "", "alert-card-head");
    head.append(
      text(
        "span",
        !pending
          ? l("Read", "已读")
          : levels[i.risk] ||
              (i.high ? l("High", "高优先级") : l("Review", "待核查")),
      ),
      text("b", auditAlertLabel(i.kind, l)),
      text("small", i.name || l("Workspace", "工作区")),
      text("time", date(i.last)),
    );
    if (pending) {
      const seen = text(
        "button",
        l("Mark read", "标为已读"),
        "quiet mark-read",
      );
      seen.onclick = () => mark(seen, [i]);
      head.append(seen);
    }
    const line = text("div", "", "archive-source");
    line.append(
      text(
        "small",
        l("Earlier run · Alert #", "历史监控 · 告警 #") + i.finding,
      ),
    );
    if (
      /^[^/\\]+-\d{8}-\d{6}-\d{9}$/.test(i.archive) &&
      Number.isSafeInteger(i.finding) &&
      i.finding > 0
    ) {
      const link = text(
        "a",
        i.legacy
          ? l(
              "Match the time in the original unread list ↗",
              "按时间查看原始未读列表 ↗",
            )
          : l("Open original report ↗", "查看原始报告 ↗"),
        "archive-report",
      );
      link.href =
        "../" +
        encodeURIComponent(i.archive) +
        "/index.html#page=" +
        (i.legacy ? "unread" : "alerts&finding=" + i.finding);
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      line.append(link);
    }
    row.append(head, line);
    return row;
  }
  function card(members) {
    const i = members[0];
    if (i.archive) return archiveCard(i);
    const [title, why, action, page] = describe(i);
    const row = text("article", "", "alert-card" + (i.high ? " severe" : ""));
    row.dataset.findings = members.map((item) => item.id).join(" ");
    if (i.risk) row.dataset.risk = i.risk;
    if (i.risk !== "health") prompts?.alerts(row, members);
    const head = text("div", "", "alert-card-head");
    head.append(
      text(
        "span",
        tab === "expected"
          ? l("Expected", "符合预期")
          : levels[i.risk] ||
              (i.high ? l("High", "高优先级") : l("Review", "待核查")),
      ),
      text("b", title),
      text("small", i.name || l("Workspace", "工作区")),
      text("time", date(i.last)),
    );
    if (unread(members) && !["expected", "muted", "reviewed"].includes(tab)) {
      row.classList.add("unread");
      const seen = text(
        "button",
        l("Mark read", "标为已读"),
        "quiet mark-read",
      );
      seen.onclick = () => mark(seen, members);
      head.append(seen);
    }
    if (i.evidence && evidenceLabels[i.evidence])
      head.insertBefore(
        text("small", evidenceLabels[i.evidence], "risk-evidence"),
        head.querySelector("time"),
      );
    row.append(head);
    if (members.length > 1)
      row.append(
        text(
          "small",
          l(
            members.length +
              " repeat alerts in this session. Each launch group has its own evidence.",
            "该会话合并了 " +
              members.length +
              " 条重复启动告警，每组启动分别列出证据。",
          ),
        ),
      );
    if (i.count > 1)
      row.append(
        text(
          "small",
          l(
            `${i.count} findings since ${date(i.at)}. Prompt evidence applies only to the latest finding.`,
            `自 ${date(i.at)} 起共合并 ${i.count} 次发现。上方提示词只对应最近一次。`,
          ),
        ),
      );
    const evidence = text("div", "", "detection-evidence");
    if (members.length === 1)
      evidence.append(
        alertExplanation(text, l("Observed", "如何发现"), observation(i)),
      );
    else
      evidence.append(
        alertExplanation(
          text,
          l("Observed", "如何发现"),
          l(
            "Process samples showed new instances in each launch group below.",
            "系统连续采样进程列表，发现下面各组程序反复启动。",
          ),
        ),
      );
    evidence.append(alertExplanation(text, l("Why flagged", "告警原因"), why));
    row.append(evidence);
    const offered = new Set();
    for (const item of members) {
      if (item.kind === "repeat" && item.task != null) {
        const line = text("div", "", "launch-line");
        const evidence = text("div", "");
        evidence.append(
          text("code", chainText(item.chain)),
          text(
            "small",
            date(item.last) +
              " · " +
              item.value +
              l(" launches at detection", " 次启动时触发"),
          ),
        );
        line.append(evidence);
        if (
          item.pattern &&
          !offered.has(item.pattern) &&
          (!feedback || tab === "expected" || quiet(item))
        ) {
          const rule = learn.button(item.pattern);
          if (rule) line.append(rule);
          offered.add(item.pattern);
        }
        row.append(line);
      } else {
        if (item.chain.length)
          evidence.append(
            alertExplanation(
              text,
              l("Process tree", "进程链"),
              chainText(item.chain),
              true,
            ),
          );
        for (const [index, sample] of item.samples.entries()) {
          const label =
            item.kind === "linked"
              ? index
                ? l("TCP peer", "连接地址")
                : l("File", "文件路径")
              : index
                ? l("Earlier", "较早记录")
                : item.kind === "peer"
                  ? l("TCP peer", "连接地址")
                  : l("Path", "路径");
          evidence.append(alertExplanation(text, label, sample, true));
        }
      }
    }
    const actions = text("div", "", "alert-actions");
    const task = sessions?.links.get(i.id);
    if (task != null) {
      const b = text(
        "button",
        l("View session ↗", "查看会话 ↗"),
        "quiet view-session",
      );
      b.onclick = () => openSession(task);
      actions.append(b);
    } else {
      const link = text("a", pages[page] + " ↗");
      link.href = "#" + page;
      actions.append(link);
    }
    if (!quiet(i) && tab !== "muted" && tab !== "expected") {
      const done = tab === "reviewed";
      const review = text(
        "button",
        done ? l("Reopen", "重新打开") : l("Mark reviewed", "标记已核查"),
        "quiet review-action",
      );
      review.onclick = () =>
        mark(review, members, () => {
          for (const item of members) {
            if (done) reviewed.delete(item.id);
            else reviewed.add(item.id);
          }
        });
      actions.append(review);
    }
    if (!quiet(i) && !i.high && tab !== "expected") {
      const k = token(i),
        silent = muted.has(k);
      const mute = text(
        "button",
        silent
          ? l("Unmute category", "取消静音")
          : l("Mute for this app", "对此应用的此类告警静音"),
        "quiet",
      );
      mute.onclick = () =>
        mark(
          mute,
          silent ? [] : items.filter((x) => token(x) === k && !x.high),
          () => {
            if (silent) muted.delete(k);
            else {
              muted.add(k);
              if (muted.size > 128) muted.delete(muted.values().next().value);
            }
          },
        );
      actions.append(mute);
    }
    row.append(text("p", action, "alert-advice"), actions);
    if (!quiet(i)) feedback?.render(row, members, tab === "expected");
    return row;
  }
  function draw(target) {
    const groups = {
      open: [],
      high: [],
      low: [],
      health: [],
      reviewed: [],
      muted: [],
      expected: [],
    };
    for (const i of items) {
      if (learn.expected(i)) groups.expected.push(i);
      else if (i.risk === "health") groups.health.push(i);
      else if (quiet(i)) groups.low.push(i);
      else if (!i.high && muted.has(token(i))) groups.muted.push(i);
      else if (reviewed.has(i.id)) groups.reviewed.push(i);
      else {
        groups.open.push(i);
        if (i.high) groups.high.push(i);
      }
    }
    groups.open.sort((a, b) => Number(b.high) - Number(a.high));
    for (const [id, bucket] of Object.entries(groups)) {
      const grouped = new Map();
      for (const i of bucket) {
        const k =
          i.kind === "repeat" && i.task != null ? "task-" + i.task : i.id;
        if (!grouped.has(k)) grouped.set(k, []);
        grouped.get(k).push(i);
      }
      groups[id] = [...grouped.values()];
    }
    if (target != null) {
      // Reveal the actual retained group without acknowledging the alert.
      for (const [name, bucket] of Object.entries(groups)) {
        const index = bucket.findIndex((group) =>
          group.some((item) => item.id === target),
        );
        if (index < 0) continue;
        tab = name;
        limit = Math.max(5, index + 1);
        break;
      }
    }
    groups.archive = inbox.map((item) => [item]);
    groups.unread = [...groups.open, ...groups.archive]
      .filter(unread)
      .sort(([a], [b]) => Number(b.high) - Number(a.high));
    groups.high.push(
      ...groups.archive.filter(([item]) => item.high && !read.has(item.id)),
    );
    const earlier = groups.archive.filter(unread).length;
    archiveNote.hidden = tab !== "archive" && !(tab === "unread" && earlier);
    archiveNote.textContent = l(
      earlier +
        " unread from earlier runs. Open the original report for evidence and any linked prompts. Mark them read here.",
      "历史监控还有 " +
        earlier +
        " 条未读。原始报告保留当时的证据和已关联的提示词，请在本页标为已读。",
    );
    showUnread(groups.unread);
    const labels = {
      open: inbox.length
        ? l("Open this run", "本轮待核查")
        : l("Open", "待核查"),
      high: l("High priority", "高优先级"),
      ...(groups.low.length
        ? { low: l("Low-risk activity", "低风险活动") }
        : {}),
      ...(groups.health.length
        ? { health: l("Runtime health", "运行健康") }
        : {}),
      reviewed: l("Reviewed", "已核查"),
      muted: l("Muted", "已静音"),
      expected: l("Expected", "符合预期"),
      unread: l("Unread", "未读"),
      ...(inbox.length ? { archive: l("Earlier runs", "历史监控") } : {}),
    };
    if (!Object.hasOwn(labels, tab)) tab = "open";
    tabs.replaceChildren();
    for (const [id, label] of Object.entries(labels)) {
      const b = button(label + " · " + groups[id].length, () => {
        tab = id;
        limit = 5;
      });
      b.dataset.filter = id;
      b.setAttribute("aria-pressed", tab === id);
      tabs.append(b);
    }
    if (groups.unread.length) {
      const all = text(
        "button",
        l("Mark all read", "全部标为已读"),
        "quiet mark-all-read",
      );
      all.onclick = () => mark(all, groups.unread.flat());
      tabs.append(all);
    }
    shortcut.firstChild.textContent = inbox.length
      ? labels.open
      : l("Open alerts", "待核查告警");
    const currentHigh = groups.open.filter(([item]) => item.high).length;
    shortcut.querySelector("b").textContent =
      groups.open.length +
      (currentHigh ? l(" · High ", " · 高优先级 ") + currentHigh : "");
    if (targets.length)
      shortcut.querySelector("b").textContent +=
        l(" · Hook only ", " · 仅 Hook ") + targets.length;
    if (earlier)
      shortcut.querySelector("b").textContent +=
        l(" · Earlier unread ", " · 历史未读 ") + earlier;
    shortcut.classList.toggle("urgent", !!groups.high.length);
    shortcut.onclick = () => {
      tab = earlier ? "unread" : "open";
      limit = 5;
      draw();
    };
    if (tab === "low" || tab === "health") {
      archiveNote.hidden = false;
      archiveNote.textContent =
        tab === "health"
          ? l(
              "Resource use and file change totals can reflect builds or other apps. These measurements do not trigger security notifications.",
              "构建或其他应用也可能导致资源升高和批量变更。这些指标不触发安全通知。",
            )
          : l(
              "These observations are kept for context. They do not add unread alerts or trigger notifications.",
              "这些活动仅供回溯，不计入未读，也不发送通知。",
            );
    }
    const rows = groups[tab];
    list.replaceChildren(...rows.slice(0, limit).map(card));
    if (!rows.length)
      list.append(
        text(
          "div",
          tab === "unread"
            ? l(
                "All caught up. Open alerts still need review.",
                "没有未读告警。已读告警仍可在「待核查」中查看。",
              )
            : tab === "open"
              ? l(
                  "No open alerts in this snapshot.",
                  "当前快照没有待核查告警。",
                )
              : l("No alerts in this filter.", "此筛选下暂无告警。"),
          "empty-review",
        ),
      );
    foot.textContent = inbox.length
      ? l(
          "This run · " +
            items.length +
            " of 100 records retained. Earlier runs · " +
            inbox.length +
            " of 256 groups retained.",
          "本轮保留 " +
            items.length +
            " 条记录（上限 100 条） · 历史监控 " +
            inbox.length +
            " 组（上限 256 组）",
        )
      : items.length +
        l(
          " records · Up to 100 per run · Repeated launches are grouped by estimated session.",
          " 条记录 · 每次运行最多保留 100 条 · 重复启动按推测会话合并。",
        );
    if (
      data.review.incomplete ||
      data.review.unavailable ||
      data.state === "Unavailable"
    )
      foot.prepend(l("Coverage interrupted. ", "采样或基线比较中断。"));
    more.hidden = rows.length <= limit;
    try {
      sessionStorage.setItem(key, JSON.stringify(save()));
    } catch {
      storage.textContent = l(
        "Tab storage unavailable. Changes reset on reload.",
        "标签页存储不可用，刷新后将重置。",
      );
    }
  }
  more.onclick = () => {
    limit += 5;
    draw();
  };
  function open(id) {
    draw(id);
    const target = list.querySelector('[data-findings~="' + id + '"]');
    if (!target) return;
    target.tabIndex = -1;
    target.classList.add("prompt-target");
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: "center" });
  }
  const params = new URLSearchParams(location.hash.slice(1));
  const finding = Number(params.get("finding"));
  if (
    !previous &&
    params.get("page") === "alerts" &&
    items.some((i) => i.id === finding)
  )
    open(finding);
  else draw();
  learn.listen(draw);
  return {
    save: () => ({ ...save(), limit, feedback: feedback?.state }),
    open,
  };
}
