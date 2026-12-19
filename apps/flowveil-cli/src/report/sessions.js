// Licensed under the Apache License, Version 2.0.
"use strict";

// Match executable paths only through the collector's digest. Labels and
// process IDs are for display, never the identity of a saved rule.
function mountLearning({ data, zh, $, text, submit }) {
  const l = (en, cn) => (zh ? cn : en);
  const rules = data.controls?.expected;
  const events = data.review?.replay?.events || [];
  const repeats = (data.review?.alerts?.items || []).filter(
    (i) => i.kind === "repeat" && i.pattern,
  );
  const eligible = new Set(repeats.map((i) => i.pattern));
  const saved = rules
    ? new Set(Object.keys(rules))
    : new Set(repeats.filter((i) => i.expected).map((i) => i.pattern));
  const protectedTasks = new Set(
    events.filter((e) => e.hint).map((e) => e.task),
  );
  const expected = (i) =>
    i.kind === "repeat" &&
    !i.high &&
    !!i.pattern &&
    !protectedTasks.has(i.task) &&
    saved.has(i.pattern);
  const patterns = new Map();
  for (const e of events) {
    if (e.baseline || e.kind !== "program" || !e.pattern || e.task == null)
      continue;
    if (!patterns.has(e.pattern))
      patterns.set(e.pattern, { event: e, tasks: new Set(), count: 0 });
    const p = patterns.get(e.pattern);
    p.tasks.add(e.task);
    p.count++;
  }
  const listeners = [];
  function button(key) {
    if (!submit || !rules || !key || (!saved.has(key) && !eligible.has(key)))
      return;
    const remove = saved.has(key);
    const b = text(
      "button",
      remove
        ? l("Forget rule", "撤销规则")
        : l("Remember as expected", "记为符合预期"),
      "quiet remember",
    );
    b.title =
      l(
        "Only repeated launches on this exact executable chain. Sampling continues.",
        "仅适用于这条可执行路径链的重复启动，采样仍会继续。",
      ) +
      " · " +
      key.slice(0, 10);
    b.onclick = () =>
      submit(b, (remove ? "forget " : "expect ") + key, () => {
        if (remove) {
          saved.delete(key);
          delete rules[key];
        } else {
          saved.add(key);
          rules[key] = Date.now();
        }
        for (const refresh of listeners) refresh();
      });
    return b;
  }
  const box = text("details", "", "known-list");
  if (data.review) $("preferences").after(box);
  box.id = "known-patterns";
  const display = (e) => e.agent + " · " + e.chain.map(([n]) => n).join(" → ");
  function draw() {
    box.replaceChildren(
      text(
        "summary",
        l("Expected launch rules", "符合预期的启动规则") + " · " + saved.size,
      ),
      text(
        "p",
        l(
          "Rules move ordinary repeat alerts to Expected across monitor restarts. Only a fingerprint of the full executable chain and the time are saved. Collection and sensitive alerts stay active.",
          "普通重复启动告警会归入“符合预期”，重启后仍生效。仅保存完整可执行路径链的指纹与时间，采样和敏感告警保持开启。",
        ),
      ),
    );
    if (!rules)
      box.append(
        text(
          "p",
          l(
            "Start with --trust-store to manage rules in a live report.",
            "启动时指定 --trust-store 即可在实时报告中管理规则。",
          ),
        ),
      );
    for (const key of saved) {
      const event =
        patterns.get(key)?.event || repeats.find((i) => i.pattern === key);
      const row = text("div", "", "launch-line");
      row.append(
        text(
          "code",
          (event
            ? display({
                ...event,
                agent:
                  event.agent && typeof event.agent === "string"
                    ? event.agent
                    : event.name,
              }) + " · "
            : "") +
            key.slice(0, 12) +
            (rules
              ? " · " +
                new Date(rules[key]).toLocaleString(zh ? "zh-CN" : "en-GB")
              : ""),
        ),
      );
      const b = button(key);
      if (b) row.append(b);
      box.append(row);
    }
  }
  draw();
  listeners.push(draw);
  return {
    button,
    expected,
    patterns,
    protectedTasks,
    display,
    saved,
    listen: (fn) => listeners.push(fn),
  };
}

function mountSessions({
  data,
  zh,
  $,
  text,
  visible,
  time,
  chainText,
  loopback,
  learn,
  previous = {},
  openActivity,
}) {
  const log = data.review?.replay;
  if (!log) return;
  if (data.review.prompts)
    mountPrompts({
      timeline: data.review.prompts,
      log,
      zh,
      $,
      text,
      chainText,
      openActivity,
    });
  const l = (en, cn) => (zh ? cn : en);
  const byTask = new Map();
  const eventIndex = new Map();
  for (const e of log.events) {
    const key = e.task ?? e.group;
    if (!byTask.has(key))
      byTask.set(key, { key, events: [], alerts: [], changes: [] });
    const session = byTask.get(key);
    session.events.push(e);
    eventIndex.set(JSON.stringify([e.at, e.chain, e.resource]), session);
  }
  const links = new Map();
  for (const item of data.review.alerts?.items || []) {
    const resource = item.kind === "linked" ? item.samples[1] : item.samples[0];
    const s =
      item.task != null
        ? byTask.get(item.task)
        : resource &&
          eventIndex.get(JSON.stringify([item.last, item.chain, resource]));
    if (!s) continue;
    s.alerts.push(item);
    links.set(item.id, s.key);
  }
  const all = [...byTask.values()].reverse();
  for (const s of all) {
    s.first = s.events[0];
    s.last = s.events.at(-1);
    s.facts = taskExplanation(s.events, l, loopback);
    s.programs = s.events.filter(
      (e) => e.kind === "program" || e.kind === "target",
    );
    s.files = s.events.filter((e) =>
      ["workspace", "outside", "file"].includes(e.kind),
    );
    s.peers = s.events.filter((e) => e.kind === "peer");
    s.sensitive = s.events.some((e) => e.hint);
    // A metadata change is only contextual evidence. Require the same path,
    // process chain and an open observation within this retained interval.
    const ids = (chain) => chain.map(([, pid]) => pid).join("/");
    const open = new Set(
      s.files
        .filter(
          (e) => e.kind === "workspace" && e.chain.every(([, pid]) => pid),
        )
        .map((e) => JSON.stringify([e.resource, ids(e.chain)])),
    );
    if (open.size)
      s.changes = (data.changes?.events || []).filter(
        (c) =>
          c.at >= s.first.at &&
          c.at <= s.last.at &&
          c.open.some((chain) =>
            open.has(JSON.stringify([c.path, ids(chain)])),
          ),
      );
  }
  all.sort((a, b) => b.last.id - a.last.id);
  const root = $("sessions");
  root.hidden = false;
  const head = text("div", "", "head"),
    tools = text("div", "", "replay-actions");
  const app = text("select", ""),
    filter = text("select", "");
  app.id = "session-app";
  filter.id = "session-filter";
  app.setAttribute("aria-label", l("Session application", "会话应用"));
  filter.setAttribute("aria-label", l("Session filter", "会话筛选"));
  app.append(new Option(l("All applications", "全部应用"), ""));
  for (const name of [...new Set(all.map((s) => s.first.agent))].sort())
    app.append(new Option(visible(name), name));
  for (const [id, label] of [
    ["all", l("All sessions", "全部会话")],
    ["alerts", l("With alerts", "有关联告警")],
    ["sensitive", l("Sensitive paths", "敏感路径")],
    ["changes", l("File changes", "文件变更")],
    ["network", l("TCP activity", "TCP 活动")],
  ])
    filter.append(new Option(label, id));
  app.value = previous.app || "";
  filter.value = previous.filter || "all";
  const count = text("h2", ""),
    reset = text("button", l("Reset view", "重置视图"), "quiet");
  tools.append(app, filter, reset);
  head.append(count, tools);
  const hint = text("p", "", "session-hint"),
    common = text("details", "", "known-list"),
    list = text("div", "", "list"),
    more = text("button", l("Show more", "查看更多"), "quiet");
  list.id = "session-list";
  common.id = "common-launches";
  root.append(head, hint, common, list, more);
  let selected = previous.selected,
    limit = previous.limit || 6,
    tab = previous.tab || "all";
  const busy = () =>
    selected != null || !!app.value || filter.value !== "all" || limit > 6;
  const date = (t) =>
    new Date(t).toLocaleDateString(zh ? "zh-CN" : "en-GB", {
      month: "short",
      day: "numeric",
    }) +
    " " +
    time(t);
  function patterns() {
    const frequent = [...learn.patterns]
      .filter(
        ([, p]) =>
          p.tasks.size >= 2 && (!app.value || p.event.agent === app.value),
      )
      .sort(
        (a, b) => b[1].tasks.size - a[1].tasks.size || b[1].count - a[1].count,
      );
    common.hidden = !frequent.length;
    common.replaceChildren(
      text(
        "summary",
        l("Recurring launch chains", "常见启动链") + " · " + frequent.length,
      ),
      text(
        "p",
        l(
          "The same executable paths appeared in multiple estimated sessions. Frequency alone never silences an alert. Only eligible repeat alerts can be saved.",
          "相同可执行路径链出现在多个推测会话中。出现频繁不会自动静音。只有符合条件的重复启动告警可以保存为规则。",
        ),
      ),
    );
    for (const [key, p] of frequent) {
      const row = text("div", "", "launch-line");
      row.append(
        text("code", learn.display(p.event)),
        text(
          "small",
          p.count +
            l(" launches in ", " 次启动，分布于 ") +
            p.tasks.size +
            l(" sessions", " 个会话"),
        ),
      );
      const b = learn.button(key);
      if (b) row.append(b);
      common.append(row);
    }
  }
  const label = {
    program: l("Launch", "启动程序"),
    target: l("Agent", "应用"),
    outside: l("Outside", "工作区外"),
    workspace: l("Workspace", "工作区内"),
    file: l("Open path", "打开路径"),
    peer: l("TCP peer", "TCP 对端"),
    change: l("Change", "变更"),
    alert: l("Alert", "告警"),
  };
  const reasons = {
    outside: l("New outside path", "工作区外新路径"),
    peer: l("Unfamiliar peer", "陌生连接"),
    repeat: l("Repeated launches", "重复启动"),
    sensitive: l("Sensitive path", "敏感路径"),
    linked: l("TCP after sensitive path", "敏感路径后出现 TCP 连接"),
  };
  function expand(s, row) {
    const body = text("div", "", "session-body"),
      bar = text("div", "", "replay-actions"),
      timeline = text("ol", "", "session-line");
    const alerts = s.alerts.map((i) => ({
      at: i.last,
      kind: "alert",
      resource:
        (reasons[i.kind] || i.kind) +
        (learn.expected(i) ? l(" · Expected", " · 符合预期") : ""),
      chain: i.chain,
    }));
    const changes = s.changes.map((c) => ({
      at: c.at,
      kind: "change",
      resource:
        (!c.before
          ? l("Added", "新增")
          : !c.after
            ? l("Removed", "移除")
            : l("Modified", "修改")) +
        " · " +
        c.path,
    }));
    const entries = [...s.events, ...changes, ...alerts].sort(
      (a, b) => a.at - b.at,
    );
    const categories = {
      all: entries,
      programs: s.programs,
      files: s.files,
      changes,
      peers: s.peers,
      alerts,
    };
    const names = {
      all: l("Timeline", "时间线"),
      programs: l("Programs", "程序"),
      files: l("Paths", "路径"),
      changes: l("Changes", "变更"),
      peers: l("TCP peers", "TCP 对端"),
      alerts: l("Alerts", "告警"),
    };
    function show(id) {
      tab = id;
      timeline.replaceChildren();
      for (const b of bar.children)
        b.setAttribute("aria-pressed", b.value === tab);
      for (const e of categories[id]) {
        const li = text(
          "li",
          "",
          e.hint || e.kind === "alert" ? "flagged" : "",
        );
        const info = text("div", "");
        info.append(text("code", e.resource));
        if (e.chain?.length) info.append(text("small", chainText(e.chain)));
        if (e.hint)
          info.append(text("strong", l("Sensitive path", "敏感路径")));
        if (e.listener)
          info.append(text("small", listenerLabel(e.listener, zh)));
        li.append(
          text("time", time(e.at)),
          text("span", label[e.kind] || e.kind),
          info,
        );
        timeline.append(li);
      }
    }
    for (const [key, value] of Object.entries(categories)) {
      const b = text("button", names[key] + " · " + value.length, "quiet");
      b.disabled = !value.length;
      b.value = key;
      b.onclick = () => show(key);
      bar.append(b);
    }
    const jump = text(
      "button",
      l("Replay key observation", "回放关键观测"),
      "quiet",
    );
    jump.onclick = () => openActivity(s.facts.proof.group);
    body.append(
      text("p", s.facts.why),
      bar,
      timeline,
      text(
        "p",
        l(
          "Changes require a matching open path and PID chain in this interval. The author is unknown. Alert links use retained evidence only.",
          "变更仅关联本时间段内打开路径与进程链匹配的记录，无法确定修改者。告警仅关联保留的证据。",
        ),
      ),
      jump,
    );
    show(categories[tab]?.length ? tab : "all");
    row.append(body);
  }
  function draw() {
    patterns();
    const shown = all.filter(
      (s) =>
        (!app.value || s.first.agent === app.value) &&
        {
          all: true,
          alerts: s.alerts.length,
          sensitive: s.sensitive,
          changes: s.changes.length,
          network: s.peers.length,
        }[filter.value],
    );
    count.textContent =
      l("Estimated sessions", "推测会话") + " · " + shown.length;
    hint.textContent =
      (data.remaining && busy()
        ? l("Refresh paused while inspecting. ", "查看期间暂停刷新。")
        : "") +
      l(
        "Grouped by process branch. A 60s idle gap, sampling interruption or 10-minute limit splits a group. Times cover observations only. Prompt boundaries are unknown.",
        "按进程分支推测，空闲超过 60 秒、采样中断或达到 10 分钟就分组。时长仅覆盖观测区间，无法识别真实对话边界。",
      ) +
      (log.total > log.events.length
        ? l(
            " Only the latest 512 events remain. Earlier activity may be missing.",
            " 仅保留最近 512 条事件，早期记录可能缺失。",
          )
        : "");
    reset.hidden = !busy();
    list.replaceChildren();
    for (const s of shown.slice(0, limit)) {
      const row = text("article", "", "session-row"),
        open = s.key === selected;
      const button = text("button", "", "session-heading");
      button.setAttribute("aria-expanded", open);
      const span = Math.round((s.last.at - s.first.at) / 1000);
      const clock = text("div", ""),
        title = text("div", ""),
        flags = text("div", "", "session-flags");
      clock.append(
        text("time", date(s.first.at)),
        text(
          "small",
          span
            ? Math.floor(span / 60) +
                l("m ", " 分 ") +
                (span % 60) +
                l("s observed", " 秒观测")
            : l("Single sample", "单次采样"),
        ),
      );
      const distinct = (a) => new Set(a.map((e) => e.resource)).size;
      title.append(
        text("b", s.facts.title),
        text(
          "small",
          s.programs.length +
            l(" launches", " 次启动") +
            " · " +
            distinct(s.files) +
            l(" paths", " 条路径") +
            " · " +
            distinct(s.peers) +
            l(" TCP peers", " 个 TCP 对端") +
            (data.changes
              ? " · " + s.changes.length + l(" changes", " 次变更")
              : ""),
        ),
      );
      if (s.sensitive) flags.append(text("strong", l("Sensitive", "敏感")));
      if (s.alerts.length)
        flags.append(text("span", s.alerts.length + l(" alerts", " 条告警")));
      button.append(clock, title, flags, text("span", open ? "−" : "+"));
      button.onclick = () => {
        selected = open ? undefined : s.key;
        tab = "all";
        draw();
      };
      row.append(button);
      if (open) expand(s, row);
      list.append(row);
    }
    if (!shown.length)
      list.append(
        text(
          "p",
          l(
            "No matching sessions in retained activity.",
            "保留的活动中暂无匹配会话。",
          ),
          "empty-review",
        ),
      );
    more.hidden = shown.length <= limit;
  }
  app.onchange = filter.onchange = () => {
    selected = undefined;
    limit = 6;
    tab = "all";
    draw();
  };
  reset.onclick = () => {
    app.value = "";
    filter.value = "all";
    app.onchange();
  };
  more.onclick = () => {
    limit += 12;
    draw();
  };
  draw();
  learn.listen(draw);
  return {
    busy,
    links,
    openPrompt(id) {
      const panel = $("prompts");
      const step = panel.querySelector('[data-observation="' + id + '"]');
      selectPromptStep(panel, step);
    },
    has: (key) => byTask.has(key),
    open(key) {
      app.value = "";
      filter.value = "all";
      selected = key;
      tab = "all";
      limit = Math.max(6, all.findIndex((s) => s.key === key) + 1);
      draw();
      list
        .querySelector('[aria-expanded="true"]')
        ?.scrollIntoView({ block: "start" });
    },
    save: () => ({
      app: app.value,
      filter: filter.value,
      selected,
      tab,
      limit,
    }),
  };
}

function selectPromptStep(panel, step) {
  if (!step) return;
  const row = step.closest("details");
  row.open = true;
  if (step.closest(".flagged-only") && !step.classList.contains("flagged"))
    row.querySelector(".prompt-filter").click();
  panel.querySelector(".prompt-selected")?.classList.remove("prompt-selected");
  step.classList.add("prompt-selected");
  if (step.tagName !== "SUMMARY") step.tabIndex = -1;
  step.focus({ preventScroll: true });
  step.scrollIntoView({ block: "center" });
}

// Only IDs issued by the agent can tie a tool call to a particular turn.
// A nearby OS observation gets a separate, explicitly tentative label.
function mountPrompts({ timeline, log, zh, $, text, chainText, openActivity }) {
  const box = $("prompts");
  box.hidden = false;
  const l = (en, cn) => (zh ? cn : en);
  const stamp = (ms) =>
    new Date(ms).toLocaleString(zh ? "zh-CN" : "en-GB", { hour12: false });
  const label =
    timeline.mode === "preview"
      ? l("Masked previews", "脱敏预览")
      : timeline.mode === "metadata"
        ? l("Metadata only", "仅元数据")
        : l("Off", "已关闭");
  const head = text("div", "", "head");
  head.append(
    text("h2", l("Prompt timeline", "提示词时间线")),
    text("span", label, "chip"),
  );
  box.append(head);
  if (!timeline.turns.length) {
    box.append(
      text(
        "p",
        timeline.mode === "off"
          ? l(
              "In the Flowveil menu, choose Prompt timeline, set up Codex or Claude Code, then choose a capture mode. No past chats are imported.",
              "在 Flowveil 菜单中选择「提示词时间线」，设置 Codex 或 Claude Code 后选择采集模式。不会导入历史对话。",
            )
          : l(
              "Waiting for a new prompt. Check /hooks in the agent if no events arrive.",
              "等待下一条提示词。若没有事件，请在 Agent 中用 /hooks 检查配置。",
            ),
        "session-hint",
      ),
    );
  } else {
    box.append(
      text(
        "p",
        l(
          "Task relevance compares the preview with tool names and observed activity using local rules. A match cannot prove intent or permission.",
          "任务相关性由本地规则比对提示词预览、工具名和观测记录。匹配结果不能证明意图或授权。",
        ),
        "session-hint",
      ),
    );
  }
  if (timeline.unmatched)
    box.append(
      text(
        "p",
        l("Unassigned hook events", "未归属的钩子事件") +
          " · " +
          timeline.unmatched,
        "session-hint",
      ),
    );
  if (!timeline.turns.length) return;
  const files = timeline.turns.flatMap((t) =>
    t.tools.filter((tool) => tool.file),
  );
  if (files.length) {
    const paired = files.filter((tool) => tool.file.observation != null).length;
    const stats = text("div", "", "file-coverage");
    for (const [label, count] of [
      [l("Tool file targets", "工具指定文件"), files.length],
      [l("Hook + OS sample", "Hook 与系统采样一致"), paired],
      [l("Hook only", "仅 Hook"), files.length - paired],
    ]) {
      const metric = text("span", label);
      metric.append(text("b", count));
      stats.append(metric);
    }
    box.append(
      stats,
      text(
        "p",
        l(
          "Counts include pending and failed requests. Fast opens can fall between samples. Even a matching open path cannot confirm a read or write.",
          "按工具请求次数统计，含待返回和失败的请求。短暂打开可能落在两次采样之间。即使系统看到文件打开，也无法确认读写。",
        ),
        "session-hint",
      ),
    );
  } else if (
    timeline.mode === "preview" &&
    timeline.turns.some((t) => t.tools.length)
  ) {
    box.append(
      text(
        "p",
        l(
          "No tool paths retained. Flowveil needs a sampled agent and a supported single-file request. Excluded paths and complex commands are skipped.",
          "尚未保留工具路径。需要先采样到 Agent，并收到支持的单文件请求。白名单路径和复杂命令会跳过。",
        ),
        "session-hint",
      ),
    );
  }
  const events = new Map(log.events.map((e) => [e.id, e]));
  const list = text("div", "", "list");
  box.append(list);
  for (const t of timeline.turns) {
    const row = text("details", ""),
      title = text("summary", ""),
      info = text("div", "");
    title.dataset.observation = "turn-" + t.number;
    const agent = t.agent === "codex" ? "Codex" : "Claude Code";
    const name = t.redacted
      ? l(
          "Preview withheld · possible private data",
          "可能含有隐私信息，已隐藏预览",
        )
      : t.preview || l("Prompt text not saved", "未保存提示词内容");
    const tools = t.tools.map((tool, index) => ({ at: tool.at, tool, index }));
    const signals = t.links
      .map(([id, basis]) => ({ event: events.get(id), basis }))
      .filter((x) => x.event)
      .map((x) => ({ ...x, at: x.event.at }));
    // A paired sample is displayed on its tool step so a single sensitive
    // target is counted once and replay still links to the precise step.
    const pairedIds = new Set(tools.map(({ tool }) => tool.file?.observation));
    const entries = [
      ...tools,
      ...signals.filter(({ event }) => !pairedIds.has(event.id)),
    ]
      .sort((a, b) => a.at - b.at)
      .map((step) => ({
        ...step,
        assessment: assessRelevance(
          t.preview,
          events.has(step.tool?.file?.observation)
            ? {
                event: events.get(step.tool.file.observation),
                basis: "process",
              }
            : step,
          zh,
        ),
      }));
    const needsReview = ({ assessment }) =>
      ["priority", "review", "weak"].includes(assessment.level);
    const flagged = entries.filter(needsReview);
    info.append(
      text(
        "small",
        agent +
          "  ·  " +
          l("Session ", "会话 ") +
          t.session_number +
          "  /  #" +
          t.number +
          "  ·  " +
          stamp(t.at),
      ),
      text("b", name),
    );
    const highlight = promptHighlight(entries, zh);
    const jump = text("button", l("View evidence ↓", "查看依据 ↓"));
    if (highlight) {
      const line = text("div", "", "turn-highlight");
      line.dataset.level = highlight.step.assessment.level;
      line.append(
        text("strong", highlight.source),
        text("span", highlight.message),
        jump,
      );
      info.append(line);
    } else {
      info.append(
        text(
          "p",
          t.links.length
            ? l(
                "Linked observations have expired.",
                "关联的观测已超出回放保留范围。",
              )
            : l("No linked activity recorded.", "暂无关联的活动记录。"),
        ),
      );
    }
    title.append(
      info,
      text(
        "span",
        l("Tools ", "工具 ") +
          tools.length +
          " · " +
          l("Observations ", "观测 ") +
          signals.length,
      ),
    );
    if (flagged.length) {
      const count = text(
        "span",
        l("Review ", "待核对 ") + flagged.length,
        "prompt-review",
      );
      title.append(count);
    }
    row.append(title);
    const steps = text("div", "", "prompt-steps");
    if (flagged.length && flagged.length < entries.length) {
      const filter = text(
        "button",
        l("Review only", "只看待核对项"),
        "quiet prompt-filter",
      );
      filter.setAttribute("aria-pressed", "false");
      filter.onclick = () => {
        const on = steps.classList.toggle("flagged-only");
        filter.setAttribute("aria-pressed", String(on));
        filter.textContent = on
          ? l("Show all", "显示全部")
          : l("Review only", "只看待核对项");
      };
      steps.append(filter);
    }
    for (const step of entries) {
      const { at, event, basis, tool, assessment } = step;
      const item = text("div", "", "prompt-step");
      if (step === highlight.step) {
        jump.onclick = (event) => {
          event.preventDefault();
          selectPromptStep(box, item);
        };
      }
      if (needsReview(step)) item.classList.add("flagged");
      const kind = tool
        ? tool.exact
          ? l("Turn ID", "轮次 ID 匹配")
          : l("Session estimate", "按会话推测")
        : basis === "process"
          ? l("Process tree · estimate", "进程链 · 推测")
          : l("Time only · estimate", "仅时间接近 · 推测");
      const badge = text("small", kind, tool?.exact ? "exact" : "estimate");
      item.append(text("time", stamp(at)), badge);
      const body = text("div", "");
      if (tool) {
        const status =
          tool.result === "returned"
            ? l(" · returned", " · 已返回")
            : tool.result === "failed"
              ? l(" · failed", " · 失败")
              : l(" · requested", " · 已请求");
        body.append(text("b", tool.name), text("small", status));
        if (tool.file) {
          item.dataset.observation = hookStepId(t, step.index);
          const paired = tool.file.observation != null;
          const source = paired
            ? l("Hook + OS sample", "Hook 与系统采样一致")
            : l("Hook only", "仅 Hook");
          const origin =
            tool.name === "Bash"
              ? l("Command operand", "命令指定路径")
              : l("Tool target", "工具指定路径");
          body.append(
            text("code", tool.file.path),
            text(
              "small",
              source + " · " + origin,
              paired ? "exact" : "estimate",
            ),
          );
          const observed = events.get(tool.file.observation);
          if (observed) {
            item.dataset.observation = observed.id;
            body.append(
              text(
                "small",
                stamp(observed.at) + " · " + chainText(observed.chain),
                "paired-process",
              ),
            );
            const replay = text("button", l("Replay", "回放"), "quiet");
            replay.onclick = () => openActivity(observed.group);
            item.append(body, replay);
          } else if (paired) {
            body.append(
              text(
                "small",
                l("Replay expired", "原始回放已过期"),
                "paired-process",
              ),
            );
          }
        }
      } else {
        const kind =
          event.kind === "peer"
            ? l("TCP peer", "TCP 对端")
            : ["target", "program"].includes(event.kind)
              ? l("Process", "进程")
              : l("Open file", "文件处于打开状态");
        const button = text("button", l("Replay", "回放"), "quiet");
        item.dataset.observation = event.id;
        button.onclick = () => openActivity(event.group);
        body.append(
          text("small", kind + " · " + chainText(event.chain)),
          text("code", event.resource),
        );
        item.append(body, button);
      }
      if (!body.parentNode) item.append(body);
      const note = text("div", "", "relevance");
      note.dataset.level = assessment.level;
      note.append(
        text("strong", assessment.label),
        text("span", assessment.reason),
      );
      body.append(note);
      steps.append(item);
    }
    if (!tools.length)
      steps.append(
        text(
          "p",
          l("No matching tool calls received.", "尚未收到匹配的工具调用。"),
        ),
      );
    if (signals.length < t.links.length)
      steps.append(
        text(
          "p",
          l(
            "Some older observations have left the replay window.",
            "部分旧记录已超出回放保留范围。",
          ),
        ),
      );
    steps.append(
      text(
        "small",
        t.ended
          ? l("End event · ", "结束事件 · ") + stamp(t.ended)
          : l("No end event received", "未收到结束事件"),
      ),
    );
    row.append(steps);
    list.append(row);
  }
}
