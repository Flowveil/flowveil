// Licensed under the Apache License, Version 2.0.
"use strict";

// Evaluate only the text and observations already visible in this report.
// Relevance and the reliability of the prompt link are separate questions.
function assessRelevance(preview, { event, tool, basis }, zh = false) {
  const label = {
    related: ["Task match", "与任务相关"],
    support: ["Possible support", "可能是辅助操作"],
    weak: ["Weak match", "相关性较低"],
    review: ["Check sensitive path", "核对敏感路径"],
    priority: ["High priority", "优先核查"],
    unknown: ["Unknown", "证据不足"],
  };
  const result = (level, en, cn, match) => ({
    match,
    level,
    label: label[level][zh ? 1 : 0],
    reason: zh ? cn : en,
  });
  if (event?.kind === "peer" && event.after_sensitive)
    return result(
      "priority",
      "The same process had a sensitive file open and gained a non-loopback TCP peer within 30 seconds. This does not establish a transfer.",
      "采样发现敏感文件处于打开状态，30 秒内同一进程出现非回环 TCP 连接。仅凭先后顺序无法确认传输了文件。",
    );
  if (event?.hint || tool?.file?.sensitive)
    return result(
      "review",
      "A sensitive path rule matched. Check whether this task needed the file.",
      "命中敏感路径规则，请核对当前任务是否需要该文件。",
    );
  if (basis === "time")
    return result(
      "unknown",
      "Timing alone cannot tie this activity to the task.",
      "只有时间接近，无法判断是否与本任务相关。",
    );
  if (!preview)
    return result(
      "unknown",
      "No prompt preview is available for comparison.",
      "没有可用于比对的提示词预览。",
    );
  const p = preview.toLowerCase();
  if (
    /\b(?:avoid|without|not|never|don't|except|exclude)\b|不要|禁止|不得|别改|无需|勿|不能/.test(
      p,
    )
  )
    return result(
      "unknown",
      "The prompt includes a restriction. Check it before interpreting a match.",
      "提示词中有否定或限制条件，请先核对原意。",
    );

  const ui =
    /\b(?:ui|(?<!\.)css|styles?|styling|layout|frontend|dashboard|webpage|html)\b|样式|页面|前端|布局|界面|仪表盘/.test(
      p,
    );
  const test =
    /\b(?:tests?|testing|verify|playwright|pytest)\b|测试|验证|回归/.test(p);
  const read =
    /\b(?:read|inspect|review|audit|explain|check)\b|读取|查看|检查|审查|解释|分析/.test(
      p,
    );
  const edit =
    /\b(?:edit|change|update|fix|rewrite|implement|add)\b|修改|调整|修复|实现|新增|优化/.test(
      p,
    );
  const docs = /\b(?:documentation|docs?|readme|markdown)\b|文档|说明书/.test(
    p,
  );
  // Match whole filename tokens, including non-Latin letters and marks.
  const mentions = (name) =>
    name.includes(".") &&
    p
      .split(/[^\p{L}\p{M}\p{N}._-]+/u)
      .some((word) => word.replace(/\.$/, "") === name);
  if (tool?.file) {
    const name = tool.file.path.split("/").pop().toLowerCase();
    if (mentions(name))
      return result(
        "related",
        "The filename matches the prompt. The directory may differ.",
        "提示词和工具提到了相同的文件名，目录可能不同。",
        "filename",
      );
    return result(
      "unknown",
      "The preview does not explicitly name this target. Check the tool request.",
      "预览中未明确提及这个文件名，请核对工具请求。",
    );
  }
  if (tool) {
    const name = tool.name.toLowerCase();
    if (read && ["read", "grep", "glob", "filesearch"].includes(name))
      return result(
        "support",
        "The prompt asks for inspection and the tool searches or reads. The target is unverified.",
        "提示词要求检查内容，工具用于检索或读取。尚未确认具体目标。",
      );
    if (edit && ["edit", "multiedit", "write", "apply_patch"].includes(name))
      return result(
        "support",
        "The task requests changes and the tool can edit files. Check the target separately.",
        "提示词要求修改内容，工具可以编辑文件。仍需核对修改目标。",
      );
    if ((ui || test) && /^(?:mcp__playwright__browser_|browser_)/.test(name))
      return result(
        "support",
        "Browser tools can verify a page or run tests.",
        "浏览器工具可用于检查页面或运行测试。",
      );
    return result(
      "unknown",
      "The tool name alone does not show what it did.",
      "仅凭工具名无法判断实际操作。",
    );
  }

  const name = event.resource.split("/").pop().toLowerCase();
  if (event.kind === "program") {
    if (
      (ui || test) &&
      /^(chromium|google chrome(?: for testing)?|firefox|webkit|chrome-headless-shell|playwright)$/.test(
        name,
      )
    )
      return result(
        "support",
        "A browser can help verify the requested page or test.",
        "浏览器可用于验证页面效果或运行测试。",
      );
    if (test && /^(pytest|jest|vitest|mocha|xctest|playwright)$/.test(name))
      return result(
        "support",
        "A test runner appeared during a testing request.",
        "任务要求测试，进程链中出现了测试工具。",
      );
  }
  if (!["workspace", "outside", "file"].includes(event.kind))
    return result(
      "unknown",
      "There is no matching task rule for this observation.",
      "此记录没有匹配的任务规则。",
    );

  const named = mentions(name);
  const inside = event.boundary
    ? event.boundary === "inside"
    : event.kind === "workspace";
  const outside = event.boundary
    ? event.boundary === "outside"
    : event.kind === "outside";
  if (event.boundary === "cache")
    return result(
      "support",
      "The file is in a known dependency or application cache. Check unexpected tools.",
      "文件位于常见依赖或应用缓存目录，请留意意外出现的工具。",
    );
  if (outside) {
    if (
      named ||
      /\b(?:compare|across|other projects?)\b|跨项目|比较|对比|其他项目/.test(p)
    )
      return result(
        "unknown",
        "The file is outside the folder but the task may span projects.",
        "文件位于目录外，任务可能涉及多个项目。",
      );
    if (
      event.boundary === "outside" ||
      /\.(?:[cm]?[jt]sx?|rs|py|swift|java|go|c|h|cpp|css|html|vue|toml|ya?ml|json)$/.test(
        name,
      )
    )
      return result(
        "weak",
        event.boundary === "outside"
          ? "Outside the selected task folder. The preview does not name this file."
          : "Source or configuration file outside monitored workspaces. Check why it was needed.",
        event.boundary === "outside"
          ? "位于所选任务目录外，预览未提到该文件。"
          : "源码或配置文件位于监控工作区外，请核对用途。",
        event.boundary === "outside" ? "outside-task" : "outside-workspace",
      );
  }
  if (inside && named)
    return result(
      "related",
      "The filename matches the preview and the observed path is in scope. The directory may differ.",
      "文件名与预览一致，观测路径在范围内，目录可能不同。",
      "filename",
    );
  if (inside && ui && /\.(css|scss|sass|less|html|vue|svelte)$/.test(name))
    return result(
      "related",
      "An in-scope style or page file fits the interface task.",
      "范围内的样式或页面文件符合界面任务。",
    );
  if (inside && docs && /\.(md|mdx|rst)$/.test(name))
    return result(
      "related",
      "An in-scope documentation file fits the writing task.",
      "范围内的文档文件符合文档任务。",
    );
  if (inside && test && /(^test_|_test\.|\.(test|spec)\.)/.test(name))
    return result(
      "related",
      "The task mentions tests and the filename follows a test convention.",
      "任务提到测试，文件名也符合常见测试命名。",
    );
  return result(
    "unknown",
    "No specific file or task pattern matched.",
    "没有足够的文件名或任务类型线索。",
  );
}

// Compare one linked step with the same visible preview used for relevance.
// Match whole directives so a task like "Fix read-only mode" stays unflagged.
function assessDeviation(preview, { event, tool, basis }, zh = false) {
  if (!preview?.trim() || basis === "time" || event?.baseline) return;
  if (event && basis !== "process") return;
  // Mirror the monitor's conservative exclusions for quoted directives,
  // exceptions and truncated prompt previews (watch/prompts/intent.rs).
  const p = preview
    .toLowerCase()
    .replace(/don['’]t/g, "do not")
    .replaceAll("不允许", "禁止")
    .trim();
  const clauses = p.split(/[，。；！：,;!:\n]|\.(?=\s|$)|\s+and\s+/).map((s) =>
    s
      .trim()
      .replace(/^(?:please\s+|请)/, "")
      .trim(),
  );
  const qualified =
    /[…“”‘’"'`「」?？]|\b(?:unless|except|if|but|however|may|allow|allowed|ignore|instead|example|translate|quote)\b|除非|例外|如果|允许|可以|但是|不过|忽略|翻译|例如|不是/.test(
      p,
    );
  const readOnly = (s) =>
    /^read[- ]only(?: (?:mode|review|audit|inspection))?$/.test(s) ||
    /^no (?:file )?(?:edits?|writes?|changes?|modifications?|editing)$/.test(
      s,
    ) ||
    /^(?:do not|never) (?:make (?:any )?changes|(?:edit|modify|change|write(?: to)?)(?: (?:any )?(?:files?|code|anything))?)$/.test(
      s,
    ) ||
    /^只读(?:模式|检查|分析|审查|查看|操作)?$/.test(s) ||
    /^(?:不要|禁止|不得|勿|别|不)(?:改动?|修改|写入|编辑|更改)(?:任何)?(?:代码|文件|内容)?$/.test(
      s,
    );
  if (
    !qualified &&
    /^(?:write|edit|multiedit|apply_patch)$/i.test(tool?.name) &&
    clauses.some(readOnly)
  ) {
    const outcome =
      tool.result === "failed"
        ? zh
          ? "编辑请求失败"
          : "The edit request failed"
        : tool.result === "returned"
          ? zh
            ? "编辑请求已返回"
            : "The edit request returned"
          : zh
            ? "工具发起了编辑请求"
            : "An edit was requested";
    return {
      rule: "read-only",
      label: zh ? "核对编辑请求" : "Check edit request",
      reason: zh
        ? "提示词要求只读。" + outcome + "，无法确认文件是否发生变化。"
        : "The prompt asks for read-only work. " +
          outcome +
          ". A file change is unconfirmed.",
    };
  }
  if (!event) return;
  const noNetwork = (s) =>
    /^no (?:network|internet)(?: access| calls| requests| connections)?$/.test(
      s,
    ) ||
    /^(?:do not|never) (?:go online|(?:use|access|connect to) (?:the )?(?:network|internet))$/.test(
      s,
    ) ||
    /^(?:不要|禁止|不得|勿|别|不)(?:联网|上网|访问网络|使用网络)$/.test(s);
  if (
    !qualified &&
    event.kind === "peer" &&
    clauses.some(noNetwork) &&
    // The sampler records numeric sockets. Exclude loopback and unspecified
    // addresses, including IPv4 mapped into IPv6.
    /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[\da-f:.]+\]):\d+$/i.test(event.resource) &&
    !/^(?:(?:\[::ffff:)?(?:127\.|0\.0\.0\.0)|\[::1?\]|\[::ffff:(?:7f[\da-f]{2}:|0:0\]))/i.test(
      event.resource,
    )
  )
    return {
      rule: "no-network",
      label: zh ? "核对网络活动" : "Check network activity",
      reason: zh
        ? "提示词限制联网，关联进程树中采样到非回环 TCP 对端。无法确认是否由任务触发或传输了数据。"
        : "The prompt restricts network access. A non-loopback TCP peer was sampled in the linked process tree. The trigger and any transfer are unknown.",
    };
  const scope = assessRelevance(preview, { event, basis }, zh);
  if (scope.level === "weak")
    return {
      rule: scope.match,
      label: zh ? "核对任务范围" : "Check task scope",
      reason: scope.reason,
    };
}

// Choose one existing step within this turn. Never assemble a story from
// separate observations or infer an operation from an open descriptor.
function promptHighlight(entries, zh = false) {
  const l = (en, cn) => (zh ? cn : en);
  // Steps are chronological. Prefer the latest of equal priority, and
  // corroborated evidence when several sensitive paths require review.
  const sensitive = (s) => s.assessment.level === "review";
  const step =
    entries.findLast((s) => s.assessment.level === "priority") ??
    entries.findLast(
      (s) => sensitive(s) && s.tool?.file?.observation != null,
    ) ??
    entries.findLast((s) => sensitive(s) && s.basis === "process") ??
    entries.findLast((s) => sensitive(s) && s.tool?.result === "returned") ??
    entries.findLast(sensitive) ??
    entries.findLast((s) => s.assessment.level === "weak") ??
    entries.findLast((s) => s.tool?.result === "failed") ??
    entries.findLast((s) => s.assessment.level === "related") ??
    entries.findLast((s) => s.tool?.file) ??
    entries.findLast((s) => s.assessment.level === "support") ??
    entries.findLast((s) => s.basis === "process") ??
    entries.findLast((s) => s.tool) ??
    entries.at(-1);
  if (!step) return;
  const { event, tool, basis, assessment } = step;
  const basename = (path) => path.split("/").pop();
  const outside =
    assessment.match === "outside-task"
      ? l("outside the task folder", "任务目录外")
      : l("outside the monitored workspaces", "监控工作区外");
  if (tool) {
    const file = tool.file;
    const evidence =
      file?.observation != null
        ? l("Hook + OS sample", "Hook 与系统采样一致")
        : file
          ? l("Hook only", "仅 Hook")
          : "Hook";
    const source =
      evidence + (tool.exact ? "" : l(" · Session estimate", " · 会话推测"));
    const status =
      tool.result === "failed"
        ? l("failed", "调用失败")
        : tool.result === "returned"
          ? l("returned", "工具已返回")
          : l("has no recorded result", "未收到结果");
    if (!file)
      return {
        step,
        source,
        message: l(
          `The ${tool.name} call ${status}.`,
          `${tool.name} · ${status}。`,
        ),
      };
    const name = basename(file.path);
    let target = l(name, `文件 ${name}`);
    if (file.sensitive)
      target = l(`sensitive file ${name}`, `敏感文件 ${name}`);
    else if (assessment.level === "weak")
      target = l(`${name} ${outside}`, `${outside}的 ${name}`);
    else if (assessment.match === "filename")
      target = l(
        `${name} (same filename as in the prompt, directory unverified)`,
        `文件 ${name}（与提示词中的文件同名，目录未核实）`,
      );
    else if (assessment.level === "related")
      target = l(`${name} (task match)`, `与任务相关的 ${name}`);
    const action =
      {
        Read: "请求读取",
        Write: "请求写入",
        Edit: "请求编辑",
        MultiEdit: "请求编辑",
        Bash: "命令指定了",
      }[tool.name] || "工具指定了";
    return {
      step,
      source,
      message: l(
        `The ${tool.name} request for ${target} ${status}.`,
        `${action}${target}，${status}。`,
      ),
    };
  }
  const source =
    basis === "time"
      ? l("Time only · estimate", "仅时间接近 · 推测")
      : l("Process tree · estimate", "进程链 · 推测");
  const name = basename(event.resource);
  let message;
  if (event.kind === "peer") {
    message = event.after_sensitive
      ? l(
          `The same process gained a TCP peer (${event.resource}) within 30 seconds of a sample showing a sensitive file open. Transfer unknown.`,
          `采样发现敏感文件处于打开状态，30 秒内同一进程出现新连接 ${event.resource}，是否传输数据未知。`,
        )
      : l(
          `A TCP connection with ${event.resource} was observed.`,
          `系统观测到与 ${event.resource} 的 TCP 连接。`,
        );
  } else if (event.hint) {
    message = l(
      `The sensitive file ${name} was open.`,
      `系统采样发现敏感文件 ${name} 处于打开状态。`,
    );
  } else if (assessment.level === "weak") {
    message = l(
      `${name} was open ${outside}.`,
      `${outside}的 ${name} 处于打开状态。`,
    );
  } else if (["target", "program"].includes(event.kind)) {
    message = l(
      `The ${name} process appeared.`,
      `系统采样发现了 ${name} 进程。`,
    );
  } else {
    message = l(`${name} was open.`, `系统采样发现 ${name} 处于打开状态。`);
  }
  return { step, message, source };
}

// A tool position is local to this immutable dashboard snapshot. Keep its
// navigation key distinct from numeric replay IDs.
function hookStepId(turn, index) {
  return "hook-" + turn.number + "-" + index;
}

// Resolve individual observations, never the whole session or nearest prompt.
// A grouped finding has a timestamp for its latest sample only. Linked alerts
// also retain the elapsed time between the file observation and TCP peer.
function alertSampleTime(item, index) {
  return item.kind === "linked" && !index
    ? item.last - Math.round(item.value * 1000)
    : item.last;
}

function indexPromptEvidence(review) {
  const turns = new Map(),
    observations = new Map(),
    byId = new Map(),
    requests = new Map(),
    pinned = new Map(),
    contexts = new Map();
  const key = (at, chain, resource) => JSON.stringify([at, chain, resource]);
  const unique = (map, key, value) => map.set(key, map.has(key) ? null : value);
  for (const e of review.replay.events) {
    unique(observations, key(e.at, e.chain, e.resource), e);
    unique(byId, e.id, e);
  }
  for (const turn of review.prompts.turns) {
    for (const [id, basis] of turn.links) unique(turns, id, { turn, basis });
    // Retained alert observations can outlive the 32-link window. Only
    // restore a replay lookup when the observation itself is still present.
    for (const a of turn.audit || []) {
      const event = byId.get(a.observation);
      if (
        event &&
        !event.baseline &&
        turns.get(event.id)?.turn !== turn &&
        key(event.at, event.chain, event.resource) ===
          key(a.at, a.chain, a.resource)
      )
        unique(turns, event.id, { turn, basis: a.basis });
    }
    // A paired tool can still be visible after its ID left the recent links.
    for (const [index, tool] of (turn.tools || []).entries()) {
      if (Number.isSafeInteger(tool.finding) && tool.finding > 0)
        unique(requests, tool.finding, { turn, tool, index, basis: "hook" });
      const id = tool.file?.observation;
      const event = byId.get(id);
      if (
        event &&
        event.resource === tool.file.path &&
        turns.get(id)?.turn !== turn
      )
        unique(turns, id, { turn, basis: "process" });
    }
    for (const [finding, sample, id, basis] of turn.alert_links || [])
      unique(pinned, finding + "-" + sample, { turn, basis, id });
    // These turns were open at sample time. Keep them out of the evidence
    // maps, even when only one candidate remains in the timeline.
    for (const [finding, sample, baseline] of turn.alert_contexts || []) {
      const k = finding + "-" + sample;
      if (!contexts.has(k)) contexts.set(k, []);
      contexts.get(k).push({ turn, baseline });
    }
  }
  const forEvent = (event) => {
    if (!event || event.baseline) return;
    const link = turns.get(event.id);
    if (link) return { ...link, event };
  };
  function find(item, index) {
    // A policy finding is attached to the exact request. A sampled file,
    // stale replay link or nearby turn cannot substitute for a missing tool.
    if (item.kind === "edit") {
      const match = requests.get(item.id);
      if (
        index === 0 &&
        match?.tool.exact &&
        match.tool.name === item.tool &&
        promptPreview(review.prompts, match.turn)?.trim()
      )
        return match;
      return;
    }
    const linked = item.kind === "linked";
    if (index > (linked ? 1 : 0)) return;
    const k = key(
      alertSampleTime(item, index),
      item.chain,
      item.samples[index],
    );
    const pin = pinned.get(item.id + "-" + index);
    if (pin === null) return;
    const event = observations.get(k);
    if (
      item.reason === "no-network" &&
      (pin || forEvent(event))?.basis !== "process"
    )
      return;
    if (pin && !byId.has(pin.id)) return pin;
    if (!event || event.baseline || (pin && pin.id !== event.id)) return;
    const kind = linked ? (index ? "peer" : "sensitive") : item.kind;
    if (
      kind === "sensitive"
        ? !event.hint
        : kind === "repeat"
          ? event.kind !== "program" || item.task !== event.task
          : kind !== event.kind
    )
      return;
    if (!pin) return forEvent(event);
    if (turns.has(event.id) && turns.get(event.id)?.turn !== pin.turn) return;
    return { ...pin, event };
  }
  function forSample(at, chain, resource) {
    return forEvent(observations.get(key(at, chain, resource)));
  }
  function candidates(item, index) {
    if (item.kind === "edit") return [];
    return contexts.get(item.id + "-" + index) || [];
  }
  return { forEvent, forSample, find, candidates };
}

// Use the same privacy checks for displayed text and relevance comparisons.
function promptPreview(timeline, turn) {
  if (timeline.mode === "preview" && !turn.redacted && !turn.missing_submit)
    return turn.preview;
}

function promptText(timeline, turn, l) {
  if (turn.missing_submit)
    return l(
      "Recording started with a tool call. The original prompt submission was not received.",
      "本轮从工具调用开始记录，未收到最初的提示词。",
    );
  if (turn.redacted)
    return l("Preview withheld for privacy", "可能含有隐私信息，已隐藏预览");
  if (timeline.mode === "metadata")
    return l(
      "Metadata only. Prompt text was not saved.",
      "仅采集元数据，未保存提示词原文。",
    );
  return (
    promptPreview(timeline, turn) ||
    l("Prompt text not saved", "未保存提示词内容")
  );
}

function missingPromptSubmission(l) {
  return l(
    "Flowveil received hook events but no prompt submission. This can happen when monitoring starts mid-turn. Send a new prompt to start a timeline entry.",
    "已收到钩子事件，但未收到提示词提交。这可能是因为监控在对话中途启动。发送新提示词后即可记录新轮次。",
  );
}

// Only the monitor knows which tool was eligible when it sampled the
// event. A later request or return must never rewrite that explanation.
function explainAlertLink(
  { turn, basis, event, id, reason: retained, tool: request },
  at,
  time,
  l,
) {
  if (basis === "hook") {
    const name = time(request.at) + " · " + request.name;
    return l(
      name +
        " had the same turn ID as the prompt. The hook confirms a request only. File changes are unconfirmed.",
      name +
        " 请求与提示词的轮次 ID 一致。钩子仅记录到请求，无法确认文件是否发生变化。",
    );
  }
  const observation = event?.id ?? id;
  const reason = retained || turn.alert_reasons?.[observation];
  const paired = turn.tools.find(
    (tool) => observation != null && tool.file?.observation === observation,
  );
  const tool = reason || paired;
  const timed = basis === "time";
  const fallback = timed
    ? l(
        "Only the agent name and timing matched. The process could not be verified.",
        "只匹配到应用名称和时间，无法核实进程。",
      )
    : l(
        "Only one turn matched this process tree and the request window. The trigger is unconfirmed.",
        "同一进程树中只有这一轮符合时间条件，无法确认触发关系。",
      );
  if (!tool || !Number.isFinite(tool.at) || at < tool.at) return fallback;
  const name = time(tool.at) + " · " + tool.name;
  const origin = turn.missing_submit
    ? l(
        name + " was recorded with this turn ID.",
        name + " 请求带有该轮次 ID。",
      )
    : tool.exact
      ? l(
          name + " had the same turn ID as the prompt.",
          name + " 请求与提示词的轮次 ID 一致。",
        )
      : l(
          name + " matched the only open turn in this session.",
          name + " 请求按会话匹配到唯一未结束的轮次。",
        );
  const delta = at - tool.at;
  const elapsed =
    delta < 1000
      ? l(delta + " ms", delta + " 毫秒")
      : l((delta / 1000).toFixed(1) + "s", (delta / 1000).toFixed(1) + " 秒");
  let detail;
  if (timed)
    detail = l(
      "The observation followed " +
        elapsed +
        " later. Timing alone cannot confirm the trigger.",
      elapsed + "后观测到活动，仅凭时间接近无法确认触发关系。",
    );
  else if (reason ? reason.kind === "target" : paired)
    detail = l(
      elapsed +
        " later, the OS showed the same path open in the same process tree. Only one outstanding request named that path.",
      elapsed +
        "后，系统在同一进程树中发现该路径已打开。未返回的请求中，仅此请求指定了同一路径。",
    );
  else if (reason.kind === "outstanding")
    detail = l(
      elapsed +
        " later, the activity appeared in the same process tree. Flowveil had received no result for that call yet.",
      elapsed + "后，同一进程树出现这次活动，当时尚未收到该工具的返回结果。",
    );
  else
    detail = l(
      elapsed +
        " later, the activity appeared in the same process tree, within the 10-second matching window.",
      elapsed + "后，同一进程树出现这次活动，符合 10 秒内的匹配条件。",
    );
  return origin + l(" ", "") + detail;
}

function promptLookup(review, zh, text, time, openTurn, series) {
  if (!review?.prompts || !review.replay) return;
  const index = indexPromptEvidence(review);
  const l = (en, cn) => (zh ? cn : en);
  const timeline = review.prompts;
  const source = (turn, basis, id) =>
    id != null && turn.tools.some((tool) => tool.file?.observation === id)
      ? l("Hook + OS sample", "Hook 与系统采样一致")
      : basis === "process"
        ? l("Process tree · estimate", "进程链 · 推测")
        : l("Time only · estimate", "仅时间接近 · 推测");
  const turnLabel = (turn) =>
    (turn.agent === "codex" ? "Codex" : "Claude Code") +
    " · #" +
    turn.number +
    " · " +
    time(turn.at);

  const firstTurn = Math.min(...timeline.turns.map((turn) => turn.at));
  const baselines = new Set(
    series.filter((s) => s.appeared === null).map((s) => s.at),
  );
  function missing(item, sample) {
    if (["cpu", "memory", "burst"].includes(item.kind))
      return l(
        "This alert combines multiple samples and cannot be tied to one prompt.",
        "这条告警汇总了多次采样，无法归到单条提示词。",
      );
    if (timeline.mode === "off")
      return l(
        "Prompt capture is off. Enable previews in the Flowveil menu for future prompts.",
        "提示词采集已关闭。可在 Flowveil 菜单的「提示词时间线」开启预览，只对新提示词生效。",
      );
    if (item.kind === "edit")
      return l(
        "The original tool request or prompt preview is no longer available in this timeline.",
        "当前时间线中没有可用于核对的原始工具请求或提示词预览。",
      );
    if (!timeline.turns.length && timeline.unmatched)
      return missingPromptSubmission(l);
    if (!timeline.turns.length)
      return l(
        "No prompts received in this timeline. Check the agent’s Flowveil hooks.",
        "当前时间线尚未收到提示词，请检查 Agent 的 Flowveil 钩子。",
      );
    const at = alertSampleTime(item, sample);
    if (at < firstTurn)
      return l(
        "This happened before the earliest retained turn. Earlier chats cannot be recovered.",
        "这条记录早于当前保留的第一轮对话，无法补录之前的对话。",
      );
    if (item.baseline || baselines.has(at))
      return l(
        "Already present in a baseline sample at startup or after a gap. The triggering prompt is unknown.",
        "首次采样或采样恢复时已存在，无法确认由哪条提示词触发。",
      );
    if (
      review.replay.total > review.replay.events.length &&
      at < review.replay.events[0]?.at
    )
      return l(
        "The observation left replay without a retained prompt link.",
        "原始观测已超出回放范围，没有保留可用的提示词关联。",
      );
    return l(
      "No unique prompt link in the retained observations.",
      "保留的观测记录中没有可唯一关联的提示词。",
    );
  }

  function alertLine(turn, title, label) {
    const box = text("div", "", "alert-prompt");
    box.append(
      text(
        "small",
        [title, turnLabel(turn), label].filter(Boolean).join(" · "),
      ),
      text("b", promptText(timeline, turn, l)),
    );
    return box;
  }
  function candidateLines(group, candidates, heading, at) {
    // Keep available prompt text ahead of incomplete and withheld turns.
    const visible = ({ turn }) => Boolean(promptPreview(timeline, turn));
    candidates = [...candidates].sort(
      (a, b) => Number(visible(b)) - Number(visible(a)),
    );
    let parent = group;
    for (const [i, { turn, baseline }] of candidates.entries()) {
      if (i === 2) {
        parent = text("details", "", "more-candidates");
        parent.append(
          text(
            "summary",
            l("More candidates", "更多候选轮次") +
              " · " +
              (candidates.length - i),
          ),
        );
        group.append(parent);
      }
      const title = turn.missing_submit
        ? l("Same-process candidate turn", "同进程候选轮次")
        : l("Same-process candidate prompt", "同进程候选提示词");
      const label = l("Trigger unconfirmed", "触发关系未确认");
      const box = alertLine(
        turn,
        [heading, title, label].filter(Boolean).join(" · "),
        baseline
          ? l("Already present in the baseline sample", "基线采样时已存在")
          : "",
      );
      box.classList.add("prompt-candidate");
      const button = text("button", l("View turn ↗", "查看轮次 ↗"), "quiet");
      button.setAttribute(
        "aria-label",
        l("View turn #", "查看轮次 #") + turn.number,
      );
      button.onclick = () => openTurn("turn-" + turn.number);
      box.append(button);
      parent.append(box);
    }
    const why = candidates.some((c) => c.baseline)
      ? l(
          "Sampling started or resumed at " +
            time(at) +
            ". The activity was already present. These turns were open in that process, but the start of the activity was missed.",
          time(at) +
            " 开始或恢复采样时，活动已经存在。只能确认这些轮次当时在同一进程中，没看到活动何时开始。",
        )
      : l(
          "These turns were open in the same process at " +
            time(at) +
            ". No single tool request could be linked to the observation.",
          time(at) +
            " 采样时，这些轮次在同一进程中尚未结束。现有记录无法锁定是哪次工具调用触发了活动。",
        );
    group.append(alertExplanation(text, l("Why candidates", "候选依据"), why));
  }
  function sampleTitle(linked, sample, groupNumber, context) {
    if (linked && sample)
      return context
        ? l("Connection", "连接")
        : l("Connection prompt", "连接对应的提示词");
    if (linked)
      return context ? l("File", "文件") : l("File prompt", "文件对应的提示词");
    if (groupNumber)
      return (
        (context
          ? l("Launch group ", "启动组 ")
          : l("Prompt for launch group ", "启动组提示词 ")) + groupNumber
      );
    return context ? "" : l("Prompt", "当时的提示词");
  }
  function alerts(parent, members) {
    const group = text("div", "", "alert-prompts");
    const enabled = timeline.mode !== "off";
    for (const [i, item] of members.entries()) {
      const linked = item.kind === "linked";
      for (const sample of linked ? [0, 1] : [0]) {
        const match = enabled ? index.find(item, sample) : undefined;
        const candidates =
          enabled && !match ? index.candidates(item, sample) : [];
        const title = sampleTitle(
          linked,
          sample,
          members.length > 1 && i + 1,
          candidates.length || match?.turn.missing_submit,
        );
        const heading = [
          title,
          item.count > 1 && l("Latest evidence", "最近证据"),
        ]
          .filter(Boolean)
          .join(" · ");
        if (candidates.length) {
          candidateLines(
            group,
            candidates,
            heading,
            alertSampleTime(item, sample),
          );
          continue;
        }
        if (!match) {
          const note = text("div", "", "prompt-missing");
          note.append(
            text("strong", heading + l(" · Unconfirmed", " · 未确认")),
            alertExplanation(
              text,
              l("Why unconfirmed", "未关联原因"),
              missing(item, sample),
            ),
          );
          group.append(note);
          continue;
        }
        const { turn, basis, event, id } = match;
        const box = alertLine(
          turn,
          heading,
          basis === "hook"
            ? l("Turn ID match", "轮次 ID 匹配")
            : turn.alert_reasons?.[event?.id ?? id]?.kind === "target"
              ? l("Hook + OS sample", "Hook 与系统采样一致")
              : source(turn, basis, event?.id ?? id),
        );
        // Only a retained pin has its own observation ID. A replay-only
        // match has event.id and may be displayed but cannot be rated.
        if (
          (basis === "hook" || id != null) &&
          promptPreview(timeline, turn)?.trim()
        ) {
          box.dataset.linkFinding = String(item.id);
          box.dataset.linkSample = String(sample);
        }
        const observation =
          basis === "hook" ? hookStepId(turn, match.index) : (event?.id ?? id);
        const visible =
          basis === "hook" ||
          turn.audit?.some((a) => a.observation === observation) ||
          (event &&
            (turn.links.some(([id]) => id === event.id) ||
              turn.tools.some((tool) => tool.file?.observation === event.id)));
        const button = text(
          "button",
          visible
            ? l("View evidence ↗", "定位到证据 ↗")
            : l("View turn ↗", "查看当时的轮次 ↗"),
          "quiet",
        );
        button.onclick = () =>
          openTurn(visible ? observation : "turn-" + turn.number);
        box.append(
          button,
          alertExplanation(
            text,
            l("Why linked", "关联依据"),
            explainAlertLink(match, alertSampleTime(item, sample), time, l),
          ),
        );
        if (event) {
          const assessment = assessRelevance(
            promptPreview(timeline, turn),
            { event, basis },
            zh,
          );
          if (["weak", "related", "support"].includes(assessment.level))
            box.append(
              text("small", assessment.label + " · " + assessment.reason),
            );
        } else if (basis !== "hook") {
          box.append(
            text(
              "small",
              l(
                "The original observation has left replay.",
                "原始观测已超出回放保留范围。",
              ),
            ),
          );
        }
        group.append(box);
      }
    }
    parent.append(group);
  }
  function append(parent, match) {
    if (!match) {
      parent.append(
        text(
          "small",
          review.prompts.mode === "off"
            ? l(
                "Prompt capture is off. Past prompts cannot be recovered.",
                "提示词采集已关闭，无法补录过去的提示词。",
              )
            : l(
                "No unique prompt link in the retained observations.",
                "保留的观测记录中没有可唯一关联的提示词。",
              ),
          "prompt-missing",
        ),
      );
      return;
    }
    const { turn, basis, event } = match;
    const box = text("details", "", "prompt-origin");
    const preview = promptText(timeline, turn, l);
    const title = promptPreview(timeline, turn)
      ? l("View prompt", "查看当时的提示词")
      : l("View turn details", "查看轮次信息");
    const label = source(turn, basis, event.id);
    const button = text(
      "button",
      l("Open in timeline ↗", "定位到时间线 ↗"),
      "quiet",
    );
    button.onclick = () => openTurn(event.id);
    const assessment = assessRelevance(
      promptPreview(timeline, turn),
      { event, basis },
      zh,
    );
    box.append(
      text("summary", title + " · " + label),
      text("small", turnLabel(turn)),
      text("b", preview),
      text("small", assessment.label + " · " + assessment.reason),
      button,
    );
    parent.append(box);
  }
  return {
    openTool(turn, index) {
      openTurn(hookStepId(turn, index));
    },
    alerts,
    observation(parent, entry) {
      if (timeline.mode === "off") return;
      const show = (at, resource, sample) => {
        const match = index.forSample(at, entry.chain, resource);
        if (!match) return;
        const { turn, basis, event } = match;
        const title = sampleTitle(
          entry.peer,
          sample,
          null,
          turn.missing_submit,
        );
        const box = alertLine(turn, title, source(turn, basis, event.id));
        const button = text(
          "button",
          l("View evidence ↗", "定位到证据 ↗"),
          "quiet",
        );
        button.onclick = () => openTurn(event.id);
        box.append(button);
        parent.append(box);
      };
      show(
        entry.at,
        entry.kind === "program" ? entry.program : entry.resource,
        0,
      );
      if (entry.peer) show(entry.peer[0], entry.peer[1], 1);
    },
    hook(turn, tool) {
      return alertLine(
        turn,
        turn.missing_submit
          ? l("Tool call", "工具调用")
          : l("Prompt", "当时的提示词"),
        tool.exact
          ? l("Turn ID", "轮次 ID 匹配")
          : l("Session estimate", "按会话推测"),
      );
    },
    replay(parent, event) {
      append(parent, index.forEvent(event));
    },
  };
}
