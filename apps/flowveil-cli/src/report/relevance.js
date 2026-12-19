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
function indexPromptEvidence(review) {
  const turns = new Map(),
    observations = new Map();
  const key = (at, chain, resource) => JSON.stringify([at, chain, resource]);
  for (const turn of review.prompts.turns)
    for (const [id, basis] of turn.links)
      turns.set(id, turns.has(id) ? null : { turn, basis });
  for (const e of review.replay.events) {
    const k = key(e.at, e.chain, e.resource);
    observations.set(k, observations.has(k) ? null : e);
  }
  const forEvent = (event) => {
    if (!event || event.baseline) return;
    const link = turns.get(event.id);
    if (link) return { ...link, event };
  };
  function find(item, index) {
    const linked = item.kind === "linked";
    if (index > (linked ? 1 : 0)) return;
    const at =
      linked && !index ? item.last - Math.round(item.value * 1000) : item.last;
    const event = observations.get(key(at, item.chain, item.samples[index]));
    if (!event) return;
    const kind = linked ? (index ? "peer" : "sensitive") : item.kind;
    if (
      kind === "sensitive"
        ? !event.hint
        : kind === "repeat"
          ? event.kind !== "program" || item.task !== event.task
          : kind !== event.kind
    )
      return;
    return forEvent(event);
  }
  return { forEvent, find };
}

function promptLookup(review, zh, text, time, openTurn) {
  if (!review?.prompts || !review.replay) return;
  const index = indexPromptEvidence(review);
  const l = (en, cn) => (zh ? cn : en);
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
    const preview = turn.redacted
      ? l("Preview withheld for privacy", "可能含有隐私信息，已隐藏预览")
      : turn.preview || l("Prompt text was not saved", "未保存提示词内容");
    const title =
      turn.preview && !turn.redacted
        ? l("View prompt", "查看当时的提示词")
        : l("View turn details", "查看轮次信息");
    const paired = turn.tools.find(
      (tool) => tool.file?.observation === event.id,
    );
    const label = paired
      ? l("Hook + OS sample", "Hook 与系统采样一致")
      : basis === "process"
        ? l("Process tree · estimate", "进程链 · 推测")
        : l("Time only · estimate", "仅时间接近 · 推测");
    const button = text(
      "button",
      l("Open in timeline ↗", "定位到时间线 ↗"),
      "quiet",
    );
    button.onclick = () => openTurn(event.id);
    const assessment = assessRelevance(turn.preview, { event, basis }, zh);
    box.append(
      text("summary", title + " · " + label),
      text(
        "small",
        (turn.agent === "codex" ? "Codex" : "Claude Code") +
          " · #" +
          turn.number +
          " · " +
          time(turn.at),
      ),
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
    alert(parent, item, i) {
      if (!i || item.kind === "linked") append(parent, index.find(item, i));
    },
    replay(parent, event) {
      append(parent, index.forEvent(event));
    },
  };
}
