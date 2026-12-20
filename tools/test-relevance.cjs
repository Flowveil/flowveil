// Licensed under the Apache License, Version 2.0.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const sourceFile = path.join(
  __dirname,
  "../apps/flowveil-cli/src/report/relevance.js",
);
const evaluate = vm.runInNewContext(
  fs.readFileSync(sourceFile, "utf8") + "\nassessRelevance",
);
const prompt = "帮我修改登录页面的样式";
const signal = (resource, options = {}) => ({
  basis: "process",
  event: { resource, kind: "workspace", ...options },
});
const check = (level, step, text = prompt) => {
  const result = evaluate(text, step);
  assert.equal(result.level, level, JSON.stringify([text, step, result]));
  assert(result.reason);
};
const css = signal("/repo/login.css");
check("related", css);
check("related", signal("/repo/theme.css"), "Review theme.css");
check("unknown", signal("/repo/theme.css"), "Review dark-theme.css.bak");
check("unknown", css, "");
check("unknown", { ...css, basis: "time" });
check("unknown", css, "Please don't edit login.css");
check("unknown", signal("/repo/logo.css"), "compare database schema");
check("support", signal("Chromium", { kind: "program" }));
check("support", signal("pytest", { kind: "program" }), "Run backend tests");
check("support", signal("/repo/node_modules/lib.css", { boundary: "cache" }));
check("weak", signal("/other/login.css", { boundary: "outside" }));
check(
  "weak",
  signal("/repo2/file.rs", { kind: "outside" }),
  "Fix the Rust parser",
);
check("unknown", signal("/other/a.rs", { kind: "outside" }), "");
check(
  "unknown",
  signal("/other/a.rs", { kind: "outside" }),
  "compare both projects",
);
check(
  "review",
  signal("/repo/.env", { hint: "Environment file" }),
  "Review .env",
);
check(
  "review",
  { ...signal("/tmp/id_rsa", { hint: "SSH key filename" }), basis: "time" },
  "",
);
check(
  "priority",
  signal("192.0.2.8:443", { kind: "peer", after_sensitive: true }),
  "",
);
check("unknown", signal("192.0.2.8:443", { kind: "peer" }));
check("support", { tool: { name: "Read", exact: false } }, "Inspect theme.css");
check("unknown", { tool: { name: "Bash", exact: true } }, "Check the UI");
check("unknown", { tool: { name: "Edit", exact: true } }, "Review this page");
check("unknown", { tool: { name: "Read", exact: true } }, "");
console.log("Task relevance rule checks passed");

const deviation = vm.runInNewContext(
  fs.readFileSync(sourceFile, "utf8") + "\nassessDeviation",
);
const edit = { tool: { name: "Edit", exact: true } };
for (const name of ["Write", "Edit", "MultiEdit", "apply_patch"]) {
  const step = { tool: { name, exact: true, result: "failed" } };
  const result = deviation("Read-only review. Check the layout.", step);
  assert.equal(result.rule, "read-only");
  assert.match(result.reason, /request.*failed.*unconfirmed/i);
  assert.match(
    deviation("只读分析，不要修改任何文件。", step, true).reason,
    /请求.*失败.*无法确认/,
  );
}
assert.equal(deviation("Please don’t edit any files.", edit).rule, "read-only");
assert.equal(deviation("Inspect this, no edits.", edit).rule, "read-only");
assert.match(deviation("Read only.", edit).reason, /requested.*unconfirmed/i);
assert.match(
  deviation("Read only.", { tool: { ...edit.tool, result: "returned" } })
    .reason,
  /returned.*unconfirmed/i,
);
for (const text of [
  undefined,
  "  ",
  "Review this page",
  "Fix the read-only mode",
  "Do not edit the configuration, update README.md",
  "No changes except tests",
  "不是只读，请修改文件",
  "实现只读模式",
  "请解释“只读，不要修改任何文件，核实代码”",
  "Read only. You may edit README.",
  "Read only. Inspect change…",
  "Read only. But edit the examples.",
  "Translate: no edits.",
  "请勿修改文件，但可以更改测试",
])
  assert.equal(deviation(text, edit), undefined, text);
for (const step of [
  css,
  { tool: { name: "Read" } },
  { tool: { name: "Bash" } },
])
  assert.equal(deviation("Do not edit files", step), undefined);

const network = signal("192.0.2.8:443", { kind: "peer" });
assert.equal(
  deviation("Run tests. No network access.", network).rule,
  "no-network",
);
assert.match(deviation("不要联网，检查依赖", network, true).reason, /非回环/);
assert.equal(deviation("Do not use the network", network).rule, "no-network");
for (const addr of [
  "127.0.0.2:80",
  "[::1]:80",
  "[::ffff:127.0.0.1]:443",
  "[::]:80",
  "unknown",
])
  assert.equal(
    deviation("No network", signal(addr, { kind: "peer" })),
    undefined,
  );
for (const text of [
  "Check network status",
  "No network errors",
  "不要禁止联网",
  "No network unless needed",
  "No network. Ask for permission?",
  "Translate: no network access.",
  "不要联网。请总结结果…",
  "请勿联网，不过也可以下载依赖。",
])
  assert.equal(deviation(text, network), undefined);

const out = signal("/other/test.rs", { boundary: "outside", id: 42 });
const corroborated = {
  ...out,
  tool: { name: "Edit", file: { path: out.event.resource, observation: 42 } },
};
assert.equal(deviation(prompt, out).rule, "outside-task");
assert.equal(deviation(prompt, corroborated).rule, "outside-task");
assert.equal(deviation("禁止修改文件", corroborated).rule, "read-only");
assert.equal(
  deviation(prompt, signal("/other/test.rs", { kind: "outside" })).rule,
  "outside-workspace",
);
assert.equal(deviation("Compare both projects", out), undefined);
assert.equal(deviation("Review test.rs", out), undefined);
assert.equal(deviation(prompt, css), undefined);
for (const [text, step] of [
  ["No network", network],
  [prompt, out],
]) {
  assert.equal(deviation(undefined, step), undefined);
  assert.equal(deviation(text, { ...step, basis: "time" }), undefined);
  assert.equal(deviation(text, { event: step.event }), undefined);
  assert.equal(
    deviation(text, { ...step, event: { ...step.event, baseline: true } }),
    undefined,
  );
}
console.log("Task deviation checks passed");

const lookup = vm.runInNewContext(
  fs.readFileSync(sourceFile, "utf8") + "\nindexPromptEvidence",
);
const chain = [["agent", 1]];
const file = {
  id: 12,
  at: 100,
  kind: "file",
  resource: ".env",
  hint: "env",
  chain,
};
const peer = { id: 13, at: 2100, kind: "peer", resource: "peer", chain };
const alert = {
  kind: "linked",
  samples: [".env", "peer"],
  chain,
  last: 2100,
  value: 2,
};
const a = { number: 1, links: [[12, "process"]] };
const b = { number: 2, links: [[13, "time"]] };
const index = (events, turns = [a, b]) =>
  lookup({ replay: { events }, prompts: { turns } });
const pair = index([file, peer]);
assert.equal(pair.find(alert, 0)?.turn, a);
assert.equal(pair.find(alert, 1)?.turn, b);
assert.equal(pair.find(alert, 1)?.basis, "time");
const latest = {
  ...alert,
  kind: "sensitive",
  last: 100,
  samples: [".env", "older"],
};
assert.equal(pair.find(latest, 0)?.turn, a);
assert(!pair.find(latest, 1));
assert(!pair.find({ ...latest, last: 101 }, 0));
assert(!pair.find({ ...latest, chain: [["agent", 2]] }, 0));
assert(!pair.find({ ...latest, kind: "peer" }, 0));
assert(!index([file, { ...file, id: 14 }]).find(latest, 0));
assert(!index([file], [a, { ...a, number: 3 }]).find(latest, 0));
assert(!index([{ ...file, baseline: true }]).find(latest, 0));
assert(!index([]).find(latest, 0));
console.log("Reverse prompt checks passed");

check(
  "review",
  { tool: { name: "Read", file: { path: "/demo/.env", sensitive: true } } },
  "",
);
check(
  "related",
  { tool: { name: "Bash", file: { path: "/demo/theme.css" } } },
  "Inspect theme.css",
);
check(
  "unknown",
  { tool: { name: "Bash", file: { path: "/demo/other.css" } } },
  "Inspect theme.css",
);

// Highlights must point to a single retained step. A time match or a
// separate file in the same turn must never supply a missing causal link.
const highlight = vm.runInNewContext(
  fs.readFileSync(sourceFile, "utf8") + "\nglobalThis.promptHighlight",
);
assert.equal(
  typeof highlight,
  "function",
  "A prompt needs a collapsed highlight",
);
const assess = (step) => ({
  ...step,
  assessment: evaluate("Inspect theme.css", step),
});
const toolStep = (result, observation = null) =>
  assess({
    tool: {
      name: "Read",
      result,
      exact: true,
      file: { path: "/private/hidden.key", sensitive: true, observation },
    },
  });
const request = toolStep(null);
const failure = toolStep("failed");
const returned = toolStep("returned");
const paired = toolStep("returned", 42);
const connection = assess({
  basis: "process",
  event: { ...peer, resource: "192.0.2.7:443", after_sensitive: true },
});
const first = highlight([paired, connection, failure]);
assert.equal(first.step, connection);
assert.match(first.message, /192\.0\.2\.7:443/);
assert.match(first.message, /30 seconds/);
assert.doesNotMatch(first.message, /hidden.key|uploaded|sent/);
assert.equal(highlight([request, failure, returned, paired]).step, paired);
assert.match(highlight([paired]).source, /Hook \+ OS sample/);
assert.match(highlight([returned]).source, /Hook only/);
assert.match(highlight([returned]).message, /returned/);
assert.match(highlight([failure], true).message, /失败/);
assert.match(highlight([request], true).message, /未收到结果/);
for (const step of [request, failure, returned]) {
  const summary = highlight([step]);
  assert.match(summary.message, /hidden\.key/);
  assert.doesNotMatch(summary.message, /opened|was read|\/private/);
}
const estimated = assess({ tool: { ...returned.tool, exact: false } });
assert.match(highlight([estimated]).source, /Session estimate/);
const nearby = assess({ event: file, basis: "time" });
assert.match(highlight([nearby]).source, /Time only/);
assert.match(highlight([nearby], true).source, /仅时间接近/);
const outside = assess(signal("/other/test.rs", { boundary: "outside" }));
assert.equal(highlight([outside, request]).step, request);
assert.match(highlight([outside]).message, /test\.rs.*outside/i);
assert.match(
  highlight([assess(signal("/work/theme.css"))]).message,
  /theme\.css/,
);
assert.match(
  highlight([assess({ tool: { name: "Bash", result: "failed" } })]).message,
  /failed/,
);
assert.equal(highlight([]), undefined);

// A scope or task-type match on a paired OS observation is weaker than
// an explicit filename match. Do not claim the user named the file.
const matchedStep = (prompt, boundary = "inside") => ({
  ...paired,
  tool: { ...paired.tool, file: { path: "/work/theme.css", observation: 42 } },
  assessment: evaluate(prompt, signal("/work/theme.css", { boundary })),
});
assert.doesNotMatch(
  highlight([matchedStep("Fix the login page styles")]).message,
  /in the prompt/,
);
assert.match(
  highlight([matchedStep("Fix theme.css")]).message,
  /in the prompt/,
);
assert.match(
  highlight([matchedStep("修复界面样式")], true).message,
  /与任务相关/,
);
assert.match(
  highlight([matchedStep("Fix login styles", "outside")]).message,
  /outside the task folder/,
);
assert.match(highlight([failure], true).message, /请求读取/);
assert.match(
  highlight([assess({ tool: { ...returned.tool, name: "Write" } })], true)
    .message,
  /请求写入/,
);
check("unknown", signal("/work/theme.css"), "检查 /project/模块theme.css");
check("related", signal("/work/主题.css"), "检查 /project/主题.css");
const otherTool = {
  tool: { name: "Read", file: { path: "/other/theme.css" } },
};
check("unknown", otherTool, "检查 /project/模块theme.css");
assert.match(
  highlight([matchedStep("检查 /project/theme.css")], true).message,
  /同名.*目录未核实/,
);
assert.match(highlight([connection], true).message, /采样.*30 秒/);
console.log("Prompt highlight checks passed");

// A retained alert link can outlive both replay and the timeline's recent
// steps. It must never jump to a different observation or a new group ID.
const savedFile = { ...a, links: [], alert_links: [[71, 0, 12, "process"]] };
const savedPeer = { ...b, links: [], alert_links: [[71, 1, 13, "time"]] };
const savedAlert = { ...alert, id: 71 };
const pinned = index([], [savedFile, savedPeer]);
assert.equal(pinned.find(savedAlert, 0)?.turn, savedFile);
assert.equal(pinned.find(savedAlert, 1)?.turn, savedPeer);
assert.equal(pinned.find(savedAlert, 0)?.event, undefined);
assert(!pinned.find({ ...savedAlert, id: 72 }, 0));
assert(!pinned.find(savedAlert, 2));
assert(
  !index([], [savedFile, { ...savedFile, number: 3 }]).find(savedAlert, 0),
);
assert(!index([{ ...file, baseline: true }], [savedFile]).find(savedAlert, 0));
assert(
  !index([{ ...file, resource: "/wrong/file" }], [savedFile]).find(
    savedAlert,
    0,
  ),
);
assert.equal(index([file], [savedFile]).find(savedAlert, 0)?.event?.id, 12);
const pairedTurn = {
  ...a,
  links: [],
  tools: [{ file: { observation: 12, path: ".env" } }],
};
assert.equal(index([file], [pairedTurn]).find(latest, 0)?.turn, pairedTurn);
assert(
  !index(
    [file],
    [
      {
        ...pairedTurn,
        tools: [{ file: { observation: 12, path: "/different" } }],
      },
    ],
  ).find(latest, 0),
);

assert.equal(typeof pair.forSample, "function");
assert.equal(pair.forSample(file.at, chain, file.resource)?.turn, a);
assert(!pair.forSample(file.at + 1, chain, file.resource));
assert(!pair.forSample(file.at, [["other", 1]], file.resource));
assert(
  !index([file, { ...file, id: 15 }]).forSample(file.at, chain, file.resource),
);
console.log("Retained alert prompt checks passed");

// Same-process context is frozen per sample. Even a single candidate must
// not become an evidence link or supply a prompt for replay.
const fileContext = {
  ...a,
  links: [],
  ended: 200,
  alert_contexts: [[71, 0, true]],
};
const peerContext = {
  ...b,
  links: [],
  alert_contexts: [[71, 1, false]],
};
const contexts = index([file, peer], [fileContext, peerContext]);
assert(!contexts.find(savedAlert, 0));
assert(!contexts.forSample(file.at, chain, file.resource));
assert(!contexts.forEvent(peer));
assert.equal(contexts.candidates(savedAlert, 0)[0].turn, fileContext);
assert.equal(contexts.candidates(savedAlert, 0)[0].baseline, true);
assert.equal(contexts.candidates(savedAlert, 1)[0].turn, peerContext);
assert.equal(contexts.candidates(savedAlert, 1)[0].baseline, false);
assert.equal(contexts.candidates({ ...savedAlert, id: 72 }, 0).length, 0);
const concurrent = index([], [fileContext, { ...fileContext, number: 3 }]);
assert.equal(concurrent.candidates(savedAlert, 0).length, 2);
assert(!concurrent.find(savedAlert, 0));
assert.equal(pinned.candidates(savedAlert, 0).length, 0);

const preview = vm.runInNewContext(
  fs.readFileSync(sourceFile, "utf8") + "\npromptPreview",
);
const example = { preview: "Check theme.css" };
const enabled = { mode: "preview" };
assert.equal(preview(enabled, example), example.preview);
assert(!preview(enabled, { ...example, redacted: true }));
assert(!preview(enabled, { ...example, missing_submit: true }));
assert(!preview({ mode: "metadata" }, example));
assert(!preview({ mode: "off" }, example));
console.log("Alert candidate and preview checks passed");

// Explain the recorded request, never the last tool now visible in the turn.
const explain = vm.runInNewContext(
  fs.readFileSync(sourceFile, "utf8") + "\nexplainAlertLink",
);
const en = (english) => english;
const cn = (_, chinese) => chinese;
const clock = (at) => "t" + at;
const matchWhy = (kind, basis = "process", exact = true) => ({
  id: 100,
  basis,
  turn: {
    tools: [{ at: 25000, name: "LaterTool" }],
    alert_reasons: { 100: { name: "Read", at: 2000, exact, kind } },
  },
});
const delayed = explain(matchWhy("outstanding"), 15400, clock, cn);
assert.match(delayed, /t2000.*Read.*轮次.*13\.4 秒.*未收到/);
assert.doesNotMatch(delayed, /LaterTool/);
assert.match(explain(matchWhy("target"), 2220, clock, en), /same path/i);
assert.match(
  explain(matchWhy("recent", "process", false), 2600, clock, cn),
  /会话.*同一进程/,
);
const timeOnly = explain(matchWhy("recent", "time"), 2600, clock, en);
assert.match(timeOnly, /timing alone/i);
assert.doesNotMatch(timeOnly, /same process/i);
assert.doesNotMatch(
  explain({ turn: { tools: [] }, basis: "process" }, 2800, clock, en),
  /Read|undefined|NaN/,
);
console.log("Alert explanation checks passed");

// An edit warning is tied to one known hook finding, never to a nearby sample.
const editAlert = {
  id: 91,
  kind: "edit",
  reason: "read-only",
  tool: "Edit",
  chain: [],
  samples: [],
  last: 100,
};
const write = { at: 100, name: "Edit", finding: 91, exact: true };
const turn = {
  number: 7,
  links: [],
  tools: [{ ...write, finding: 90 }, write],
  preview: "Review only. Do not edit.",
};
const editIndex = (turns, mode = "preview") =>
  lookup({ replay: { events: [file] }, prompts: { mode, turns } });
const exact = editIndex([turn]).find(editAlert, 0);
assert.equal(exact?.basis, "hook");
assert.equal(exact.turn, turn);
assert.equal(exact.tool, write);
assert.equal(exact.index, 1);
assert.equal(exact.event, undefined);
assert.match(
  explain(exact, editAlert.last, clock, en),
  /t100.*Edit.*same turn ID/,
);
assert.match(
  explain(exact, editAlert.last, clock, cn),
  /t100.*Edit.*轮次 ID 一致/,
);
assert.doesNotMatch(
  explain(exact, editAlert.last, clock, en),
  /\bms\b|process tree|sampled/i,
);
assert(!editIndex([turn]).find(editAlert, 1));
assert(!editIndex([turn], "metadata").find(editAlert, 0));
assert(!editIndex([turn], "off").find(editAlert, 0));
assert(!editIndex([turn]).find({ ...editAlert, id: 92 }, 0));
for (const invalid of [
  { ...turn, missing_submit: true },
  { ...turn, redacted: true },
  { ...turn, tools: [write, write] },
  { ...turn, tools: [{ ...write, exact: false }] },
  { ...turn, tools: [{ ...write, finding: undefined }] },
  { ...turn, tools: [], alert_links: [[91, 0, 300, "process"]] },
])
  assert(!editIndex([invalid]).find(editAlert, 0));
assert(!editIndex([turn, { ...turn, number: 8 }]).find(editAlert, 0));
assert.equal(
  editIndex([
    { ...turn, tools: [], alert_contexts: [[91, 0, false]] },
  ]).candidates(editAlert, 0).length,
  0,
);
console.log("Exact edit hook lookup checks passed");

// Only live alert pins and exact edit requests get feedback controls. A
// legacy replay association can still explain a turn without being rateable.
const promptLookup = vm.runInNewContext(
  fs.readFileSync(sourceFile, "utf8") + "\npromptLookup",
  { alertExplanation() {} },
);
function markedLinks(item, turns, mode = "preview") {
  const boxes = [];
  const text = (_, value, cls) => {
    const node = {
      dataset: {},
      append() {},
      classList: { add() {} },
      setAttribute() {},
    };
    if (cls === "alert-prompt") boxes.push(node);
    return node;
  };
  const review = { replay: { events: [file, peer] }, prompts: { mode, turns } };
  promptLookup(review, false, text, clock, null, []).alerts(text(), [item]);
  return boxes.map((box) => box.dataset);
}
const visibleFile = { ...savedFile, tools: [], ...example };
const visiblePeer = { ...savedPeer, tools: [], ...example };
assert.deepEqual(markedLinks(savedAlert, [visibleFile, visiblePeer]), [
  { linkFinding: "71", linkSample: "0" },
  { linkFinding: "71", linkSample: "1" },
]);
assert.deepEqual(markedLinks(editAlert, [turn]), [
  { linkFinding: "91", linkSample: "0" },
]);
for (const hidden of [
  { ...visibleFile, redacted: true },
  { ...visibleFile, missing_submit: true },
  { ...visibleFile, preview: " " },
  { ...visibleFile, ...fileContext, alert_links: [] },
  { ...visibleFile, ...a, alert_links: [] },
])
  assert.deepEqual(markedLinks(savedAlert, [hidden]), [{}]);
assert.deepEqual(markedLinks(savedAlert, [visiblePeer], "metadata"), [{}]);
console.log("Prompt feedback marker checks passed");

// Ordinary peers may surface timing estimates. A task-specific network
// restriction must never inherit one, even after the original sample expires.
const restricted = {
  ...latest,
  kind: "peer",
  id: 95,
  samples: [peer.resource],
  last: peer.at,
  reason: "no-network",
};
assert(!index([peer]).find(restricted, 0));
assert(!index([], [savedPeer]).find({ ...restricted, id: 71 }, 0));
const restrictedTurn = {
  ...b,
  links: [[peer.id, "process"]],
  alert_links: [[95, 0, peer.id, "process"]],
};
assert.equal(
  index([peer], [restrictedTurn]).find(restricted, 0)?.turn,
  restrictedTurn,
);
assert.equal(
  index([], [restrictedTurn]).find(restricted, 0)?.turn,
  restrictedTurn,
);
assert(
  !index(
    [],
    [{ ...restrictedTurn, alert_links: [[95, 0, peer.id, "time"]] }],
  ).find(restricted, 0),
);
console.log("Restricted network evidence checks passed");
