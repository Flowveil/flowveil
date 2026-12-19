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
