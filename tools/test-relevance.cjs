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
