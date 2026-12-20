// Licensed under the Apache License, Version 2.0.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const source = (name) =>
  fs.readFileSync(
    path.join(__dirname, "../apps/flowveil-cli/src/report", name + ".js"),
    "utf8",
  );
const audit = vm.runInNewContext(
  [source("relevance"), source("sessions"), "promptAudit"].join("\n"),
);
const record = (id, observation, at, kind = "sensitive") => ({
  finding: id,
  sample: 0,
  observation,
  at,
  kind,
  resource: "/work/.env",
  hint: "Environment file",
  basis: "process",
  chain: [["codex", 101]],
  high: true,
});
const event = {
  id: 32,
  at: 50,
  kind: "workspace",
  resource: "/work/.env",
  hint: "Environment file",
  chain: [["codex", 101]],
  group: 1,
};
const first = {
  number: 1,
  preview: "Read only",
  tools: [{ name: "Write", at: 5, exact: true }],
  links: [],
  audit: [record(6, 30, 20), record(5, 29, 10)],
};
const second = {
  number: 2,
  preview: "Review file",
  tools: [],
  links: [[32, "process"]],
  audit: [record(7, 32, 50)],
};
const partial = {
  number: 3,
  preview: "Read only",
  missing_submit: true,
  tools: first.tools,
  links: [],
};
const review = {
  replay: { events: [event] },
  prompts: { mode: "preview", turns: [second, first, partial] },
  alerts: {
    items: [
      {
        id: 7,
        kind: "sensitive",
        last: 50,
        samples: [event.resource],
        chain: event.chain,
      },
      { id: 8, kind: "cpu", samples: [], chain: [], last: 51 },
    ],
  },
};
const lookup = vm.runInNewContext(
  source("relevance") + "\nindexPromptEvidence",
);
const retained = { ...second, links: [] };
const resolve = () =>
  lookup({
    replay: { events: [event] },
    prompts: { turns: [retained] },
  }).forEvent(event);
assert.equal(resolve().turn, retained);
retained.audit = [{ ...retained.audit[0], at: 49 }];
assert(!resolve());
const [b, a, c] = audit(review, false).turns;
assert.deepEqual(
  Array.from(a.entries, (x) => x.at),
  [5, 10, 20],
);
assert.equal(a.deviations.length, 1);
assert.equal(c.deviations.length, 0);
assert.equal(a.findings.size, 2);
assert.equal(b.findings.size, 1);
assert.equal(b.entries.length, 1);
assert.equal(a.entries[1].event.id, 29);
assert.equal(a.entries[1].event.group, undefined);
assert.equal(b.entries[0].event.group, 1);
assert.equal(b.entries[0].alerts[0].finding, 7);
assert.equal(audit(review, false).unassigned.length, 1);
second.audit.push(
  { ...record(14, 32, 50, "linked") },
  {
    ...record(14, 35, 55, "linked"),
    sample: 1,
    hint: null,
    resource: "192.0.2.4:443",
  },
);
const linked = audit(review, false).turns[0];
assert.equal(linked.findings.size, 2);
assert.equal(linked.entries.length, 2);
assert.equal(linked.entries[0].alerts.length, 2);
assert.equal(linked.entries[1].assessment.level, "priority");
first.audit[0].basis = "time";
first.audit[0].kind = "outside";
first.audit[0].hint = null;
first.audit[0].resource = "/other/config.js";
assert(!audit(review, false).turns[1].entries[2].deviation);
review.prompts.mode = "metadata";
assert.equal(audit(review, false).turns[1].deviations.length, 0);
review.prompts.mode = "off";
assert.equal(audit(review, false).turns.length, 0);
assert.equal(audit(review, false).health, undefined);

// A grouped alert contributes its latest finding once. Both observations of
// a composite alert must link to submitted prompts, even after replay expires.
const item = (id, kind = "sensitive") => ({
  id,
  kind,
  last: 30,
  value: 0.01,
  chain: event.chain,
  samples: [event.resource, "192.0.2.4:443"],
});
const alerts = [
  { ...item(1), count: 27 },
  item(2, "linked"),
  item(3, "linked"),
  item(4),
  item(5),
  { ...item(6), baseline: true },
  item(7, "cpu"),
  item(8, "memory"),
  item(9, "burst"),
];
const coverage = {
  alerts: { items: alerts },
  inbox: { items: [item(99)] },
  replay: { events: [] },
  prompts: {
    mode: "preview",
    unmatched: 9,
    turns: [
      {
        ...first,
        at: 1,
        agent: "codex",
        audit: [record(25, 15, 10)],
        alert_links: [
          [1, 0, 101, "process"],
          [2, 0, 102, "process"],
          [3, 0, 104, "process"],
        ],
        alert_contexts: [[5, 0, false]],
      },
      {
        ...second,
        at: 5,
        agent: "claude",
        redacted: true,
        alert_links: [[2, 1, 103, "time"]],
      },
      {
        ...partial,
        at: 11,
        agent: "claude",
        alert_links: [[4, 0, 105, "process"]],
      },
    ],
  },
};
const measured = audit(coverage, false);
assert.ok(measured.health, "the prompt audit should explain link coverage");
const { health } = measured;
assert.equal(health.eligible, 6);
assert.equal(health.process, 1);
assert.equal(health.timed, 1);
assert.equal(health.linked, 2);
assert.equal(health.aggregate, 3);
assert.equal(health.previewed, 1);
assert.equal(health.agents[0].submitted, 1);
assert.equal(health.agents[0].tools, 1);
assert.equal(health.agents[1].submitted, 1);
assert.equal(health.agents[1].partial, 1);
assert.deepEqual(
  Array.from(measured.unassigned, (a) => a.id),
  [3, 4, 5, 6, 7, 8, 9],
);
assert.match(health.gaps.get(3), /connection/i);
assert.match(health.gaps.get(4), /submission/i);
assert.match(health.gaps.get(5), /candidate/i);
assert.match(health.gaps.get(6), /baseline/i);
assert.match(health.gaps.get(7), /aggregate/i);
coverage.prompts.mode = "metadata";
const metadata = audit(coverage, true).health;
assert.equal(metadata.previewed, 0);
assert.equal(metadata.linked, 2);
assert.match(metadata.gaps.get(3), /连接/);
coverage.prompts.turns = [];
const absent = audit(coverage, false).health;
assert.equal(absent.linked, 0);
assert.equal(absent.agents[1].partial, 0);
assert.match(absent.gaps.get(1), /submission/i);
coverage.alerts.items = [];
assert.equal(audit(coverage, true).health.eligible, 0);
console.log("Prompt audit checks passed");

// Keep an edit request and a sampled file distinct even when they share
// the same timestamp. Only the tool containing the finding ID can own it.
const request = {
  name: "Edit",
  at: 50,
  exact: true,
  result: "failed",
  finding: 36,
  file: { path: event.resource, observation: 32, sensitive: true },
};
const edit = {
  ...item(36, "edit"),
  risk: "high",
  high: true,
  tool: "Edit",
  outcome: "failed",
  reason: "read-only",
  samples: [],
  chain: [],
  last: 50,
};
const editTurn = {
  ...first,
  at: 1,
  links: [[32, "process"]],
  audit: [{ ...record(40, 32, 50, "outside"), risk: "low" }],
  tools: [{ name: "Read", at: 50, exact: true }, request],
};
const riskReview = {
  replay: { events: [event] },
  prompts: { mode: "preview", turns: [editTurn] },
  alerts: {
    items: [
      edit,
      { ...item(40, "outside"), risk: "low" },
      { ...item(41, "repeat"), risk: "normal" },
      { ...item(42, "cpu"), risk: "health" },
    ],
    inbox: [{ ...edit, id: "a1" }],
  },
};
const result = audit(riskReview, false);
assert.equal(result.health.eligible, 1);
assert.equal(result.health.linked, 1);
assert.equal(result.health.hook, 1);
assert.equal(result.health.process, 0);
assert.equal(result.health.timed, 0);
assert.equal(result.health.aggregate, 1);
assert.equal(result.unassigned.length, 0);
assert.equal(result.turns[0].findings.size, 1);
assert.equal(result.turns[0].signals, 1);
const withAlert = result.turns[0].entries.filter((step) => step.alerts.length);
assert.equal(withAlert.length, 1);
assert.equal(withAlert[0].tool, request);
assert.equal(withAlert[0].alerts[0].finding, 36);
assert.equal(withAlert[0].index, 1);
assert.equal(withAlert[0].deviation.rule, "read-only");
assert.equal(withAlert[0].tool.result, "failed");
assert.equal(result.turns[0].deviations.length, 1);
editTurn.tools.pop();
const old = audit(riskReview, true);
assert.equal(old.health.linked, 0);
assert.equal(old.turns[0].findings.size, 0);
assert.equal(old.unassigned[0].id, 36);
assert.match(old.health.gaps.get(36), /工具请求/);
console.log("Edit request audit checks passed");
