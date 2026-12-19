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
console.log("Prompt audit checks passed");
