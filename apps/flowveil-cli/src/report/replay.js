// Licensed under the Apache License, Version 2.0.
"use strict";

// Classify the observed tools, not the task's intent. Only a chain containing
// both tool names supports a combined inference.
function explainActivity(events, routineFolder, loopback) {
  const chains = events.map((e) => e.chain.map(([name]) => name));
  const has = (name) => chains.some((c) => c.includes(name));
  const pair = (a, b) => chains.some((c) => c.includes(a) && c.includes(b));
  const paths = events.filter((e) =>
    ["file", "workspace", "outside"].includes(e.kind),
  );
  const peers = events.filter((e) => e.kind === "peer");
  if (events.some((e) => e.hint))
    return [
      "Sensitive path open",
      "Observed",
      "An open file matched a sensitive path rule. Check whether the task needed it. A match cannot establish a read.",
    ];
  if (pair("cargo", "rustc"))
    return [
      "Likely Rust compilation",
      "High confidence",
      "Cargo and rustc appeared in the same process chain. This can happen during a build, a check or a test.",
    ];
  if (has("git-remote-https"))
    return [
      "Git remote activity",
      "High confidence",
      "The Git HTTPS helper appeared in the chain. The observations cannot distinguish fetch from push or confirm a transfer.",
    ];
  if (has("chrome-headless-shell") || has("headless_shell"))
    return [
      "Headless browser activity",
      "High confidence",
      "A headless browser appeared in the chain. It may be running a test or rendering a page.",
    ];
  if (has("pytest") || has("jest") || has("vitest"))
    return [
      "Possible test run",
      "Medium confidence",
      "The chain includes a test runner. No test results or arguments were collected.",
    ];
  if (has("rustc") || has("clang") || has("javac") || has("gcc"))
    return [
      "Possible compilation",
      "Medium confidence",
      "A compiler appeared in the chain. The build target and outcome are unknown.",
    ];
  if (has("git"))
    return [
      "Git activity",
      "Observed",
      "Git appeared in the process chain. Its arguments and the operation are unknown.",
    ];
  if (has("npm") || has("pnpm") || has("yarn") || has("pip") || has("cargo"))
    return [
      "Package or project tooling",
      "Medium confidence",
      "A package manager appeared in the chain. It can run scripts as well as manage dependencies.",
    ];
  if (peers.length)
    return peers.every((e) => loopback(e.resource))
      ? [
          "Local TCP activity",
          "Observed",
          "The visible peers in this group use loopback addresses on this device.",
        ]
      : [
          "Network activity",
          "Observed",
          "A non-loopback TCP peer appeared. The connection may be local to your network. Its direction and contents are unknown.",
        ];
  if (paths.length && paths.every((e) => routineFolder(e.resource)))
    return [
      "Temporary or cache files",
      "Observed",
      "All visible file paths in this group are in temporary or cache directories. The purpose is unknown.",
    ];
  if (paths.some((e) => e.kind === "outside"))
    return [
      "Outside workspace",
      "Observed",
      "An open file was visible outside the configured workspace. Check whether it belongs to the task.",
    ];
  if (paths.length)
    return [
      "Open files",
      "Observed",
      "File descriptors were visible in a snapshot. Their purpose and whether the files were read are unknown.",
    ];
  return [
    "Process activity",
    "Purpose unknown",
    "The process name alone does not identify the task. Inspect the chain for more context.",
  ];
}

function mountReplay({
  prompts,
  review,
  zh,
  tr,
  $,
  text,
  set,
  visible,
  time,
  appName,
  chainText,
  loopback,
  routineFolder,
  previous = {},
  live,
}) {
  const archive = !review.replay;
  // Older reports retained only discoveries. Never join them across samples.
  const events =
    review.replay?.events ??
    [...review.items].reverse().map((i) => ({
      ...i,
      agent: appName(i.agent),
      group: JSON.stringify([
        i.agent,
        i.at,
        i.chain[0]?.[1],
        i.chain[1]?.[1] || i.pid,
      ]),
    }));
  const groups = new Map();
  for (const event of events) {
    if (!groups.has(event.group)) groups.set(event.group, []);
    groups.get(event.group).push(event);
  }
  const all = [...groups.values()]
    .map((items) => {
      const first = items[0],
        last = items.at(-1);
      const [title, confidence, reason] = explainActivity(
        items,
        routineFolder,
        loopback,
      );
      const support = items.find(
        (item) => explainActivity([item], routineFolder, loopback)[0] === title,
      );
      return {
        support,
        items,
        first,
        last,
        agent: first.agent,
        title: tr(title),
        confidence: tr(confidence),
        reason: tr(reason),
        sensitive: items.some((e) => e.hint),
        network: items.some((e) => e.kind === "peer"),
      };
    })
    .sort((a, b) => a.first.at - b.first.at || a.first.id - b.first.id);
  const storageKey = "flowveil-expected-" + review.started;
  let stored = previous.marks;
  try {
    stored ??= JSON.parse(sessionStorage.getItem(storageKey));
  } catch {}
  const marks = new Set(
    all
      .filter((g) => Array.isArray(stored) && stored.includes(g.last.id))
      .map((g) => g.last.id),
  );
  const app = $("replay-app"),
    filter = $("replay-filter"),
    body = $("replay-body"),
    toggle = $("replay-toggle");
  const agents = [...new Set(all.map((g) => g.agent))].sort();
  app.append(new Option(tr("All applications"), ""));
  for (const name of agents) app.append(new Option(visible(name), name));
  app.value = previous.app || "";
  filter.value = previous.filter || "all";
  let selected = previous.selected ?? all.at(-1)?.first.id;
  let shown = [],
    timer,
    expanded = !!previous.expanded,
    memoryOnly = !!previous.memoryOnly;
  const shortDate = (at) =>
    new Date(at).toLocaleDateString(zh ? "zh-CN" : "en-GB", {
      month: "short",
      day: "numeric",
    });
  const count = (n) => (zh ? n + " 组" : n + (n === 1 ? " group" : " groups"));
  const latest = all.at(-1);
  $("replay").hidden = false;
  set("replay-count", count(all.length));
  set(
    "replay-preview",
    latest
      ? time(latest.first.at) + " · " + latest.agent + " · " + latest.title
      : tr("Waiting for a change between complete samples."),
  );
  const expected = (g) => marks.has(g.last.id);
  function help() {
    const total = review.replay?.total ?? review.total;
    const retained = zh
      ? "显示 " + events.length + " / " + total + " 条记录。"
      : "Showing " + events.length + " of " + total + " observations. ";
    set(
      "replay-help",
      retained +
        (archive
          ? tr(
              "Archive only. Groups use retained discoveries from the same sample.",
            )
          : tr(
              "Groups cover up to 30 seconds on one process branch. Simultaneous observations have no known order.",
            )) +
        " " +
        tr(
          "Expected marks apply only in this tab and do not change collection or alerts.",
        ) +
        (live ? " " + tr("Close replay to allow refresh.") : "") +
        (memoryOnly ? " " + tr("Marks will reset on reload.") : ""),
    );
  }
  function pause() {
    clearInterval(timer);
    timer = null;
    set("replay-play", tr("Play"));
  }
  function navigate(index) {
    if (!shown[index]) return;
    selected = shown[index].first.id;
    expanded = false;
    render();
  }
  function detail(group) {
    const box = $("replay-detail");
    box.replaceChildren();
    if (!group) {
      box.append(text("p", tr("No matching observations in this view.")));
      return;
    }
    const { items, first, last, agent, title, reason, confidence } = group;
    const line = text("div", "", "line");
    line.append(
      text(
        "small",
        shortDate(first.at) +
          " · " +
          time(first.at) +
          (last.at !== first.at ? " – " + time(last.at) : "") +
          " · " +
          agent,
      ),
      text("span", confidence, "replay-level"),
    );
    box.append(line, text("h3", title), text("p", reason));
    const facts = text("div", "", "replay-facts");
    for (const [kind, label] of [
      ["target", "Monitored processes"],
      ["program", "Child programs"],
      ["workspace", "Workspace paths"],
      ["outside", "Outside paths"],
      ["file", "Open files"],
      ["peer", "TCP peers"],
    ]) {
      const n = items.filter((i) => i.kind === kind).length;
      if (n) facts.append(text("span", tr(label) + " " + n));
      if (kind === "peer" && !n && !archive && !items.some((e) => e.baseline))
        facts.append(text("span", tr("No new TCP peers in this group")));
    }
    const sample =
      group.support ||
      items.reduce((a, b) => (a.chain.length >= b.chain.length ? a : b));
    box.append(facts, text("code", chainText(sample.chain), "replay-chain"));
    const actions = text("div", "", "replay-actions");
    const inspect = text(
      "button",
      tr(expanded ? "Hide evidence" : "View evidence") +
        " (" +
        items.length +
        ")",
      "quiet",
    );
    inspect.setAttribute("aria-expanded", expanded);
    inspect.setAttribute("aria-controls", "replay-events");
    const mark = text(
      "button",
      tr(expected(group) ? "Undo expected" : "Mark expected"),
      "quiet",
    );
    mark.onclick = () => {
      pause();
      if (expected(group)) marks.delete(last.id);
      else marks.add(last.id);
      try {
        sessionStorage.setItem(storageKey, JSON.stringify([...marks]));
      } catch {
        memoryOnly = true;
      }
      render();
    };
    actions.append(inspect, mark);
    box.append(actions);
    const list = text("ol", "", "replay-events");
    list.id = "replay-events";
    function display() {
      list.hidden = !expanded;
      if (!expanded || list.childElementCount) return;
      const types = {
        program: "Child process visible",
        target: "Target process visible",
        outside: "Outside workspace",
        workspace: "Workspace file",
        file: "Open files",
        peer: "TCP peer",
      };
      for (const e of items) {
        const li = text("li", "");
        li.append(
          text(
            "small",
            time(e.at) +
              " · " +
              tr(types[e.kind]) +
              (e.hint ? " · " + tr(e.hint) : "") +
              (e.baseline
                ? " · " + tr("Already visible at first sample or after a gap")
                : ""),
          ),
          text("code", e.resource),
          text("small", chainText(e.chain)),
        );
        if (e.listener) li.append(text("small", listenerLabel(e.listener, zh)));
        prompts?.replay(li, e);
        list.append(li);
      }
    }
    inspect.onclick = () => {
      pause();
      expanded = !expanded;
      inspect.setAttribute("aria-expanded", expanded);
      inspect.textContent =
        tr(expanded ? "Hide evidence" : "View evidence") +
        " (" +
        items.length +
        ")";
      display();
    };
    box.append(list);
    display();
  }
  function render() {
    shown = all.filter(
      (g) =>
        (!app.value || app.value === g.agent) &&
        (filter.value === "all" ||
          (filter.value === "expected" && expected(g)) ||
          (filter.value === "sensitive" && g.sensitive) ||
          (filter.value === "network" && g.network)),
    );
    let index = shown.findIndex((g) => g.first.id === selected);
    if (index < 0) {
      index = shown.length - 1;
      selected = shown[index]?.first.id;
      expanded = false;
    }
    const list = $("replay-list");
    list.replaceChildren();
    let active;
    for (let i = shown.length - 1; i >= 0; i--) {
      const g = shown[i],
        button = text("button", "", "replay-entry");
      button.setAttribute("aria-pressed", i === index);
      if (i === index) active = button;
      button.classList.toggle("sensitive", g.sensitive);
      button.append(
        text("small", time(g.first.at) + " · " + g.agent),
        text("b", g.title + (expected(g) ? " ✓" : "")),
      );
      button.onclick = () => {
        pause();
        navigate(i);
        $("replay-list")
          .querySelector("[aria-pressed=true]")
          ?.focus({ preventScroll: true });
      };
      list.append(button);
    }
    if (
      active &&
      (active.offsetTop < list.scrollTop ||
        active.offsetTop + active.offsetHeight >
          list.scrollTop + list.clientHeight)
    )
      list.scrollTop = active.offsetTop - list.clientHeight / 2;
    set("replay-position", index + 1 + " / " + shown.length);
    $("replay-prev").disabled = index <= 0;
    $("replay-next").disabled = index >= shown.length - 1;
    $("replay-play").disabled = shown.length < 2;
    detail(shown[index]);
    help();
    if (index >= shown.length - 1) pause();
  }
  const position = () => shown.findIndex((g) => g.first.id === selected);
  $("replay-prev").onclick = () => {
    pause();
    navigate(position() - 1);
  };
  $("replay-next").onclick = () => {
    pause();
    navigate(position() + 1);
  };
  $("replay-play").onclick = () => {
    if (timer) {
      pause();
      return;
    }
    if (position() === shown.length - 1) navigate(0);
    set("replay-play", tr("Pause"));
    timer = setInterval(() => navigate(position() + 1), 3000);
  };
  app.onchange = filter.onchange = () => {
    pause();
    selected = null;
    render();
  };
  function open(value) {
    pause();
    body.hidden = !value;
    $("replay-preview").hidden = value;
    toggle.setAttribute("aria-expanded", value);
    if (value) render();
    else if (location.hash === "#replay")
      try {
        history.replaceState(
          history.state,
          "",
          location.pathname + location.search,
        );
      } catch {}
  }
  toggle.onclick = () => open(body.hidden);
  open(previous.open ?? location.hash === "#replay");
  return {
    inspect(group) {
      const target = all.find((g) => g.first.group === group);
      if (!target) return;
      app.value = "";
      filter.value = "all";
      selected = target.first.id;
      expanded = true;
      open(true);
      toggle.focus({ preventScroll: true });
      $("replay").scrollIntoView({ block: "start" });
    },
    dispose() {
      pause();
      return {
        open: !body.hidden,
        app: app.value,
        filter: filter.value,
        marks: [...marks],
        memoryOnly,
        selected,
        expanded,
      };
    },
  };
}
