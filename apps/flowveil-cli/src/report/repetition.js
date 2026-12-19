// Licensed under the Apache License, Version 2.0.
"use strict";

// The monitor fingerprints full executable paths and ancestor identities.
// Only a frozen legacy snapshot can fall back to displayed names and PIDs.
function observationFamily(event, legacy) {
  if (event.family) return event.family;
  if (!legacy || !event.chain?.length || event.chain.some(([, pid]) => !pid))
    return null;
  const parents =
    event.chain.length > 1 ? event.chain.slice(0, -1) : event.chain;
  return JSON.stringify([event.agent, parents, event.chain.at(-1)[0]]);
}

function repeatedPrograms(events, legacy) {
  const runs = [],
    latest = new Map(),
    observations = new Map();
  const sample = (e) => JSON.stringify([e.at, e.agent, e.chain]);
  for (const event of events) {
    if (event.baseline) continue;
    if (event.kind !== "program") {
      if (event.kind === "target") continue;
      const key = sample(event);
      if (!observations.has(key)) observations.set(key, []);
      observations.get(key).push(event);
      continue;
    }
    if (event.chain.length < 2) continue;
    const family = observationFamily(event, legacy);
    if (!family) continue;
    const key = JSON.stringify([family, event.agent, event.resource]);
    let run = latest.get(key);
    if (
      !run ||
      event.at < run.last.at ||
      event.at - run.last.at > 45000 ||
      event.at - run.first.at > 600000
    ) {
      run = { first: event, items: [], ticks: new Set(), family };
      latest.set(key, run);
      runs.push(run);
    }
    run.items.push(event);
    run.ticks.add(event.at);
    run.last = event;
  }
  const results = runs.filter((g) => g.items.length >= 6 && g.ticks.size >= 3);
  for (const g of results) {
    g.related = g.items.map((e) => observations.get(sample(e)) || []);
    const evidence = g.related.flat();
    g.sensitive = evidence.some((e) => e.hint);
    g.peers = evidence.filter((e) => e.kind === "peer");
    g.token = legacy ? "archive-" + g.first.id : g.family;
  }
  return results.sort(
    (a, b) =>
      Number(b.sensitive) - Number(a.sensitive) || b.last.at - a.last.at,
  );
}

function mountRepetition({
  learn,
  data,
  zh,
  $,
  text,
  time,
  chainText,
  previous,
}) {
  const review = data.review;
  if (!review?.replay) return;
  const legacy = !data.remaining && review.replay.generation === undefined;
  const runs = repeatedPrograms(review.replay.events, legacy);
  const lang = (en, cn) => (zh ? cn : en);
  const panel = $("repeats");
  panel.hidden = false;
  const key = "flowveil-repeats-" + review.started;
  let state = previous;
  try {
    state ??= JSON.parse(sessionStorage.getItem(key));
  } catch {}
  const marks = new Set(
    runs
      .filter(
        (g) => Array.isArray(state?.marks) && state.marks.includes(g.last.id),
      )
      .map((g) => g.last.id),
  );
  const muted = new Set(
    Array.isArray(state?.muted)
      ? state.muted
          .filter(
            (s) =>
              typeof s === "string" && /^(?:[0-9a-f]{64}|archive-\d+)$/.test(s),
          )
          .slice(-128)
      : [],
  );
  let showHidden = !!previous?.showHidden;
  const saved = () => ({ marks: [...marks], muted: [...muted] });
  const note = $("repeat-note");
  note.textContent = lang(
    "The same parent chain showed at least 6 new instances of a program across at least 3 samples in 10 minutes, no more than 45 seconds apart. Only the latest 512 replay events count. Repetition alone cannot confirm retries or a loop.",
    "仅分析最近 512 条回放记录。同一父进程链下，10 分钟内至少 3 个采样时点共观测到同一程序的 6 个或更多新进程，相邻观测间隔不超过 45 秒。仅凭重复出现无法确认重试或死循环。",
  );
  if (legacy)
    note.append(
      text(
        "strong",
        lang(
          " Archive estimate only. Names and PIDs cannot rule out restarts or gaps.",
          " 历史快照仅按名称和 PID 估算，无法排除进程重启或采样中断。",
        ),
      ),
    );
  const remembered = (g) =>
    g.first.pattern &&
    learn.saved.has(g.first.pattern) &&
    !g.items.some((e) => learn.protectedTasks.has(e.task));
  const hidden = (g) =>
    !g.sensitive &&
    (remembered(g) || marks.has(g.last.id) || muted.has(g.token));
  const toggle = $("repeat-switch");
  const list = $("repeat-list");
  function persist() {
    try {
      sessionStorage.setItem(key, JSON.stringify(saved()));
    } catch {
      $("repeat-storage").textContent = lang(
        "Tab storage unavailable. Marks reset on reload.",
        "标签页存储不可用，刷新后标记将重置。",
      );
    }
  }
  function update() {
    const active = runs.filter((g) => !hidden(g));
    const count = runs.length - active.length;
    if (!count) showHidden = false;
    toggle.hidden = count === 0;
    toggle.textContent = showHidden
      ? lang("Back to active", "返回待查看")
      : lang("Expected or muted", "符合预期或已忽略") + " (" + count + ")";
    const preview = $("repeat-preview");
    const top = active
      .slice(0, 3)
      .map((g) => g.first.resource + " × " + g.items.length);
    if (active.length > 3) top.push("+" + (active.length - 3));
    preview.replaceChildren(
      text(
        "span",
        top.join(" · ") || lang("No unmarked repeats", "暂无待查看的重复行为"),
      ),
    );
    if (count)
      preview.append(
        text("small", lang(" · Set aside ", " · 已收起 ") + count),
      );
    for (const g of runs) {
      g.card.hidden = hidden(g) !== showHidden;
      if (g.card.hidden) g.detail.open = false;
      g.actions.replaceChildren();
      const button = (label, fn) => {
        const btn = text("button", label, "quiet");
        btn.onclick = () => {
          fn();
          persist();
          update();
        };
        g.actions.append(btn);
      };
      if (g.sensitive) {
        g.actions.append(
          text("strong", lang("Sensitive path observed", "出现敏感路径")),
        );
      } else if (remembered(g)) {
        g.actions.append(
          text("span", lang("Expected · Saved rule", "符合预期 · 已保存规则")),
        );
        const undo = learn.button(g.first.pattern);
        if (undo) g.actions.append(undo);
      } else if (hidden(g)) {
        g.actions.append(
          text(
            "span",
            muted.has(g.token)
              ? lang("Muted", "已忽略")
              : lang("Expected", "符合预期"),
          ),
        );
        button(lang("Undo", "撤销"), () => {
          marks.delete(g.last.id);
          muted.delete(g.token);
        });
      } else {
        const remember = learn.button(g.first.pattern);
        if (remember && !g.items.some((e) => learn.protectedTasks.has(e.task)))
          g.actions.append(remember);
        button(lang("Expected once", "本次符合预期"), () =>
          marks.add(g.last.id),
        );
        if (!legacy)
          button(lang("Mute this pattern", "忽略此类重复"), () => {
            muted.add(g.token);
            if (muted.size > 128) muted.delete(muted.values().next().value);
          });
      }
    }
  }
  toggle.onclick = () => {
    showHidden = !showHidden;
    update();
  };
  for (const g of runs) {
    const first = g.first;
    const card = (g.card = text("article", "", "repeat-card"));
    const heading = text("div", "", "repeat-head");
    const seconds = Math.round((g.last.at - first.at) / 1000);
    const span =
      Math.floor(seconds / 60) +
      lang("m ", " 分 ") +
      (seconds % 60) +
      lang("s", " 秒");
    heading.append(
      text("b", first.resource + " × " + g.items.length),
      text("span", first.agent),
      text("small", time(first.at) + " – " + time(g.last.at) + " · " + span),
    );
    card.append(
      heading,
      text(
        "code",
        chainText(first.chain.slice(0, -1)) + " → " + first.resource,
      ),
    );
    const connected = g.related.filter((items) =>
      items.some((i) => i.kind === "peer"),
    ).length;
    const endpoints = new Set(g.peers.map((e) => e.resource));
    const stats = text(
      "p",
      zh
        ? g.ticks.size + " 次采样中共观测到 " + g.items.length + " 个新子进程。"
        : g.items.length +
            " new child processes observed across " +
            g.ticks.size +
            " samples. ",
    );
    if (connected) {
      stats.append(
        text(
          "span",
          zh
            ? "其中 " +
                connected +
                " 个同时出现 TCP 对端，共 " +
                endpoints.size +
                " 个不同地址。"
            : connected +
                " showed a TCP peer in the same sample, across " +
                endpoints.size +
                (endpoints.size === 1
                  ? " distinct endpoint. "
                  : " distinct endpoints. "),
        ),
      );
      const single = g.peers[0];
      if (endpoints.size === 1)
        stats.append(
          text(
            "strong",
            single.resource +
              (single.listener &&
              g.peers.every(
                (e) =>
                  e.listener?.pid === single.listener.pid &&
                  e.listener.name === single.listener.name,
              )
                ? " · " + single.listener.name
                : ""),
          ),
        );
      stats.append(
        text(
          "span",
          lang(
            " Check for batch work, polling or retries. Request counts and responses are unknown.",
            " 请核对是否在批量处理、轮询或重试。无法确定请求次数和响应结果。",
          ),
        ),
      );
    } else if (first.resource === "sleep") {
      stats.append(
        text(
          "span",
          lang(
            " This may be a timed wait. Check what the parent is waiting for.",
            " 可能在定时等待，请核对父进程等待的条件。",
          ),
        ),
      );
    } else
      stats.append(
        text(
          "span",
          lang(
            " Check whether the task needs repeated launches.",
            " 请核对任务是否需要反复启动该程序。",
          ),
        ),
      );
    const detail = (g.detail = text("details", "", "repeat-evidence"));
    detail.append(
      text(
        "summary",
        lang("View evidence", "查看证据") + " (" + g.items.length + ")",
      ),
    );
    const log = text("ol", "");
    g.items.forEach((item, i) => {
      const li = text("li", "");
      li.append(text("code", time(item.at) + " · " + chainText(item.chain)));
      for (const other of g.related[i]) {
        const label =
          other.kind === "peer"
            ? lang("TCP peer", "TCP 对端")
            : lang("Open path", "打开的路径");
        li.append(
          text(
            "small",
            label +
              " · " +
              other.resource +
              (other.listener
                ? " · " + listenerLabel(other.listener, zh)
                : "") +
              (other.hint ? lang(" · Sensitive", " · 敏感路径") : ""),
          ),
        );
      }
      log.append(li);
    });
    detail.append(log);
    g.actions = text("div", "", "replay-actions");
    card.append(stats, detail, g.actions);
    list.append(card);
  }
  $("repeat-policy").textContent = legacy
    ? lang(
        "Expected marks apply only to this tab.",
        "符合预期标记仅在当前标签页有效。",
      )
    : lang(
        "Expected once sets aside the current observations. Muting also covers future repeats under this parent chain until a sampling gap or restart. Both affect this tab only. Evidence and alerts stay available.",
        "“本次符合预期”只收起当前记录。“忽略此类重复”也会收起同一父进程链下该程序后续的重复行为，直到采样中断或父进程重启。两者仅在本标签页生效，原始证据与告警仍保留。",
      );
  $("repeat-policy").hidden = !runs.length;
  update();
  learn.listen(update);
  return () => ({ ...saved(), showHidden });
}
