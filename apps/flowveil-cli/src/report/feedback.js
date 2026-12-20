// Licensed under the Apache License, Version 2.0.
"use strict";

// Only explicit judgments contribute. Read marks, review, silence and launch
// rules all have different meanings and must never be used to infer a vote.
function mountFeedback({
  state,
  text,
  l,
  submit,
  top,
  learn,
  chainText,
  onChange,
}) {
  if (!state) return;
  const { totals, entries } = state;
  const labels = {
    expected: l("Expected for this task", "符合本次任务"),
    abnormal: l("Confirmed abnormal", "确认异常"),
    correct: l("Correct link", "关联正确"),
    wrong: l("Wrong link", "关联错误"),
  };
  const stats = text("section", "", "feedback-stats");
  stats.id = "feedback-stats";
  stats.setAttribute("aria-live", "polite");
  top.after(stats);
  function updateStats() {
    const verdicts = totals.expected + totals.abnormal;
    const links = totals.correct + totals.wrong;
    stats.hidden = !submit && !verdicts && !links;
    stats.replaceChildren();
    for (const [key, label, total] of [
      ["expected", l("False alert rate", "误报率"), verdicts],
      ["abnormal", l("Confirmed alert rate", "有效告警率"), verdicts],
      ["correct", l("Prompt link accuracy", "提示词关联准确率"), links],
    ]) {
      const count = totals[key];
      const metric = text("div", "");
      metric.dataset.metric = key;
      metric.append(
        text("span", label),
        text("b", total ? Math.round((1000 * count) / total) / 10 + "%" : "—"),
        text("small", count + " / " + total),
      );
      stats.append(metric);
    }
    stats.append(
      text(
        "small",
        l(
          "Local feedback only. Alert decisions and prompt links are counted separately.",
          "仅统计本地已反馈的样本。告警判断和提示词关联分别计数。",
        ),
      ),
    );
  }
  updateStats();

  function controls(parent, id, dimension, current) {
    const verdict = dimension === "verdict";
    const choices = verdict ? ["expected", "abnormal"] : ["correct", "wrong"];
    if (current) choices.push("clear");
    for (const choice of choices) {
      const button = text(
        "button",
        labels[choice] ??
          (verdict
            ? l("Undo decision", "撤销判断")
            : l("Undo link feedback", "撤销关联反馈")),
        "quiet",
      );
      button.dataset[verdict ? "verdict" : "linkVote"] = choice;
      if (choice !== "clear")
        button.setAttribute("aria-pressed", current === choice);
      button.disabled = current === choice;
      button.onclick = () =>
        submit(button, ["feedback", id, dimension, choice].join(" "), () => {
          // Mirror the acknowledged change until the next live report reload.
          const entry = (entries[id] ??= { links: {} });
          const target = verdict ? entry : entry.links;
          if (current) totals[current]--;
          if (choice === "clear") delete target[dimension];
          else {
            target[dimension] = choice;
            totals[choice]++;
          }
          if (!entry.verdict && !Object.keys(entry.links).length)
            delete entries[id];
          updateStats();
          onChange(id, verdict && choice !== "clear");
        });
      parent.append(button);
    }
  }
  function render(row, members, expected) {
    const editable = submit && !expected;
    for (const prompt of row.querySelectorAll(
      ".alert-prompt[data-link-finding]",
    )) {
      const id = Number(prompt.dataset.linkFinding);
      const sample = prompt.dataset.linkSample;
      const vote = entries[id]?.links[sample];
      if (!editable && !vote) continue;
      const line = text("div", "", "feedback-actions link-feedback");
      line.append(
        text(
          "small",
          editable
            ? l("Is this the right prompt?", "关联到正确的提示词了吗？")
            : labels[vote],
        ),
      );
      if (editable) controls(line, id, sample, vote);
      if (vote === "wrong") {
        line.append(
          text(
            "small",
            l(
              "Flagged by you. Check the original evidence.",
              "你已标记关联错误，请以原始证据为准。",
            ),
            "link-disputed",
          ),
        );
      }
      prompt.append(line);
    }
    const offered = new Set();
    for (const [index, item] of members.entries()) {
      const verdict = entries[item.id]?.verdict;
      if (!editable && !verdict) continue;
      const group =
        members.length > 1
          ? l("Launch group ", "启动组 ") + (index + 1) + " · "
          : "";
      const title =
        group +
        (labels[verdict] ??
          l("Did this fit your task?", "这次行为符合任务吗？"));
      if (!editable) {
        row.append(
          text(
            "small",
            l("Your decision · ", "你的判断 · ") + title,
            "feedback-record",
          ),
        );
        continue;
      }
      const box = text("details", "", "alert-feedback");
      const summary = text("summary", title);
      if (verdict) summary.dataset.decision = verdict;
      box.append(summary);
      if (group) box.append(text("code", chainText(item.chain)));
      const line = text("div", "", "feedback-actions");
      controls(line, item.id, "verdict", verdict);
      if (
        item.kind === "repeat" &&
        item.pattern &&
        !offered.has(item.pattern)
      ) {
        const rule = learn.button(item.pattern);
        if (rule) line.append(rule);
        offered.add(item.pattern);
      }
      box.append(
        line,
        text(
          "small",
          line.querySelector(".remember")
            ? l(
                "A decision marks this alert as read. Only Always expected saves a launch rule.",
                "判断会将此条告警标为已读。只有「始终符合预期」会保存启动规则。",
              )
            : l(
                "Your decision marks this alert as read. Monitoring continues. Only eligible repeat launches can be saved as rules.",
                "判断会将此条告警标为已读，后续仍会告警。只有符合条件的重复启动可以保存为规则。",
              ),
        ),
      );
      row.append(box);
    }
  }
  return { state, render };
}
