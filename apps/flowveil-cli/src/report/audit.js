// Licensed under the Apache License, Version 2.0.
"use strict";

// Labels describe the process observed listening at that moment. Never look
// up a historical peer in the current listener table.
function listenerLabel(listener, zh) {
  if (!listener) return zh ? "未确认监听程序" : "Listener unknown";
  const proxy =
    /^(?:ClashX(?: Pro)?|clash(?:-meta)?|mihomo|sing-box|v2ray|xray)$/i.test(
      listener.name,
    );
  return (
    listener.name +
    " · PID " +
    listener.pid +
    (listener.wildcard ? (zh ? " · 通配地址" : " · Wildcard bind") : "") +
    (proxy
      ? zh
        ? " · 可能经过代理，后续目的地不可见"
        : " · Possible proxy, onward destination unknown"
      : "")
  );
}

function mountAudit({
  data,
  zh,
  $,
  text,
  time,
  chainText,
  appByPid,
  appName,
  loopback,
  previous,
}) {
  const { review, changes } = data;
  const lang = (en, cn) => (zh ? cn : en);
  const stamp = (at) =>
    new Date(at).toLocaleString(zh ? "zh-CN" : "en-GB", { hour12: false });
  const block = (id, title) => {
    const detail = text("details", "");
    const summary = text("summary", "");
    const preview = text("span", "");
    summary.append(text("b", title), preview);
    const body = text("div", "", "audit-body");
    detail.id = id;
    detail.append(summary, body);
    $("audit").append(detail);
    $("audit").hidden = false;
    return { preview, body };
  };
  const describe = (el, s) => el.append(text("p", s));
  const row = (list, heading, body) => {
    const line = text("div", "", "audit-line");
    line.append(text("b", heading), text("span", body));
    list.append(line);
  };
  if (review.listeners) {
    const { preview, body } = block(
      "network-audit",
      lang("TCP connections", "TCP 连接归因"),
    );
    const groups = new Map();
    const add = (addr, listener, source, at) => {
      const key = JSON.stringify([addr, listener, at ? source : null]);
      if (!groups.has(key))
        groups.set(key, { addr, listener, at, sources: new Set() });
      groups.get(key).sources.add(source);
    };
    for (const [pid, addr] of data.peers) {
      const app = appByPid.get(String(pid));
      const program = data.processes[pid]?.[0] || "";
      add(
        addr,
        review.listeners[addr],
        (app ? appName(app.profile.agent) + " → " : "") +
          program +
          " (" +
          pid +
          ")",
      );
    }
    const current = groups.size;
    const known = [...groups.values()].filter((g) => g.listener);
    const names = [...new Set(known.map((g) => g.listener.name))];
    for (const e of [...(review.replay?.events || [])].reverse()) {
      if (e.kind === "peer")
        add(e.resource, e.listener, e.agent + " → " + chainText(e.chain), e.at);
    }
    preview.textContent = zh
      ? "最近采样 " + current + " 个对端"
      : current + " peer" + (current === 1 ? "" : "s") + " at last sample";
    if (names.length)
      preview.append(text("strong", " · " + names.slice(0, 3).join(", ")));
    if (!current && groups.size)
      preview.append(
        text("strong", lang(" · See recent activity", " · 查看近期活动")),
      );
    describe(
      body,
      lang(
        "A local match identifies a listening process. Direction, data transfers and any destination beyond a proxy are unknown.",
        "本机匹配显示采样时监听该地址的进程。无法确认连接方向、数据传输或代理之后的目的地。",
      ),
    );
    const entries = [...groups.values()];
    for (const past of [false, true]) {
      const section = entries.filter((g) => !!g.at === past);
      if (!section.length) continue;
      const title = past
        ? lang(
            "Recent replay · Latest observation per process chain and endpoint",
            "近期回放 · 每条进程链与对端的最近记录",
          )
        : lang("Last sample", "最近一次采样");
      const list = text("div", "", "audit-scroll");
      body.append(text("h3", title), list);
      for (const { addr, listener, at, sources } of section.slice(0, 100)) {
        const local = loopback(addr);
        const entry = text("article", "");
        entry.append(
          text("code", addr),
          text(
            "strong",
            local
              ? listenerLabel(listener, zh)
              : lang("Non-loopback TCP peer", "非回环 TCP 对端"),
          ),
        );
        if (at) entry.append(text("small", stamp(at)));
        describe(
          entry,
          [...sources].slice(0, 6).join(" · ") +
            (sources.size > 6 ? " +" + (sources.size - 6) : ""),
        );
        list.append(entry);
      }
      if (section.length > 100)
        describe(
          body,
          lang("Showing 100 of ", "仅显示 100 项，共 ") + section.length,
        );
    }
    if (!groups.size)
      describe(
        body,
        lang(
          "No TCP peers in the latest sample or retained replay.",
          "最近采样和保留的回放中未发现 TCP 对端。",
        ),
      );
  }
  if (!changes) return;
  const { preview, body } = block(
    "file-audit",
    lang("Workspace changes", "工作区变更"),
  );
  const labels = zh
    ? ["新增", "变更", "删除"]
    : ["Added", "Changed", "Removed"];
  const summary = changes.counts.map((n, i) => labels[i] + " " + n);
  const total = changes.counts.reduce((a, b) => a + b, 0);
  preview.append(text("span", summary.join("  ·  ")));
  if (changes.sensitive)
    preview.append(
      text(
        "strong",
        lang(" · Sensitive ", " · 敏感路径 ") + changes.sensitive,
        "attention",
      ),
    );
  const status = {
    waiting: lang("Waiting for a target", "等待监控目标启动"),
    partial: lang(
      "Partial sample, comparison skipped",
      "采样不完整，已跳过比较",
    ),
    baseline: lang("Baseline captured", "已建立基线"),
    active: lang("Last comparison", "上次比较"),
    unavailable: lang(
      "Workspace unavailable or changing during scan. Comparison skipped.",
      "工作区不可访问或扫描期间发生变化，已跳过比较。",
    ),
    limit: lang(
      "Scan limit reached. Select a smaller workspace.",
      "扫描超出限制，请选择更小的工作区。",
    ),
  }[changes.status];
  if (!["active", "baseline"].includes(changes.status))
    preview.append(text("strong", " · " + status, "attention"));
  const complete = changes.status === "active" || changes.status === "baseline";
  body.append(
    text(
      "h3",
      status +
        (complete
          ? " · " +
            stamp(changes.at) +
            " · " +
            changes.files +
            lang(" files", " 个文件")
          : ""),
    ),
  );
  describe(body, review.workspaces.join(" · "));
  describe(
    body,
    lang(
      "Counts cover this run. Only regular file metadata is compared. Short-lived changes and excluded paths can be missed. An open path cannot identify the author.",
      "计数覆盖本次运行。仅比较普通文件的元数据，短暂变更和排除路径可能不可见。打开同一路径不能证明是谁修改了文件。",
    ),
  );
  if (changes.gaps)
    describe(
      body,
      lang(
        "Coverage gaps occurred. Comparisons restart from a fresh baseline.",
        "存在采样中断，恢复后从新基线开始比较。",
      ),
    );
  const select = text("select", "");
  select.id = "change-filter";
  select.setAttribute(
    "aria-label",
    lang("Filter workspace changes", "筛选工作区变更"),
  );
  [
    lang("All changes", "全部变更"),
    ...labels,
    lang("Sensitive paths", "敏感路径"),
    lang("Observed open", "有打开记录"),
  ].forEach((label, i) => select.append(new Option(label, i)));
  select.value = previous || "0";
  const count = text("span", "");
  const head = text("div", "", "replay-actions");
  head.append(select, count);
  const list = text("div", "", "audit-scroll");
  body.append(head, list);
  const record = (s) =>
    s
      ? s.bytes +
        " B · " +
        stamp(s.modified) +
        "." +
        String(new Date(s.modified).getMilliseconds()).padStart(3, "0")
      : lang("Absent", "不存在");
  const roots = [...review.workspaces].sort((a, b) => b.length - a.length);
  const rows = changes.events.map((e) => {
    const kind = !e.before ? 0 : !e.after ? 2 : 1;
    const root = roots.find((r) => e.path.startsWith(r + "/"));
    const detail = text("details", "");
    const title = text("summary", "");
    const delta = (e.after?.bytes || 0) - (e.before?.bytes || 0);
    title.append(
      text("small", time(e.at)),
      text("b", labels[kind], "kind-" + kind),
      text("code", root ? e.path.slice(root.length + 1) : e.path),
      text("span", (delta > 0 ? "+" : "") + delta + " B"),
    );
    if (e.open.length)
      title.append(text("strong", lang("Observed open", "有打开记录")));
    if (e.sensitive)
      title.append(text("strong", lang("Sensitive", "敏感路径"), "attention"));
    const diff = text("div", "", "metadata");
    diff.append(text("code", e.path));
    row(diff, lang("Before", "变更前"), record(e.before));
    row(diff, lang("After", "变更后"), record(e.after));
    if (e.replaced)
      describe(
        diff,
        lang(
          "File identity changed at this path.",
          "该路径对应的文件已被替换。",
        ),
      );
    else if (kind === 1 && !delta)
      describe(
        diff,
        lang(
          "Modification time changed. Content differences are unknown.",
          "修改时间发生变化，无法确认内容差异。",
        ),
      );
    if (e.open.length)
      row(
        diff,
        lang("Observed open nearby", "相邻采样中曾打开"),
        e.open.map(chainText).join(" · "),
      );
    else
      describe(
        diff,
        lang(
          "No matching open path on a monitored process.",
          "未观测到受监控进程打开该路径。",
        ),
      );
    detail.append(title, diff);
    list.append(detail);
    return { detail, kind, e };
  });
  select.onchange = () => {
    let shown = 0;
    for (const { detail, kind, e } of rows) {
      detail.hidden = ![
        true,
        kind === 0,
        kind === 1,
        kind === 2,
        e.sensitive,
        !!e.open.length,
      ][Number(select.value)];
      if (!detail.hidden) shown++;
    }
    count.textContent = zh
      ? "显示 " +
        shown +
        " 项 · 保留最近 " +
        rows.length +
        " 项 · 共 " +
        total +
        " 项"
      : shown + " shown · " + rows.length + " retained · " + total + " total";
  };
  select.onchange();
  return () => select.value;
}
