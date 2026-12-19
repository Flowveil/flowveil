// Licensed under the Apache License, Version 2.0.
"use strict";

// The monitor views share one immutable local snapshot. PID-only
// snapshots retain their simpler chart and evidence navigation.
function mountNavigation({
  data,
  zh,
  $,
  text,
  set,
  charts,
  resources,
  chartSettings,
  previous,
  live,
}) {
  if (!data.review) return;
  const lang = (en, cn) => (zh ? cn : en);
  const screens = {
    overview: lang("Overview", "概览"),
    ...(data.review.prompts
      ? { prompts: lang("Prompt audit", "提示词审计") }
      : {}),
    sessions: lang("Sessions", "会话"),
    activity: lang("Activity", "活动"),
    files: lang("Files", "文件"),
    network: lang("Network", "网络"),
    resources: lang("Resources", "资源"),
    alerts: lang("Alerts", "告警"),
    settings: lang("Settings", "设置"),
  };
  const nav = $("sections");
  nav.hidden = false;
  for (const id of ["resources", "preferences", "file-scope"])
    $(id).hidden = false;
  nav.parentElement.classList.add("monitor-nav");
  document.body.classList.add("monitor-view");
  const title = $("screen-title");
  const aliases = {
    tasks: "overview",
    "task-scope": "overview",
    replay: "activity",
    history: "activity",
    breakdown: "activity",
    evidence: "activity",
    brief: "overview",
    review: "alerts",
    unread: "alerts",
    repeats: "alerts",
    "file-audit": "files",
    "network-audit": "network",
    health: "settings",
    "target-panel": "settings",
  };
  const readPage = () => {
    const hash = location.hash.slice(1);
    const name = new URLSearchParams(hash).get("page") || hash;
    return Object.hasOwn(screens, name)
      ? name
      : Object.hasOwn(aliases, name)
        ? aliases[name]
        : "overview";
  };
  let current = previous || readPage();
  const panels = [];
  function assign(selector, pages) {
    for (const node of document.querySelectorAll(selector))
      panels.push([node, pages.split(" ")]);
  }
  assign(
    ".zone,#task-scope,#tasks,#brief > .line:first-child,#daily",
    "overview",
  );
  assign("#applications", "overview activity");
  assign("#brief", "overview activity alerts settings");
  assign("#health,#target-panel,#preferences,#known-patterns", "settings");
  assign(
    "#alert-center,#observation-key,#priorities,#review,#repeats",
    "alerts",
  );
  assign("#brief > .line:not(:first-child),#trace-panel", "activity alerts");
  assign("#prompts", "prompts");
  assign("#sessions", "sessions");
  assign("#replay,.charts", "activity");
  assign("#audit", "files network");
  assign("#file-audit,.splits > :first-child,#file-scope", "files");
  assign("#network-audit,.splits > :last-child", "network");
  assign("#resources", "resources");
  assign("#breakdown,.splits,#evidence,#rows", "activity files network");
  const split = document.querySelector(".splits");
  // Both distribution charts are available for cross-filtering on Activity.
  const choices = [];
  for (const [id, label] of Object.entries(screens)) {
    const link = text("a", label);
    link.href = "#" + id;
    link.dataset.page = id;
    nav.append(link);
    choices.push(link);
  }
  const review = data.review;
  const active = data.targets?.filter((t) => t.active).length;
  const notes = $("preferences");
  notes.append(
    text("h2", lang("Monitoring scope", "监控范围")),
    text(
      "code",
      review.workspaces.join(" · ") ||
        lang("No workspace selected", "未设置工作区"),
    ),
    text(
      "p",
      data.changes
        ? lang(
            "Workspace metadata comparison enabled",
            "工作区元数据比较已启用",
          )
        : lang("Workspace metadata comparison off", "工作区元数据比较未启用"),
    ),
    text("p", $("policy-summary").textContent),
  );
  const rules = text("button", lang("Manage allowlist", "管理白名单"), "quiet");
  rules.onclick = () => $("rules").showModal();
  notes.append(
    rules,
    text(
      "p",
      lang(
        "Change monitored executables, workspaces and file patterns at monitor startup. Exact trust rules are available when a trust store is configured.",
        "监控程序、工作区和路径规则在启动时配置。配置了信任存储后，可管理精确文件信任规则。",
      ),
    ),
  );
  set(
    "file-scope",
    data.changes
      ? lang("Workspace · ", "工作区 · ") + review.workspaces.join(" · ")
      : lang(
          "Only open paths are shown. Enable --audit-workspace at startup to compare metadata.",
          "当前仅显示打开的路径。启动时添加 --audit-workspace 可比较文件元数据。",
        ),
  );
  const summary = $("overview-links");
  const day = review.activity;
  const shortcuts = [
    [
      "alerts",
      live
        ? lang("Sensitive paths today", "今日敏感路径记录")
        : lang("Sensitive path observations", "敏感路径记录"),
      day.matches,
    ],
    [
      "resources",
      lang("CPU · Resident memory", "CPU · 常驻内存"),
      resources.total || "—",
    ],
    [
      "settings",
      live
        ? lang("Active targets", "正在运行的目标")
        : lang("Last matched targets", "上次匹配的目标"),
      data.targets ? active + " / " + data.targets.length : "—",
    ],
  ];
  if (review.prompts) {
    const turns = review.prompts.turns.filter((t) => !t.missing_submit);
    shortcuts.unshift([
      "prompts",
      lang("Prompt audit", "提示词审计"),
      review.prompts.mode === "off"
        ? lang("Off", "已关闭")
        : turns.length +
          lang(turns.length === 1 ? " prompt" : " prompts", " 条提示词"),
    ]);
  }
  for (const [page, label, value] of shortcuts) {
    const a = text("a", "");
    a.href = "#" + page;
    a.append(text("span", label), text("b", value), text("span", "↗"));
    summary.append(a);
  }
  $("screen-freeze").onclick = () => $("refresh").click();
  function show(page, scroll) {
    current = page;
    document.body.dataset.view = page;
    for (const [el, pages] of panels)
      el.classList.toggle("page-off", !pages.includes(page));
    for (const link of choices) {
      if (link.dataset.page === page) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    if (page === "activity")
      for (const el of split.children) el.classList.remove("page-off");
    $("screen-head").hidden = page === "overview";
    title.textContent = screens[page];
    $("screen-freeze").hidden = !live;
    $("screen-freeze").textContent = $("refresh").textContent;
    $("screen-note").textContent =
      lang("Snapshot · ", "快照 · ") +
      new Date(data.series.at(-1)?.at ?? data.at).toLocaleString(
        zh ? "zh-CN" : "en-GB",
      );
    if (page === "resources") resources.render?.();
    for (const chart of charts.values())
      if (chart.getDom().clientWidth) chart.resize();
    if (scroll) window.scrollTo({ top: 0, behavior: "instant" });
  }
  function go(page) {
    if (page !== current) {
      const params = chartSettings();
      params.set("page", page);
      try {
        history.pushState(history.state, "", "#" + params);
      } catch {
        location.hash = page;
      }
    }
    show(page, true);
  }
  function click(event) {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey)
      return;
    const link = event.target.closest("a[href^='#']");
    if (!link) return;
    const hash = link.getAttribute("href").slice(1) || "overview";
    if (!Object.hasOwn(screens, hash) && !Object.hasOwn(aliases, hash)) return;
    event.preventDefault();
    go(screens[hash] ? hash : aliases[hash]);
    if (aliases[hash]) $(hash)?.scrollIntoView({ block: "start" });
  }
  const back = () => show(readPage(), true);
  document.addEventListener("click", click);
  window.addEventListener("hashchange", back);
  show(current, false);
  return {
    go,
    current: () => current,
    dispose() {
      document.removeEventListener("click", click);
      window.removeEventListener("hashchange", back);
      return current;
    },
  };
}
