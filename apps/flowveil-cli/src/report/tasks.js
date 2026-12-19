// Licensed under the Apache License, Version 2.0.
"use strict";

// Evidence for a combined explanation must occur on a single chain. Seeing
// a test runner and a browser on sibling branches is insufficient.
function taskExplanation(items, lang, loopback) {
  const tests = new Set([
    "npm test",
    "npm run test",
    "yarn test",
    "pnpm test",
    "pytest",
    "jest",
    "vitest",
    "playwright",
    "mocha",
  ]);
  const browsers = new Set(["chrome-headless-shell", "headless_shell"]);
  const compilers = new Set([
    "rustc",
    "clang",
    "clang++",
    "gcc",
    "g++",
    "javac",
    "swiftc",
  ]);
  const find = (match) =>
    items.find((e) => match(e.chain.map(([name]) => name)));
  const result = (kind, proof, en, zh, why, reason) => ({
    kind,
    proof,
    title: proof.agent + lang(" " + en, zh),
    why: lang(why, reason),
  });
  let proof = items.find((e) => e.hint);
  if (proof)
    return result(
      "sensitive",
      proof,
      "had a sensitive path open",
      " 的进程打开了敏感路径",
      "A path matched a sensitive rule. An open file alone cannot confirm a read.",
      "路径命中敏感规则。仅凭文件打开状态无法确认读取。",
    );
  proof = find((names) =>
    names.some(
      (name, i) =>
        tests.has(name) && names.slice(i + 1).some((n) => browsers.has(n)),
    ),
  );
  if (proof)
    return result(
      "browser-test",
      proof,
      "may have run browser tests",
      " 可能运行了浏览器测试",
      "A headless browser appeared under a test runner. Test results are unknown.",
      "测试程序的子进程中出现了无头浏览器。无法确认测试结果。",
    );
  proof = find((names) => names.some((n) => browsers.has(n)));
  if (proof)
    return result(
      "browser",
      proof,
      "used a headless browser",
      " 使用了无头浏览器",
      "A headless browser appeared in this chain. It could be rendering a page or running automation.",
      "进程链中出现了无头浏览器，可能在渲染页面或执行自动化操作。",
    );
  proof = find((names) => names.some((n) => tests.has(n)));
  if (proof)
    return result(
      "tests",
      proof,
      "may have run tests",
      " 可能运行了测试",
      "A test runner appeared in the process chain. Test results are unknown.",
      "进程链中出现了测试程序。无法确认测试结果。",
    );
  proof = find((names) => names.some((n) => compilers.has(n)));
  if (proof)
    return result(
      "build",
      proof,
      "may have compiled code",
      " 可能编译了代码",
      "A compiler appeared in the chain. The build target and result are unknown.",
      "进程链中出现了编译器，无法确认编译目标或结果。",
    );
  proof = find((names) => names.includes("git-remote-https"));
  if (proof)
    return result(
      "remote",
      proof,
      "used Git’s HTTPS helper",
      " 使用了 Git 的 HTTPS 助手",
      "The helper can appear during a fetch or a push. Direction and transfers are unknown.",
      "拉取和推送都可能启动这个助手。无法确认传输方向或内容。",
    );
  proof = find((names) => names.includes("git"));
  if (proof)
    return result(
      "git",
      proof,
      "used Git",
      " 使用了 Git",
      "The process name does not identify the Git operation.",
      "仅凭进程名无法确定具体的 Git 操作。",
    );
  // Select the deepest recognized tool. Process names never reveal arguments.
  const tools = [
    [
      "http",
      /^(curl|wget|httpie)$/,
      "used a web request tool",
      " 使用了网络请求工具",
      "The tool may be making a request. Its URL, response and transfer status are unknown.",
      "该程序可能正在发起请求，无法确认网址、响应或传输结果。",
    ],
    [
      "ssh",
      /^(ssh|scp|sftp|rsync)$/,
      "used a remote access or sync tool",
      " 使用了远程访问或同步工具",
      "The tool name cannot confirm a transfer, remote command or destination.",
      "仅凭工具名称无法确认文件传输、远程命令或目的地。",
    ],
    [
      "archive",
      /^(tar|gzip|gunzip|zip|unzip|7z|xz)$/,
      "used an archive tool",
      " 使用了压缩归档工具",
      "The operation and its result are unknown.",
      "无法确认具体操作和结果。",
    ],
    [
      "file-tool",
      /^(cp|mv|rm|mkdir|touch|cat|sed|awk|head|tail|find|rg|grep|sort|diff|wc|tee)$/,
      "used a file or text utility",
      " 使用了文件或文本处理工具",
      "The tool may operate on a stream. Its name cannot establish that any file changed.",
      "该工具也可处理输入流，不能仅凭名称确认文件变更。",
    ],
    [
      "runtime",
      /^(python(\d+(\.\d+)?)?|node|node_repl|deno|bun|ruby|perl|php)$/,
      "ran a language runtime",
      " 启动了脚本运行环境",
      "This runtime can execute scripts or interactive commands. The code and its purpose are unknown.",
      "运行环境可执行脚本或交互命令。无法确认代码内容和具体用途。",
    ],
    [
      "packages",
      /^(npm|pnpm|yarn|cargo|pip3?|brew)$/,
      "used package or build tooling",
      " 使用了包管理或构建工具",
      "These tools can run scripts and manage dependencies. Installation is unconfirmed.",
      "这些工具可运行脚本、管理依赖，无法确定是否安装了软件。",
    ],
    [
      "shell",
      /^(zsh|sh|bash|fish|dash)$/,
      "ran a shell",
      " 启动了命令行环境",
      "A shell can launch other programs. No command text was collected.",
      "命令行环境可以启动其他程序。未采集命令文本。",
    ],
  ];
  for (const [kind, pattern, en, zh, why, reason] of tools) {
    proof = find((names) => names.some((n) => pattern.test(n.toLowerCase())));
    if (!proof) continue;
    const tool = proof.chain
      .map(([name]) => name)
      .reverse()
      .find((n) => pattern.test(n.toLowerCase()));
    const info = result(
      kind,
      proof,
      en + " · " + tool,
      zh + " · " + tool,
      why,
      reason,
    );
    info.kind += "-" + tool;
    return info;
  }
  proof =
    items.find((e) => e.kind === "peer" && !loopback(e.resource)) ||
    items.find((e) => e.kind === "peer");
  if (proof)
    return result(
      "network",
      proof,
      "had a TCP connection",
      " 的进程存在 TCP 连接",
      "An established TCP peer was visible. Connection direction and transferred data are unknown.",
      "观测到已建立的 TCP 连接。无法确定连接方向或传输内容。",
    );
  proof = items.find((e) => ["workspace", "file", "outside"].includes(e.kind));
  if (proof)
    return result(
      "files",
      proof,
      "had files open",
      " 的进程打开了文件",
      "Open paths cannot establish a read or a write.",
      "打开文件无法证明发生了读取或写入。",
    );
  proof = items.at(-1);
  return result(
    "process",
    proof,
    "showed process activity",
    " 出现了进程活动",
    "The available process names do not identify the purpose.",
    "仅凭现有进程名无法判断任务用途。",
  );
}

function mountTasks({
  data,
  zh,
  tr,
  $,
  text,
  time,
  visible,
  chainText,
  routineFolder,
  loopback,
  replay,
  previous = {},
  openActivity,
  openSession,
}) {
  const log = data.review?.replay;
  if (!log) return;
  const lang = (en, cn) => (zh ? cn : en);
  const byTask = new Map();
  const since = data.review.activity?.since || 0;
  for (const e of log.events) {
    const key = (e.at >= since ? "current/" : "earlier/") + (e.task ?? e.group);
    if (!byTask.has(key)) byTask.set(key, []);
    byTask.get(key).push(e);
  }
  const tasks = [...byTask.values()]
    .map((items) => {
      const facts = taskExplanation(items, lang, loopback);
      const files = items.filter((e) =>
        ["workspace", "file", "outside"].includes(e.kind),
      );
      const peers = items.filter((e) => e.kind === "peer");
      const distinct = (events) => new Set(events.map((e) => e.resource)).size;
      const paths = distinct(files),
        temp = distinct(files.filter((e) => routineFolder(e.resource))),
        addresses = distinct(peers);
      const summary = [];
      if (paths)
        summary.push(
          zh
            ? "有 " +
                paths +
                " 个文件路径处于打开状态" +
                (temp ? "，其中 " + temp + " 个位于临时或缓存目录" : "") +
                "。"
            : paths +
                " distinct file " +
                (paths === 1 ? "path was" : "paths were") +
                " open" +
                (temp
                  ? ", including " + temp + " in temporary or cache folders"
                  : "") +
                ".",
        );
      if (addresses) {
        const local = peers.every((e) => loopback(e.resource));
        const label =
          addresses === 1 &&
          peers.every(
            (e) => e.listener && e.listener.name === peers[0].listener?.name,
          )
            ? peers[0].listener.name
            : null;
        if (local && label) {
          summary.push(
            lang(
              "The only TCP peer was on this Mac, where " +
                label +
                " was listening.",
              "唯一的 TCP 对端在本机，监听程序为 " + label + "。",
            ),
          );
        } else {
          summary.push(
            zh
              ? "观测到 " +
                  addresses +
                  " 个 TCP 对端" +
                  (local ? "，均在本机" : "") +
                  "。"
              : addresses +
                  " TCP " +
                  (addresses === 1 ? "peer was" : "peers were") +
                  " observed" +
                  (local ? " on this Mac" : "") +
                  ".",
          );
        }
      }
      const chains = [
        ...new Map(items.map((e) => [JSON.stringify(e.chain), e])).values(),
      ];
      const first = items[0],
        last = items.at(-1);
      return {
        ...facts,
        first,
        last,
        files,
        peers,
        chains,
        summary: summary.join(zh ? "" : " ") || chainText(facts.proof.chain),
      };
    })
    .sort((a, b) => b.last.at - a.last.at || b.last.id - a.last.id);
  const newest = tasks.find((g) => g.last.at >= since);
  if (
    newest &&
    data.state === "Sampling" &&
    !data.review.incomplete &&
    !data.review.unavailable &&
    !data.review.activity?.traces?.length &&
    (!data.remaining || Date.now() - data.at <= 12000)
  ) {
    $("summary").textContent = visible(
      time(newest.last.at) + " · " + newest.title,
    );
  }
  const panel = $("tasks"),
    list = $("task-list"),
    app = $("task-app"),
    filter = $("task-filter");
  panel.hidden = false;
  app.append(new Option(lang("All applications", "全部应用"), ""));
  for (const name of [...new Set(tasks.map((g) => g.first.agent))].sort())
    app.append(new Option(visible(name), name));
  for (const [value, en, cn] of [
    ["highlights", "Highlights", "重点摘要"],
    ["all", "All activity", "全部活动"],
    ["sensitive", "Sensitive paths", "敏感路径"],
  ])
    filter.append(new Option(lang(en, cn), value));
  app.value = previous.app || "";
  filter.value = previous.filter || "highlights";
  let selected = previous.selected,
    tab = previous.tab || "chains",
    limit = previous.limit || 3;
  const date = (at) =>
    new Date(at).toLocaleDateString(zh ? "zh-CN" : "en-GB", {
      month: "short",
      day: "numeric",
    }) +
    " " +
    time(at);
  const archive = log.events.some((e) => e.task === undefined);
  const help = $("task-help");
  function inspect(g, container) {
    const body = text("div", "", "task-proof");
    body.id = "task-proof";
    body.append(
      text("p", g.why),
      text("code", chainText(g.proof.chain), "task-chain"),
    );
    const actions = text("div", "", "replay-actions");
    const evidence = text("ol", "", "task-evidence");
    const show = (key, events) => {
      tab = key;
      for (const b of actions.querySelectorAll("[data-view]"))
        b.setAttribute("aria-pressed", b.dataset.view === tab);
      evidence.replaceChildren();
      for (const e of events) {
        const row = text("li", "");
        if (key === "chains") row.append(text("code", chainText(e.chain)));
        else {
          row.append(
            text("code", e.resource),
            text("small", time(e.at) + " · " + chainText(e.chain)),
          );
          if (e.hint) row.append(text("strong", tr(e.hint)));
          if (e.listener)
            row.append(text("small", listenerLabel(e.listener, zh)));
        }
        evidence.append(row);
      }
    };
    for (const [key, label] of [
      ["chains", lang("Process chains", "进程链")],
      ["files", lang("Open files", "打开的文件")],
      ["peers", lang("TCP peers", "TCP 对端")],
    ]) {
      const button = text(
        "button",
        label + " (" + g[key].length + ")",
        "quiet",
      );
      button.dataset.view = key;
      button.disabled = !g[key].length;
      button.onclick = () => show(key, g[key]);
      actions.append(button);
    }
    const jump = text(
      "button",
      lang("Replay this observation ↓", "回放这条证据 ↓"),
      "quiet",
    );
    jump.onclick = () => {
      openActivity();
      replay.inspect(g.proof.group);
    };
    const session = text("button", lang("View session", "查看会话"), "quiet");
    session.onclick = () => openSession(g.first.task ?? g.first.group);
    actions.append(session, jump);
    body.append(
      actions,
      evidence,
      text(
        "p",
        lang(
          "File and TCP lists count observations. The summary counts distinct paths and addresses.",
          "文件和 TCP 列表按观测次数计数，摘要中的路径和地址已去重。",
        ),
      ),
    );
    show(tab, g[tab]);
    container.append(body);
  }
  const busy = () =>
    selected !== undefined ||
    !!app.value ||
    filter.value !== "highlights" ||
    limit > 3;
  function render() {
    $("task-reset").hidden = !busy();
    const all = tasks.filter((g) => !app.value || g.first.agent === app.value);
    const seen = new Set();
    let shown = all;
    if (filter.value === "sensitive")
      shown = all.filter((g) => g.kind === "sensitive");
    if (filter.value === "highlights") {
      const current = all.filter((g) => g.last.at >= since);
      shown = current.filter((g) => {
        if (g.kind === "sensitive") return true;
        const id = JSON.stringify([g.first.agent, g.kind]);
        if (seen.has(id)) return false;
        seen.add(id);
        return true;
      });
      shown.sort(
        (a, b) =>
          Number(b.kind === "sensitive") - Number(a.kind === "sensitive"),
      );
      // Keep the newest observation visible even during a day of sensitive matches.
      if (current.length && shown.indexOf(current[0]) >= limit) {
        shown.splice(shown.indexOf(current[0]), 1);
        shown.splice(limit - 1, 0, current[0]);
      }
    }
    list.replaceChildren();
    for (const g of shown.slice(0, limit)) {
      const open = selected === g.first.id;
      const row = text(
        "article",
        "",
        "task-row" + (g.kind === "sensitive" ? " sensitive" : ""),
      );
      const button = text("button", "", "task-heading");
      const range =
        date(g.first.at) +
        (g.first.at === g.last.at ? "" : " – " + time(g.last.at));
      const title = text("span", "");
      title.append(text("b", g.title), text("span", g.summary));
      button.append(
        text("time", range),
        title,
        text(
          "span",
          open ? lang("Close −", "收起 −") : lang("Evidence +", "查看证据 +"),
        ),
      );
      button.setAttribute("aria-expanded", open);
      if (open) button.setAttribute("aria-controls", "task-proof");
      button.onclick = () => {
        selected = open ? undefined : g.first.id;
        tab = "chains";
        const index = [...list.children].indexOf(row);
        render();
        list.children[index].firstElementChild.focus({ preventScroll: true });
      };
      row.append(button);
      if (open) inspect(g, row);
      list.append(row);
    }
    if (!shown.length)
      list.append(
        text(
          "p",
          all.length && filter.value === "highlights"
            ? lang(
                "No activity retained for this day. Choose All activity to see earlier observations.",
                "当天暂无保留的活动。切换到“全部活动”查看更早的记录。",
              )
            : tasks.length
              ? lang("No matching observations.", "暂无匹配记录。")
              : lang(
                  "Waiting for activity between complete samples.",
                  "等待两次完整采样之间出现新活动。",
                ),
          "task-empty",
        ),
      );
    const more = $("task-more");
    more.hidden = limit >= shown.length;
    more.textContent =
      lang("Show more", "查看更多") +
      " (" +
      Math.max(0, shown.length - limit) +
      ")";
    const intro =
      filter.value === "highlights" && all.length
        ? lang(
            "Highlights cover the report day. Choose All activity for all " +
              all.length +
              " groups. ",
            "重点摘要只显示报告当天各类活动的最近记录和敏感记录。切换到“全部活动”可查看 " +
              all.length +
              " 组记录。",
          )
        : "";
    help.textContent =
      (data.remaining && busy()
        ? lang(
            "Refresh paused. Reset view to resume. ",
            "已暂停页面刷新，重置视图后恢复。",
          )
        : "") +
      intro +
      (archive
        ? lang(
            "This archive uses 30-second replay groups. ",
            "历史快照按 30 秒回放分组。",
          )
        : lang(
            "Groups follow one process branch for up to 10 minutes. ",
            "同一进程分支最多归为 10 分钟一组。",
          )) +
      lang(
        "Groups reflect retained observations and may span multiple prompts.",
        "一组活动可能涉及多条指令。",
      );
  }
  filter.onchange = app.onchange = () => {
    selected = undefined;
    limit = 3;
    render();
  };
  $("task-more").onclick = () => {
    limit += 10;
    render();
  };
  $("task-reset").onclick = () => {
    app.value = "";
    filter.value = "highlights";
    filter.onchange();
  };
  render();
  return {
    busy,
    save: () => ({
      app: app.value,
      filter: filter.value,
      selected,
      tab,
      limit,
    }),
  };
}
