// Licensed under the Apache License, Version 2.0.
"use strict";

// Translate the pristine interface before any captured data enters the DOM.
// A switch rebuilds the view from the same snapshot, including when frozen.
function mountViewer(render) {
  const storageKey = "flowveil-language";
  const roots = Array.from(document.body.children).filter((el) =>
    el.matches("header, nav, .zone, main, dialog"),
  );
  const templates = roots.map((el) => el.cloneNode(true));
  const title = document.title;
  let language = history.state?.flowveilLanguage || "en";
  try {
    language = localStorage.getItem(storageKey) || language;
  } catch {
    // Some browsers restrict storage on local files.
  }
  function draw(previous) {
    const zh = language === "zh-CN";
    const tr = (label) =>
      zh && Object.hasOwn(zhCN, label) ? zhCN[label] : label;
    document.documentElement.lang = zh ? "zh-CN" : "en";
    document.title = tr(title);
    if (zh) {
      for (const root of roots) {
        const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
        while (walker.nextNode()) {
          const node = walker.currentNode;
          const key = node.data.trim().replace(/\s+/g, " ");
          if (Object.hasOwn(zhCN, key)) node.data = zhCN[key];
        }
        for (const attr of ["aria-label", "placeholder", "title"]) {
          for (const el of root.querySelectorAll("[" + attr + "]"))
            el.setAttribute(attr, tr(el.getAttribute(attr)));
        }
      }
    }
    const cleanup = render({ zh, tr, previous });
    for (const button of document.querySelectorAll("#language button")) {
      button.setAttribute(
        "aria-pressed",
        button.lang === document.documentElement.lang,
      );
      button.onclick = () => {
        if (button.lang === document.documentElement.lang) return;
        const state = cleanup();
        language = button.lang;
        try {
          localStorage.setItem(storageKey, language);
        } catch {
          try {
            history.replaceState(
              { ...history.state, flowveilLanguage: language },
              "",
            );
          } catch {}
        }
        roots.forEach((el, i) => {
          const clone = templates[i].cloneNode(true);
          el.replaceWith(clone);
          roots[i] = clone;
        });
        draw(state);
        document
          .querySelector('#language [aria-pressed="true"]')
          .focus({ preventScroll: true });
      };
    }
  }
  draw({});
}
