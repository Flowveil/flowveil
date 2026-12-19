// Licensed under the Apache License, Version 2.0.
"use strict";

// Translate the pristine interface before any captured data enters the DOM.
// Use the viewer’s language even when the file came from a different machine.
function mountViewer(render) {
  function prefersChinese() {
    const preferred = navigator.languages?.[0] || navigator.language || "en";
    return /^zh(?:[-_]|$)/i.test(preferred);
  }
  const roots = Array.from(document.body.children).filter((el) =>
    el.matches("header, nav, .zone, main, dialog"),
  );
  const templates = roots.map((el) => el.cloneNode(true));
  const title = document.title;
  let zh = prefersChinese();
  function draw(previous) {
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
    return render({ zh, tr, previous });
  }
  let cleanup = draw({});
  window.addEventListener("languagechange", () => {
    const next = prefersChinese();
    if (next === zh) return;
    const previous = cleanup();
    zh = next;
    roots.forEach((el, i) => {
      const clone = templates[i].cloneNode(true);
      el.replaceWith(clone);
      roots[i] = clone;
    });
    cleanup = draw(previous);
  });
}
