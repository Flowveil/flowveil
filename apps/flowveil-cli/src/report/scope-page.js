// Licensed under the Apache License, Version 2.0.
"use strict";
mountViewer(({ zh, tr, previous }) => {
  const task = JSON.parse(document.getElementById("evidence-data").textContent);
  drawTaskScope(task, { zh, tr, archive: true });
  const rows = [...document.querySelectorAll("#task-scope details")];
  rows.forEach((row, i) => {
    row.open = !!previous.open?.[i];
  });
  return () => ({ open: rows.map((row) => row.open) });
});
