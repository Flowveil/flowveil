// Licensed under the Apache License, Version 2.0.
// Ship the same small offline renderer in macOS dashboards and exported reports.
import { build } from "esbuild";
import { readFileSync, writeFileSync } from "node:fs";
const notices = [
  "echarts/NOTICE",
  "echarts/LICENSE",
  "echarts/licenses/LICENSE-d3",
  "zrender/LICENSE",
  "tslib/LICENSE.txt",
]
  .map((name) =>
    readFileSync("node_modules/" + name, "utf8")
      .replaceAll("\r\n", "\n")
      .trimEnd(),
  )
  .join("\n\n");
const { outputFiles } = await build({
  stdin: {
    contents: `
      import { init, use } from 'echarts/core';
      import { LineChart, BarChart, PieChart } from 'echarts/charts';
      import { GridComponent, TooltipComponent } from 'echarts/components';
      import { CanvasRenderer } from 'echarts/renderers';
      use([LineChart, BarChart, PieChart, GridComponent, TooltipComponent, CanvasRenderer]);
      export { init };`,
    resolveDir: process.cwd(),
  },
  banner: {
    js:
      "/*! Apache ECharts 6.1.0 · Custom Flowveil build with zrender 6.1.0 and tslib 2.3.0\n" +
      notices +
      "\n*/",
  },
  format: "iife",
  globalName: "echarts",
  bundle: true,
  minify: true,
  define: { "process.env.NODE_ENV": '"production"' },
  target: "es2020",
  legalComments: "none",
  write: false,
});
const script = outputFiles[0].text.replace(/[ \t]+$/gm, "");
if (/<\/script|<!--/i.test(script))
  throw Error("Bundle is unsafe to embed in HTML");
writeFileSync("../../apps/flowveil-cli/src/report/echarts.min.js", script);
