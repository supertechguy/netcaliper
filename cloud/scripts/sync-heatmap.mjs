// SPDX-License-Identifier: GPL-3.0-only
// The dashboard renders survey heatmaps with the device's own heatmap.js (one implementation, one
// shared test vector). Copies it into public/; `--check` exits non-zero when the copy is stale (CI).
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const src = join(here, "..", "..", "device", "netcaliper", "web", "static", "js", "heatmap.js");
const dst = join(here, "..", "public", "heatmap.js");
const text = readFileSync(src, "utf8");
if (process.argv.includes("--check")) {
  let cur = "";
  try {
    cur = readFileSync(dst, "utf8");
  } catch {}
  if (cur !== text) {
    console.error("public/heatmap.js is stale: run `node scripts/sync-heatmap.mjs`");
    process.exit(1);
  }
} else {
  writeFileSync(dst, text);
}
