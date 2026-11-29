// SPDX-License-Identifier: GPL-3.0-only
// AirMapper survey screen: recorder (point + walk) and heatmap viewer in one. The cursor is where you
// stand; Enter samples there; W starts a walk (samples back to back, placed along the line from the
// start mark to the end mark by time). Holds a screen wake lock while open.
import * as hm from "./heatmap.js";
import { ownKeys, PlanView } from "./planview.js";

const root = document.querySelector(".am-survey");
const id = root.dataset.survey;
const $ = (s) => document.getElementById(s);
const pv = new PlanView($("am-canvas"), {
  w: Number(root.dataset.w), h: Number(root.dataset.h), mpp: Number(root.dataset.mpp), img: root.dataset.img,
});
const LAYERS = ["", "signal", "snr", "aps", "cochannel", "ap", "rate", "rtt", "loss", "roam"];
const NAMES = { signal: "best AP signal", snr: "SNR", aps: "APs above the requirement", cochannel: "co-channel radios",
  ap: "one AP", rate: "TX rate", rtt: "gateway latency", loss: "ping loss", roam: "connected AP" };
let data = null, live = false, busy = false, walking = null, apIndex = 0, wake = null, last = null;

const api = async (path, body) => {
  const r = await fetch(`/api/v1/survey/${id}${path}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body ?? {}),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.detail || `error ${r.status}`);
  return j;
};
const state = (t, cls = "") => { $("am-state").textContent = t; $("am-state").className = cls; };

function filter() {
  const ssids = $("ssids").value.split(",").map((s) => s.trim()).filter(Boolean);
  const req = requirement();
  return { ssids, band: $("band").value, bss_index: data?.body ? aps(ssids)[apIndex] ?? -1 : -1, min_dbm: req.min_dbm };
}
const requirement = () => hm.PRESETS[$("preset").value] || hm.PRESETS.data;

function aps(ssids = filter().ssids) {
  // the APs the per-AP layer can step through: matching the network filter, strongest first
  if (!data?.body) return [];
  const best = new Map();
  for (const c of data.body.cells) for (const [bi, dbm] of c.b) best.set(bi, Math.max(best.get(bi) ?? -999, dbm));
  return [...best.entries()]
    .filter(([bi]) => !ssids.length || ssids.includes(data.body.bss[bi][1]))
    .sort((a, b) => b[1] - a[1]).map(([bi]) => bi);
}

function render() {
  pv.drawBase();
  const layer = $("layer").value;
  const ctx = pv.ctx;
  if (layer && data?.body?.cells?.length) hm.draw(ctx, data.body, layer, filter(), pv.view);
  for (const [x, y, kind] of data?.points || []) {
    const [px, py] = pv.px(x, y);
    ctx.fillStyle = kind === "walk" ? "#9fd89f" : "#e8ffe8";
    ctx.strokeStyle = "#000";
    ctx.beginPath(); ctx.arc(px, py, kind === "walk" ? 2.5 : 4, 0, 2 * Math.PI); ctx.fill(); ctx.stroke();
  }
  if (walking) {
    const [ax, ay] = pv.px(walking.x, walking.y), [bx, by] = pv.px(pv.cursor.x, pv.cursor.y);
    ctx.strokeStyle = "#ffd75a"; ctx.lineWidth = 2; ctx.setLineDash([6, 4]);
    ctx.beginPath(); ctx.moveTo(ax, ay); ctx.lineTo(bx, by); ctx.stroke(); ctx.setLineDash([]);
  }
  pv.drawCursor(walking ? "#ffd75a" : "#7dff7d");
  legend(layer);
}

function legend(layer) {
  const el = $("am-legend");
  el.replaceChildren();
  if (!layer) return;
  const title = document.createElement("div");
  title.textContent = NAMES[layer] + (layer === "ap" && data?.body ? ` — ${apName(aps()[apIndex])}` : "");
  el.append(title);
  if (layer === "roam") {
    const seen = new Set();
    for (const c of data?.body?.cells || []) {
      const bi = c.l?.bi;
      if (bi === null || bi === undefined || seen.has(bi)) continue;
      seen.add(bi);
      el.append(swatch(hm.apHue(data.body.bss[bi][6]), apName(bi)));
    }
    return;
  }
  for (const [v, r, g, b] of hm.SCALES[layer].stops) el.append(swatch([r, g, b], `${v} ${hm.SCALES[layer].unit}`));
}

function swatch(rgb, text) {
  const s = document.createElement("span");
  const box = document.createElement("i");
  box.style.background = `rgb(${rgb.join(",")})`;
  s.append(box, document.createTextNode(text));
  return s;
}

const apName = (bi) => {
  const row = data?.body?.bss?.[bi];
  return row ? `${row[1] || "(hidden)"} ${row[0]} ch ${channel(row[2])}` : "—";
};

const channel = (f) => (f === 2484 ? 14 : f < 2500 ? (f - 2407) / 5 : f < 5925 ? (f - 5000) / 5 : (f - 5950) / 5);

function coverage() {
  if (!data?.body?.cells?.length) { $("am-cover").textContent = ""; return; }
  const f = filter(), c = hm.coverage(data.body, requirement(), { ssids: f.ssids, band: f.band });
  $("am-cover").textContent = c.ok_pct === null ? "" :
    `${$("preset").value}: ${c.ok_pct} % of ${c.area_m2} m² surveyed meets the requirement`;
}

function showLast(sum) {
  const dl = $("am-last");
  dl.replaceChildren();
  const row = (k, v) => { const dt = document.createElement("dt"), dd = document.createElement("dd"); dt.textContent = k; dd.textContent = v; dl.append(dt, dd); };
  if (!sum) return;
  if (sum.best) row("best", `${sum.best.dbm} dBm · ${sum.best.ssid || "(hidden)"} · ${sum.best.bssid}`);
  else row("best", "none of the selected networks heard");
  row("heard", `${sum.mine} of ${sum.heard} BSSIDs${sum.ms ? ` · ${(sum.ms / 1000).toFixed(1)} s` : ""}`);
  if (sum.link) {
    row("link", sum.link.connected ? `${sum.link.signal_dbm} dBm · ${sum.link.tx_rate_mbps ?? "?"} Mb/s · ${sum.link.bssid}` : "not connected");
    if (sum.link.roamed_from) row("roamed", `from ${sum.link.roamed_from}`);
    if (sum.ping) row("gateway", `${sum.ping.received}/${sum.ping.sent} · ${sum.ping.avg_ms ?? "–"} ms`);
  }
  if (sum.errors) row("radio errors", Object.entries(sum.errors).map(([k, v]) => `${k}: ${v}`).join("; "));
}

function update(j) {
  data = { ...data, ...j };
  coverage();
  render();
  const n = data.points?.length || 0;
  if (live) state(`${walking ? "Walking — keep a steady pace, W at the end. " : ""}${n} samples.`, walking ? "warn" : "");
}

async function sample() {
  if (busy || !live) return;
  busy = true;
  try {
    const j = await api("/sample", { x: pv.cursor.x, y: pv.cursor.y, walk: walking?.n ?? null });
    last = j.summary;
    showLast(last);
    update(j);
  } catch (e) {
    state(e.message, "warn");
    if (walking) walking = null;
  } finally {
    busy = false;
  }
  if (walking) setTimeout(sample, 0);
}

async function toggleWalk() {
  if (!live) return;
  if (!walking) {
    try {
      const j = await api("/walk/start", { x: pv.cursor.x, y: pv.cursor.y });
      walking = { n: j.walk, x: pv.cursor.x, y: pv.cursor.y };
      $("b-walk").lastChild.textContent = " End walk";
      sample();
    } catch (e) { state(e.message, "warn"); }
    return;
  }
  const end = { x: pv.cursor.x, y: pv.cursor.y };
  const w = walking;
  walking = null; // the sampling loop stops after the scan in flight
  while (busy) await new Promise((r) => setTimeout(r, 100));
  $("b-walk").lastChild.textContent = " Start walk";
  try {
    const j = await api("/walk/end", end);
    update(j);
    state(`Walk ${w.n}: ${j.placed} samples placed along the line.`);
  } catch (e) { state(e.message, "warn"); }
}

async function undo() {
  if (walking || busy) return;
  try { const j = await api("/undo"); update(j); state(j.removed ? `Removed ${j.removed}.` : "Nothing to undo."); }
  catch (e) { state(e.message, "warn"); }
}

async function finish() {
  if (walking) await toggleWalk();
  try { await api("/end"); } catch (e) { /* the page goes away anyway */ }
  live = false;
  location.href = "/s/airmapper";
}

async function saveOptions() {
  const ssids = $("ssids").value.split(",").map((s) => s.trim()).filter(Boolean);
  try { update(await api("/options", { ssids, preset: $("preset").value })); } catch (e) { state(e.message, "warn"); }
}

function png() {
  pv.canvas.toBlob((b) => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(b);
    a.download = `${document.title.split(" · ")[0].replace(/[^\w.-]+/g, "_")}-${$("layer").value || "plan"}.png`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  });
}

async function keepAwake() {
  try { if ("wakeLock" in navigator && document.visibilityState === "visible") wake = await navigator.wakeLock.request("screen"); }
  catch (e) { /* not allowed here: the kiosk falls back to its blank timer */ }
}

ownKeys((e) => {
  const step = e.shiftKey ? 0.1 : 0.5;
  const moves = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] };
  if (moves[e.key]) { pv.move(...moves[e.key]); return true; }
  const k = e.key.toLowerCase();
  if (e.key === "Enter" || e.key === " ") {
    const a = document.activeElement;
    if (a !== pv.canvas && a !== document.body) return false; // a focused button/link does its own thing
    sample();
    return true;
  }
  if (k === "w") { toggleWalk(); return true; }
  if (k === "u") { undo(); return true; }
  if (k === "f") { finish(); return true; }
  if (k === "e") { png(); return true; }
  if (k === "b") { const s = $("band"); s.selectedIndex = (s.selectedIndex + 1) % s.options.length; coverage(); render(); return true; }
  if (e.key === "+" || e.key === "=") { pv.setZoom(pv.zoom * 1.5); return true; }
  if (e.key === "-" || e.key === "_") { pv.setZoom(pv.zoom / 1.5); return true; }
  if (e.key === "[" || e.key === "]") {
    const n = aps().length;
    if (n) apIndex = (apIndex + (e.key === "]" ? 1 : n - 1)) % n;
    $("layer").value = "ap"; render(); return true;
  }
  if (/^[0-9]$/.test(e.key)) {
    const v = LAYERS[Number(e.key)];
    if (v !== undefined && [...$("layer").options].some((o) => o.value === v)) { $("layer").value = v; render(); }
    return true;
  }
  return false;
});

pv.onchange = render;
pv.canvas.addEventListener("dblclick", (e) => { pv.cursor = pv.toWorld(e); sample(); });
$("b-sample").addEventListener("click", sample);
$("b-walk").addEventListener("click", toggleWalk);
$("b-undo").addEventListener("click", undo);
$("b-end").addEventListener("click", finish);
$("b-png").addEventListener("click", png);
$("layer").addEventListener("change", render);
$("band").addEventListener("change", () => { coverage(); render(); });
$("ssids").addEventListener("change", saveOptions);
$("preset").addEventListener("change", saveOptions);
document.addEventListener("visibilitychange", keepAwake);
window.addEventListener("pagehide", () => { if (live) navigator.sendBeacon(`/api/v1/survey/${id}/stop`); });

(async () => {
  const r = await fetch(`/api/v1/survey/${id}/data`);
  data = await r.json();
  const pts = data.points || [];
  if (pts.length) pv.cursor = { x: pts[pts.length - 1][0], y: pts[pts.length - 1][1] };
  if (pts.length) $("layer").value = "signal";
  coverage();
  render();
  pv.canvas.focus();
  state(root.dataset.mode === "active" ? "Connecting to the saved network…" : "Starting the radios…");
  try {
    const j = await api("/start");
    live = true;
    state(`Ready on ${(j.scan_radios || []).join(", ") || "the test radio"}${j.gateway ? ` · gateway ${j.gateway}` : ""}. ` +
      "Put the cursor where you stand; Enter samples.");
    keepAwake();
  } catch (e) {
    state(`Viewing only: ${e.message}`, "warn");
  }
})();
