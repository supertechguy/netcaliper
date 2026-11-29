// SPDX-License-Identifier: GPL-3.0-only
// AirMapper calibration: pick two points on the plan (click, or arrows + Enter); the form posts them in
// plan pixels with the real distance between them.
import { ownKeys, PlanView } from "./planview.js";

const root = document.querySelector(".am-calibrate");
const $ = (s) => document.getElementById(s);
const pv = new PlanView($("am-canvas"), { w: Number(root.dataset.w), h: Number(root.dataset.h), img: root.dataset.img });
let pts = [];

function render() {
  pv.drawBase();
  const ctx = pv.ctx;
  if (pts.length === 2) {
    const [a, b] = pts.map((p) => pv.px(p.x, p.y));
    ctx.strokeStyle = "#ffd75a"; ctx.lineWidth = 2;
    ctx.beginPath(); ctx.moveTo(...a); ctx.lineTo(...b); ctx.stroke();
  }
  for (const p of pts) {
    const [x, y] = pv.px(p.x, p.y);
    ctx.fillStyle = "#ffd75a"; ctx.beginPath(); ctx.arc(x, y, 6, 0, 2 * Math.PI); ctx.fill();
  }
  pv.drawCursor();
}

function pick() {
  pts = pts.length >= 2 ? [] : pts;
  pts.push({ ...pv.cursor });
  const r = (v) => Math.round(v);
  ["x1", "y1", "x2", "y2"].forEach((k) => { $(k).value = ""; });
  pts.forEach((p, i) => { $(`x${i + 1}`).value = r(p.x); $(`y${i + 1}`).value = r(p.y); });
  $("cal-points").textContent = pts.length === 2
    ? `Points ${pts.map((p) => `(${r(p.x)}, ${r(p.y)})`).join(" → ")}: ${r(Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y))} px apart. Now the real distance:`
    : "First point set; pick the second.";
  if (pts.length === 2) $("dist").focus();
  render();
}

ownKeys((e) => {
  const step = (e.shiftKey ? 1 : 10) * Math.max(1, pv.W / 1000);
  const moves = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] };
  if (moves[e.key]) { pv.move(...moves[e.key]); return true; }
  if (e.key === "Enter" && (document.activeElement === pv.canvas || document.activeElement === document.body)) { pick(); return true; }
  if (e.key === "+" || e.key === "=") { pv.setZoom(pv.zoom * 1.5); return true; }
  if (e.key === "-") { pv.setZoom(pv.zoom / 1.5); return true; }
  return false;
});
pv.onchange = render;
pv.canvas.addEventListener("click", () => setTimeout(pick, 0)); // after PlanView moved the cursor
pv.canvas.focus();
render();
