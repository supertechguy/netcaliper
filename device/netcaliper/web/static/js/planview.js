// SPDX-License-Identifier: GPL-3.0-only
// AirMapper: a floor plan on a canvas with a keyboard/trackball cursor and zoom. World units are
// metres on the survey screen and plan pixels on the calibration screen (mpp = 1).
export class PlanView {
  constructor(canvas, { w, h, mpp = 1, img = "" }) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.W = w * mpp;
    this.H = h * mpp;
    this.mpp = mpp;
    this.zoom = 1;
    this.cursor = { x: this.W / 2, y: this.H / 2 };
    this.image = null;
    this.onchange = () => {};
    if (img) {
      const im = new Image();
      im.onload = () => { this.image = im; this.onchange(); };
      im.src = img;
    }
    new ResizeObserver(() => this.resize()).observe(canvas.parentElement);
    this.resize();
    canvas.addEventListener("click", (e) => { this.cursor = this.toWorld(e); this.onchange(); });
  }

  resize() {
    const r = this.canvas.getBoundingClientRect();
    this.canvas.width = Math.max(200, Math.floor(r.width));
    this.canvas.height = Math.max(200, Math.floor(r.height));
    this.fit();
    this.onchange();
  }

  fit() {
    const base = Math.min(this.canvas.width / this.W, this.canvas.height / this.H) * 0.98;
    this.scale = base * this.zoom;
    // keep the cursor in view when zoomed; centre the plan otherwise
    const cx = this.zoom > 1 ? this.cursor.x : this.W / 2, cy = this.zoom > 1 ? this.cursor.y : this.H / 2;
    this.ox = this.canvas.width / 2 - cx * this.scale;
    this.oy = this.canvas.height / 2 - cy * this.scale;
    if (this.zoom === 1) {
      this.ox = (this.canvas.width - this.W * this.scale) / 2;
      this.oy = (this.canvas.height - this.H * this.scale) / 2;
    }
  }

  get view() { return { scale: this.scale, ox: this.ox, oy: this.oy }; }

  setZoom(z) {
    this.zoom = Math.max(1, Math.min(6, z));
    this.fit();
    this.onchange();
  }

  move(dx, dy) {
    this.cursor = {
      x: Math.max(0, Math.min(this.W, this.cursor.x + dx)),
      y: Math.max(0, Math.min(this.H, this.cursor.y + dy)),
    };
    if (this.zoom > 1) this.fit();
    this.onchange();
  }

  toWorld(e) {
    const r = this.canvas.getBoundingClientRect();
    const x = (e.clientX - r.left - this.ox) / this.scale, y = (e.clientY - r.top - this.oy) / this.scale;
    return { x: Math.max(0, Math.min(this.W, x)), y: Math.max(0, Math.min(this.H, y)) };
  }

  px(x, y) { return [this.ox + x * this.scale, this.oy + y * this.scale]; }

  drawBase() {
    const { ctx, canvas } = this;
    ctx.fillStyle = "#050805";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    if (this.image) {
      ctx.drawImage(this.image, this.ox, this.oy, this.W * this.scale, this.H * this.scale);
    } else {
      ctx.fillStyle = "#0c140c";
      ctx.fillRect(this.ox, this.oy, this.W * this.scale, this.H * this.scale);
      const unit = this.mpp === 1 ? 50 : 1; // grid: 1 m (survey) or 50 px (calibration)
      ctx.lineWidth = 1;
      for (let i = 0; i <= this.W / unit; i++) {
        ctx.strokeStyle = i % 5 ? "#132313" : "#1f3a1f";
        const [x] = this.px(i * unit, 0);
        ctx.beginPath(); ctx.moveTo(x, this.oy); ctx.lineTo(x, this.oy + this.H * this.scale); ctx.stroke();
      }
      for (let j = 0; j <= this.H / unit; j++) {
        ctx.strokeStyle = j % 5 ? "#132313" : "#1f3a1f";
        const [, y] = this.px(0, j * unit);
        ctx.beginPath(); ctx.moveTo(this.ox, y); ctx.lineTo(this.ox + this.W * this.scale, y); ctx.stroke();
      }
    }
  }

  drawCursor(colour = "#7dff7d") {
    const { ctx } = this;
    const [x, y] = this.px(this.cursor.x, this.cursor.y);
    ctx.strokeStyle = "#000";
    ctx.lineWidth = 4;
    for (const s of [colour]) {
      ctx.beginPath(); ctx.arc(x, y, 9, 0, 2 * Math.PI); ctx.stroke();
      ctx.strokeStyle = s; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(x, y, 9, 0, 2 * Math.PI);
      ctx.moveTo(x - 15, y); ctx.lineTo(x - 4, y); ctx.moveTo(x + 4, y); ctx.lineTo(x + 15, y);
      ctx.moveTo(x, y - 15); ctx.lineTo(x, y - 4); ctx.moveTo(x, y + 4); ctx.lineTo(x, y + 15);
      ctx.stroke();
    }
  }
}

/** Keys for a page that owns the arrows: runs before nav.js (which would move focus instead). */
export function ownKeys(handler) {
  window.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.altKey || e.metaKey) return;
    const t = document.activeElement;
    if (t && (["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName) || t.isContentEditable)) return;
    if (handler(e)) { e.preventDefault(); e.stopImmediatePropagation(); }
  }, { capture: true });
}
