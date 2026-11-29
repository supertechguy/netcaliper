// SPDX-License-Identifier: GPL-3.0-only
// AirMapper heatmaps: layer values per surveyed cell + inverse-distance-weighted interpolation, drawn on
// a canvas. JS twin of netcaliper/core/heatmap.py — same formulas and constants; the shared vector in
// device/tests/fixtures/heatmap_vector.json is checked by pytest and vitest. Used by the device UI and,
// copied verbatim, by the cloud dashboard (cloud/public/heatmap.js, drift-checked in CI).

export const IDW_POWER = 2.0;
export const IDW_RADIUS_M = 8.0;
export const COVER_RADIUS_M = 5.0;
export const MIN_DIST_M = 0.25;
export const NO_SIGNAL_DBM = -95.0;
export const NOISE_DEFAULT = { "2.4": -95.0, 5: -101.0, 6: -101.0 };
export const COCHANNEL_MIN_DBM = -82.0;
export const PRESETS = {
  data: { min_dbm: -70, min_snr: 20, min_aps: 1 },
  voice: { min_dbm: -67, min_snr: 25, min_aps: 2 },
  location: { min_dbm: -75, min_snr: 0, min_aps: 3 },
};

export const bandOf = (freq) => (freq < 2500 ? "2.4" : freq < 5925 ? "5" : "6");
const matches = (row, f) =>
  (!(f.ssids && f.ssids.length) || f.ssids.includes(row[1])) && (!f.band || bandOf(row[2]) === f.band);

export function cellValue(cell, bss, layer, f) {
  const heard = (cell.b || []).filter(([bi]) => bi >= 0 && bi < bss.length);
  if (layer === "ap") {
    const hit = heard.find(([bi]) => bi === f.bss_index);
    return hit ? hit[1] : null;
  }
  if (layer === "rate" || layer === "rtt" || layer === "loss") {
    const v = cell.l ? cell.l[layer] : null;
    return v === null || v === undefined ? null : v;
  }
  const mine = heard.filter(([bi]) => matches(bss[bi], f));
  let best = null;
  for (const t of mine) if (best === null || t[1] > best[1]) best = t;
  if (layer === "signal") return best ? best[1] : NO_SIGNAL_DBM;
  if (layer === "snr") {
    if (!best) return 0.0;
    const band = bandOf(bss[best[0]][2]);
    const noise = (cell.nz && cell.nz[band] !== undefined ? cell.nz[band] : NOISE_DEFAULT[band]) ?? -95.0;
    return Math.max(0.0, best[1] - noise);
  }
  if (layer === "aps") {
    const floor = f.min_dbm ?? -67;
    return new Set(mine.filter(([, dbm]) => dbm >= floor).map(([bi]) => bss[bi][6])).size;
  }
  if (layer === "cochannel") {
    if (!best) return 0.0;
    const [freq, radio] = [bss[best[0]][2], bss[best[0]][5]];
    const others = heard.filter(
      ([bi, dbm]) => bss[bi][2] === freq && bss[bi][5] !== radio && dbm >= COCHANNEL_MIN_DBM,
    );
    return new Set(others.map(([bi]) => bss[bi][5])).size;
  }
  throw new Error(`unknown layer ${layer}`);
}

const bucket = (x, y, size) => `${Math.floor(x / size)},${Math.floor(y / size)}`;

export class Field {
  constructor(body, layer, f = {}) {
    this.pts = [];
    this.all = [];
    for (const c of body.cells || []) {
      this.all.push([c.x, c.y]);
      const v = cellValue(c, body.bss || [], layer, f);
      if (v !== null) this.pts.push([c.x, c.y, v]);
    }
    this.buckets = new Map();
    this.pts.forEach(([x, y], i) => push(this.buckets, bucket(x, y, IDW_RADIUS_M), i));
    this.mask = new Map();
    this.all.forEach(([x, y], i) => push(this.mask, bucket(x, y, COVER_RADIUS_M), i));
  }

  covered(x, y) {
    const bx = Math.floor(x / COVER_RADIUS_M), by = Math.floor(y / COVER_RADIUS_M);
    for (let dx = -1; dx <= 1; dx++)
      for (let dy = -1; dy <= 1; dy++)
        for (const i of this.mask.get(`${bx + dx},${by + dy}`) || []) {
          const [px, py] = this.all[i];
          if (Math.hypot(px - x, py - y) <= COVER_RADIUS_M) return true;
        }
    return false;
  }

  valueAt(x, y) {
    if (!this.covered(x, y)) return null;
    const bx = Math.floor(x / IDW_RADIUS_M), by = Math.floor(y / IDW_RADIUS_M);
    let num = 0.0, den = 0.0;
    for (let dx = -1; dx <= 1; dx++)
      for (let dy = -1; dy <= 1; dy++)
        for (const i of this.buckets.get(`${bx + dx},${by + dy}`) || []) {
          const [px, py, v] = this.pts[i];
          const d = Math.hypot(px - x, py - y);
          if (d > IDW_RADIUS_M) continue;
          const w = 1.0 / Math.max(d, MIN_DIST_M) ** IDW_POWER;
          num += w * v;
          den += w;
        }
    return den ? num / den : null;
  }

  /** Categorical layers (connected AP): the nearest sampled cell's value, within the cover radius. */
  nearest(x, y, pick) {
    let best = null, bd = Infinity;
    for (const c of this.cells || []) {
      const d = Math.hypot(c.x - x, c.y - y);
      if (d < bd && d <= COVER_RADIUS_M) [best, bd] = [pick(c), d];
    }
    return best;
  }
}

function push(map, k, i) {
  const a = map.get(k);
  if (a) a.push(i);
  else map.set(k, [i]);
}

export const rnd = (v) => Math.floor(v + 0.5);

export function coverage(body, req, f = {}) {
  const ff = { ...f, min_dbm: req.min_dbm };
  const sig = new Field(body, "signal", ff), snr = new Field(body, "snr", ff), aps = new Field(body, "aps", ff);
  const [w, h] = body.size_m || [0, 0];
  let total = 0, ok = 0;
  for (let j = 0; j < Math.ceil(h); j++)
    for (let i = 0; i < Math.ceil(w); i++) {
      const x = i + 0.5, y = j + 0.5;
      if (!sig.covered(x, y)) continue;
      total++;
      if (
        (sig.valueAt(x, y) ?? NO_SIGNAL_DBM) >= req.min_dbm &&
        (snr.valueAt(x, y) ?? 0.0) >= req.min_snr &&
        rnd(aps.valueAt(x, y) ?? 0.0) >= req.min_aps
      )
        ok++;
    }
  return { area_m2: total, ok_pct: total ? Math.round((1000 * ok) / total) / 10 : null };
}

// ------------------------------------------------------------------ drawing

// value → colour stops per layer: [value, r, g, b]; values between stops are blended
export const SCALES = {
  signal: { unit: "dBm", stops: [[-90, 120, 20, 20], [-80, 220, 60, 40], [-72, 240, 170, 40], [-67, 200, 230, 60], [-55, 60, 220, 90], [-40, 40, 160, 255]] },
  snr: { unit: "dB", stops: [[0, 120, 20, 20], [10, 220, 60, 40], [20, 240, 170, 40], [25, 200, 230, 60], [35, 60, 220, 90], [45, 40, 160, 255]] },
  aps: { unit: "APs", stops: [[0, 120, 20, 20], [1, 240, 170, 40], [2, 60, 220, 90], [3, 40, 160, 255]] },
  cochannel: { unit: "radios", stops: [[0, 60, 220, 90], [1, 200, 230, 60], [2, 240, 170, 40], [4, 220, 60, 40]] },
  ap: { unit: "dBm", stops: [[-90, 120, 20, 20], [-80, 220, 60, 40], [-72, 240, 170, 40], [-67, 200, 230, 60], [-55, 60, 220, 90], [-40, 40, 160, 255]] },
  rate: { unit: "Mb/s", stops: [[6, 120, 20, 20], [24, 220, 60, 40], [72, 240, 170, 40], [150, 60, 220, 90], [400, 40, 160, 255]] },
  rtt: { unit: "ms", stops: [[2, 60, 220, 90], [10, 200, 230, 60], [30, 240, 170, 40], [100, 220, 60, 40]] },
  loss: { unit: "%", stops: [[0, 60, 220, 90], [2, 200, 230, 60], [10, 240, 170, 40], [40, 220, 60, 40]] },
};
const HUES = [[64, 160, 255], [255, 120, 60], [120, 220, 80], [230, 80, 200], [250, 210, 60], [70, 220, 210], [180, 120, 255], [255, 80, 100]];

export function colour(layer, v) {
  const s = SCALES[layer].stops;
  if (v <= s[0][0]) return s[0].slice(1);
  for (let i = 1; i < s.length; i++)
    if (v <= s[i][0]) {
      const t = (v - s[i - 1][0]) / (s[i][0] - s[i - 1][0]);
      return [1, 2, 3].map((k) => Math.round(s[i - 1][k] + t * (s[i][k] - s[i - 1][k])));
    }
  return s[s.length - 1].slice(1);
}

/**
 * Draw `layer` over the plan. `view` = {scale: canvas px per metre, ox, oy (canvas offset px)};
 * `layer` "roam" colours the area by connected AP (nearest sample). Returns {min, max} drawn.
 */
export function draw(ctx, body, layer, f, view, alpha = 0.55) {
  const [w, h] = body.size_m;
  const step = Math.max(0.25, Math.min(1.0, 4 / view.scale)); // ~4 canvas px per cell, ≥ 0.25 m
  const px = step * view.scale;
  let lo = Infinity, hi = -Infinity;
  const field = layer === "roam" ? null : new Field(body, layer, f);
  const near = layer === "roam" ? Object.assign(new Field(body, "signal", f), { cells: body.cells }) : null;
  ctx.save();
  ctx.globalAlpha = alpha;
  for (let y = step / 2; y < h; y += step)
    for (let x = step / 2; x < w; x += step) {
      let rgb;
      if (near) {
        if (!near.covered(x, y)) continue;
        const bi = near.nearest(x, y, (c) => (c.l ? c.l.bi : null));
        if (bi === null || bi === undefined) continue;
        rgb = HUES[(body.bss[bi] ? body.bss[bi][6] : bi) % HUES.length];
      } else {
        const v = field.valueAt(x, y);
        if (v === null) continue;
        lo = Math.min(lo, v);
        hi = Math.max(hi, v);
        rgb = colour(layer, v);
      }
      ctx.fillStyle = `rgb(${rgb[0]},${rgb[1]},${rgb[2]})`;
      ctx.fillRect(view.ox + (x - step / 2) * view.scale, view.oy + (y - step / 2) * view.scale, px + 0.5, px + 0.5);
    }
  ctx.restore();
  return { min: lo, max: hi };
}

/** AP colour for the roam layer legend (by physical AP index). */
export const apHue = (ap) => HUES[ap % HUES.length];
