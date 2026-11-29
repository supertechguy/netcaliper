# SPDX-License-Identifier: GPL-3.0-only
"""AirMapper heatmap maths: per-cell layer values and inverse-distance-weighted interpolation.

This is the Python twin of `web/static/js/heatmap.js` (copied to the cloud dashboard). Both read the
same aggregated survey body (core/survey.py `aggregate`) and must agree: the shared vector in
`tests/fixtures/heatmap_vector.json` is checked by pytest and vitest. Keep the two in step — same
formulas, same constants, `floor(x + 0.5)` for rounding (not Python's banker's `round`).

Body cells: {"x", "y", "n", "b": [[bss_index, dbm], …], "nz": {band: dBm}, "l": {…}?}
BSS dictionary rows: [bssid, ssid, freq, width_mhz, security, radio_index, ap_index]
(radio = one AP radio on one channel, for co-channel; ap = the physical AP across bands, for counts)
"""

from __future__ import annotations

import math
from collections.abc import Callable
from typing import Any

IDW_POWER = 2.0
IDW_RADIUS_M = 8.0  # samples further away don't contribute
COVER_RADIUS_M = 5.0  # no value further than this from any sample: we don't extrapolate into unwalked rooms
MIN_DIST_M = 0.25
NO_SIGNAL_DBM = -95.0  # "nothing heard" is a measurement, not missing data
NOISE_DEFAULT = {"2.4": -95.0, "5": -101.0, "6": -101.0}
COCHANNEL_MIN_DBM = -82.0

PRESETS: dict[str, dict[str, float]] = {
    "data": {"min_dbm": -70, "min_snr": 20, "min_aps": 1},
    "voice": {"min_dbm": -67, "min_snr": 25, "min_aps": 2},
    "location": {"min_dbm": -75, "min_snr": 0, "min_aps": 3},
}
LAYERS = ("signal", "snr", "aps", "cochannel", "ap", "rate", "rtt", "loss")


def band_of(freq: int) -> str:
    return "2.4" if freq < 2500 else "5" if freq < 5925 else "6"


def _matches(row: list[Any], f: dict[str, Any]) -> bool:
    ssids = f.get("ssids") or []
    band = f.get("band") or ""
    return (not ssids or row[1] in ssids) and (not band or band_of(int(row[2])) == band)


def cell_value(cell: dict[str, Any], bss: list[list[Any]], layer: str, f: dict[str, Any]) -> float | None:
    """One layer's value at one sampled cell; None = this cell says nothing for this layer."""
    heard = [(int(bi), float(dbm)) for bi, dbm in cell.get("b", []) if 0 <= int(bi) < len(bss)]
    if layer == "ap":
        want = f.get("bss_index")
        return next((dbm for bi, dbm in heard if bi == want), None)
    if layer in ("rate", "rtt", "loss"):
        lk = cell.get("l")
        if not lk:
            return None
        v = lk.get(layer)
        return None if v is None else float(v)
    mine = [(bi, dbm) for bi, dbm in heard if _matches(bss[bi], f)]
    best = max(mine, key=lambda t: t[1], default=None)
    if layer == "signal":
        return best[1] if best else NO_SIGNAL_DBM
    if layer == "snr":
        if best is None:
            return 0.0
        band = band_of(int(bss[best[0]][2]))
        noise = float(cell.get("nz", {}).get(band, NOISE_DEFAULT.get(band, -95.0)))
        return max(0.0, best[1] - noise)
    if layer == "aps":
        floor_dbm = float(f.get("min_dbm", -67))
        return float(len({bss[bi][6] for bi, dbm in mine if dbm >= floor_dbm}))
    if layer == "cochannel":
        if best is None:
            return 0.0
        freq, radio = bss[best[0]][2], bss[best[0]][5]
        others = {
            bss[bi][5]
            for bi, dbm in heard
            if bss[bi][2] == freq and bss[bi][5] != radio and dbm >= COCHANNEL_MIN_DBM
        }
        return float(len(others))
    raise ValueError(f"unknown layer {layer!r}")


def _bucket(x: float, y: float, size: float) -> tuple[int, int]:
    return math.floor(x / size), math.floor(y / size)


class Field:
    """IDW over the cells that have a value for one layer, with a bucket index for speed."""

    def __init__(self, body: dict[str, Any], layer: str, f: dict[str, Any] | None = None) -> None:
        f = f or {}
        self.pts: list[tuple[float, float, float]] = []
        self.all: list[tuple[float, float]] = []  # every sampled cell (coverage mask)
        for c in body.get("cells", []):
            x, y = float(c["x"]), float(c["y"])
            self.all.append((x, y))
            v = cell_value(c, body.get("bss", []), layer, f)
            if v is not None:
                self.pts.append((x, y, v))
        self.buckets: dict[tuple[int, int], list[int]] = {}
        for i, (x, y, _) in enumerate(self.pts):
            self.buckets.setdefault(_bucket(x, y, IDW_RADIUS_M), []).append(i)
        self.mask: dict[tuple[int, int], list[int]] = {}
        for i, (x, y) in enumerate(self.all):
            self.mask.setdefault(_bucket(x, y, COVER_RADIUS_M), []).append(i)

    def covered(self, x: float, y: float) -> bool:
        bx, by = math.floor(x / COVER_RADIUS_M), math.floor(y / COVER_RADIUS_M)
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                for i in self.mask.get((bx + dx, by + dy), ()):
                    px, py = self.all[i]
                    if math.hypot(px - x, py - y) <= COVER_RADIUS_M:
                        return True
        return False

    def value_at(self, x: float, y: float) -> float | None:
        if not self.covered(x, y):
            return None
        bx, by = math.floor(x / IDW_RADIUS_M), math.floor(y / IDW_RADIUS_M)
        num = den = 0.0
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                for i in self.buckets.get((bx + dx, by + dy), ()):
                    px, py, v = self.pts[i]
                    d = math.hypot(px - x, py - y)
                    if d > IDW_RADIUS_M:
                        continue
                    w = 1.0 / max(d, MIN_DIST_M) ** IDW_POWER
                    num += w * v
                    den += w
        return num / den if den else None


def rnd(v: float) -> int:
    return math.floor(v + 0.5)


def coverage(body: dict[str, Any], req: dict[str, float], f: dict[str, Any] | None = None) -> dict[str, Any]:
    """Share of the surveyed area (cells within COVER_RADIUS_M of a sample) meeting `req`."""
    f = dict(f or {})
    f["min_dbm"] = req["min_dbm"]
    sig, snr, aps = Field(body, "signal", f), Field(body, "snr", f), Field(body, "aps", f)
    w, h = body.get("size_m", [0, 0])
    step = 1.0
    total = ok = 0

    def val(fld: Field, x: float, y: float, default: float) -> float:
        v = fld.value_at(x, y)
        return default if v is None else v

    checks: list[Callable[[float, float], bool]] = [
        lambda x, y: val(sig, x, y, NO_SIGNAL_DBM) >= req["min_dbm"],
        lambda x, y: val(snr, x, y, 0.0) >= req["min_snr"],
        lambda x, y: rnd(val(aps, x, y, 0.0)) >= req["min_aps"],
    ]
    for j in range(math.ceil(float(h) / step)):
        for i in range(math.ceil(float(w) / step)):
            x, y = (i + 0.5) * step, (j + 0.5) * step
            if not sig.covered(x, y):
                continue
            total += 1
            ok += all(c(x, y) for c in checks)
    return {"area_m2": total * step * step, "ok_pct": round(100.0 * ok / total, 1) if total else None}
