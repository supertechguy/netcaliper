# SPDX-License-Identifier: GPL-3.0-only
"""AirMapper storage: floor plans, surveys and raw samples (local), walk interpolation, undo, and the
grid-aggregated body that both heatmap renderers and the cloud read (see core/heatmap.py)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import math
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .clock import clock_synced
from .db import Database
from .heatmap import PRESETS, band_of, coverage
from .ids import new_id, utcnow
from .outbox import enqueue
from .records import Survey

if TYPE_CHECKING:
    from .floorplan import Decoded

BODY_MAX = 512 * 1024
# coarser cells first; then keep only the strongest BSSes per cell (weak neighbours matter least)
STEPS: tuple[tuple[float, int | None], ...] = ((1.0, None), (2.0, None), (4.0, None), (4.0, 16), (4.0, 8))
SYNC_EVERY_S = 600  # while a survey runs, re-send it at most every 10 min (D1 writes)


@dataclass
class Plan:
    id: str
    name: str
    file: str | None
    w: int
    h: int
    m_per_px: float | None
    origin: str = "local"
    sha256: str | None = None
    cloud_sha256: str | None = None
    updated_at: str = ""

    @property
    def size_m(self) -> tuple[float, float] | None:
        if not self.m_per_px:
            return None
        return (round(self.w * self.m_per_px, 2), round(self.h * self.m_per_px, 2))


@dataclass
class SurveyRow:
    id: str
    name: str
    floorplan_id: str
    mode: str
    options: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""
    ended_at: str | None = None
    synced_at: str | None = None
    samples: int = 0


@dataclass
class SampleRow:
    seq: int
    x_m: float
    y_m: float
    ts: str
    kind: str
    walk: int | None
    data: dict[str, Any]


def interpolate(
    ts: list[float], start: tuple[float, float, float], end: tuple[float, float, float]
) -> list[tuple[float, float]]:
    """Positions along a straight walk from `start` (x, y, t) to `end`, linear in time."""
    (x0, y0, t0), (x1, y1, t1) = start, end
    span = t1 - t0
    out = []
    for t in ts:
        f = 0.0 if span <= 0 else min(1.0, max(0.0, (t - t0) / span))
        out.append((round(x0 + f * (x1 - x0), 2), round(y0 + f * (y1 - y0), 2)))
    return out


def same_ap(a: str, b: str) -> bool:
    """Virtual BSSIDs of one AP (see modules/wifi.same_radio): first octet or last nibble differ."""
    return a[3:] == b[3:] or a[:16] == b[:16]


def aggregate(plan: Plan, samples: list[SampleRow], options: dict[str, Any]) -> dict[str, Any]:
    """The survey as a grid: per cell, the strongest dBm per BSS, mean noise per band and (active
    mode) the link. Coarser cells until it fits BODY_MAX."""
    size = plan.size_m or (0.0, 0.0)
    body: dict[str, Any] = {}
    for i, (cell_m, top) in enumerate(STEPS):
        body = _aggregate(size, samples, options, cell_m, top)
        if i:
            body["coarse"] = True
        if len(json.dumps(body, separators=(",", ":"))) <= BODY_MAX:
            break
    return body


def _aggregate(
    size: tuple[float, float],
    samples: list[SampleRow],
    options: dict[str, Any],
    cell_m: float,
    top: int | None = None,
) -> dict[str, Any]:
    index: dict[str, int] = {}
    rows: list[list[Any]] = []
    radios: list[tuple[str, int]] = []  # (bssid, freq) of each radio's first BSS
    aps: list[str] = []

    def bss_index(bssid: str, ssid: str, freq: int, width: int, sec: str) -> int:
        if bssid in index:
            return index[bssid]
        r = next((i for i, (b, f) in enumerate(radios) if f == freq and same_ap(b, bssid)), None)
        if r is None:
            radios.append((bssid, freq))
            r = len(radios) - 1
        a = next((i for i, b in enumerate(aps) if same_ap(b, bssid)), None)
        if a is None:
            aps.append(bssid)
            a = len(aps) - 1
        index[bssid] = len(rows)
        rows.append([bssid, ssid, freq, width, sec, r, a])
        return index[bssid]

    cells: dict[tuple[int, int], dict[str, Any]] = {}
    roams = 0
    for s in samples:
        key = (math.floor(s.x_m / cell_m), math.floor(s.y_m / cell_m))
        c = cells.setdefault(key, {"xs": [], "ys": [], "b": {}, "nz": {}, "l": []})
        c["xs"].append(s.x_m)
        c["ys"].append(s.y_m)
        scan = s.data.get("scan") or {}
        for bssid, ssid, freq, width, dbm, sec in scan.get("bss", []):
            bi = bss_index(bssid, ssid, int(freq), int(width), sec)
            c["b"][bi] = max(c["b"].get(bi, -999.0), float(dbm))
        for freq, nz in (scan.get("noise") or {}).items():
            c["nz"].setdefault(band_of(int(freq)), []).append(float(nz))
        lk = s.data.get("link")
        if lk is not None:
            ping = s.data.get("ping") or {}
            conn_bi: int | None = None
            if lk.get("connected") and lk.get("bssid"):
                conn_bi = bss_index(lk["bssid"], lk.get("ssid") or "", int(lk.get("freq") or 0), 20, "")
            loss = 100.0 * (ping["sent"] - ping["received"]) / ping["sent"] if ping.get("sent") else None
            c["l"].append(
                {
                    "bi": conn_bi,
                    "sig": lk.get("signal_dbm"),
                    "rate": lk.get("tx_rate_mbps"),
                    "rtt": ping.get("avg_ms"),
                    "loss": loss if lk.get("connected") else 100.0,
                    "roam": 1 if lk.get("roamed_from") else 0,
                }
            )
            roams += 1 if lk.get("roamed_from") else 0

    def mean(v: list[float]) -> float | None:
        v = [x for x in v if x is not None]
        return round(sum(v) / len(v), 1) if v else None

    out_cells = []
    for _, c in sorted(cells.items()):
        cell: dict[str, Any] = {
            "x": round(sum(c["xs"]) / len(c["xs"]), 2),
            "y": round(sum(c["ys"]) / len(c["ys"]), 2),
            "n": len(c["xs"]),
            "b": [[bi, round(dbm, 1)] for bi, dbm in _strongest(c["b"], top)],
        }
        if c["nz"]:
            cell["nz"] = {band: mean(v) for band, v in sorted(c["nz"].items())}
        if c["l"]:
            last = c["l"][-1]
            cell["l"] = {
                "bi": last["bi"],
                "sig": mean([x["sig"] for x in c["l"]]),
                "rate": mean([x["rate"] for x in c["l"]]),
                "rtt": mean([x["rtt"] for x in c["l"]]),
                "loss": mean([x["loss"] for x in c["l"]]),
                "roam": sum(x["roam"] for x in c["l"]),
            }
        out_cells.append(cell)
    body: dict[str, Any] = {
        "v": 1,
        "cell_m": cell_m,
        "size_m": [size[0], size[1]],
        "bss": rows,
        "cells": out_cells,
        "samples": len(samples),
        "walks": len({s.walk for s in samples if s.walk is not None}),
        "roams": roams,
        "filter": {"ssids": list(options.get("ssids") or [])},
    }
    req = requirement(options)
    body["requirement"] = {**req, "preset": str(options.get("preset") or "data")}
    body["coverage"] = coverage(body, req, body["filter"])
    return body


def _strongest(b: dict[int, float], top: int | None) -> list[tuple[int, float]]:
    keep = sorted(b.items(), key=lambda t: -t[1])[:top] if top else list(b.items())
    return sorted(keep)


def requirement(options: dict[str, Any]) -> dict[str, float]:
    preset = options.get("preset") or "data"
    if preset == "custom":
        c = options.get("req") or {}
        return {
            "min_dbm": float(c.get("min_dbm", -70)),
            "min_snr": float(c.get("min_snr", 20)),
            "min_aps": float(c.get("min_aps", 1)),
        }
    return {k: float(v) for k, v in PRESETS.get(preset, PRESETS["data"]).items()}


def upload_stamp(p: Plan) -> str:
    """What `cloud_sha256` holds for a local plan once uploaded: changes when the image, the
    calibration or the name do. (For a plan pulled from the cloud it is the cloud image's SHA-256.)"""
    return hashlib.sha256(f"{p.sha256}|{p.m_per_px!r}|{p.name}".encode()).hexdigest()


class SurveyStore:
    def __init__(self, db: Database, plans_dir: Path) -> None:
        self.db = db
        self.plans_dir = plans_dir  # image files, named <plan id>.<ext>

    # ------------------------------------------------------------ floor plans

    def plan_path(self, plan: Plan) -> Path | None:
        return self.plans_dir / plan.file if plan.file else None

    async def save_plan(
        self,
        name: str,
        dec: Decoded,
        origin: str = "local",
        plan_id: str | None = None,
        m_per_px: float | None = None,
        cloud_sha256: str | None = None,
    ) -> Plan:
        """Store a decoded image as a plan (new, or replacing the image of `plan_id`). A replaced image
        of the same size keeps its calibration unless one is given."""
        pid = plan_id or new_id()
        fname = f"{pid}.{dec.ext}"
        await asyncio.to_thread(self.plans_dir.mkdir, parents=True, exist_ok=True)
        await asyncio.to_thread((self.plans_dir / fname).write_bytes, dec.data)
        old = await self.plan(pid)
        if old and old.file and old.file != fname:
            with contextlib.suppress(OSError):
                await asyncio.to_thread((self.plans_dir / old.file).unlink)
        if m_per_px is None and old and (old.w, old.h) == (dec.w, dec.h):
            m_per_px = old.m_per_px
        if cloud_sha256 is None and old:
            cloud_sha256 = old.cloud_sha256
        return await self.add_plan(
            Plan(pid, name, fname, dec.w, dec.h, m_per_px, origin, dec.sha256, cloud_sha256)
        )

    async def add_plan(self, plan: Plan) -> Plan:
        plan.updated_at = utcnow().isoformat()
        await self.db.conn.execute(
            "INSERT INTO floorplans(id, name, file, w, h, m_per_px, origin, sha256, cloud_sha256, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,"
            " file=excluded.file, w=excluded.w, h=excluded.h, m_per_px=excluded.m_per_px,"
            " sha256=excluded.sha256, cloud_sha256=excluded.cloud_sha256, updated_at=excluded.updated_at",
            (
                plan.id,
                plan.name,
                plan.file,
                plan.w,
                plan.h,
                plan.m_per_px,
                plan.origin,
                plan.sha256,
                plan.cloud_sha256,
                plan.updated_at,
            ),
        )
        await self.db.conn.commit()
        return plan

    async def plans(self) -> list[Plan]:
        cur = await self.db.conn.execute(
            "SELECT id, name, file, w, h, m_per_px, origin, sha256, cloud_sha256, updated_at"
            " FROM floorplans ORDER BY name"
        )
        return [Plan(**dict(r)) for r in await cur.fetchall()]

    async def plan(self, plan_id: str) -> Plan | None:
        cur = await self.db.conn.execute(
            "SELECT id, name, file, w, h, m_per_px, origin, sha256, cloud_sha256, updated_at"
            " FROM floorplans WHERE id = ?",
            (plan_id,),
        )
        row = await cur.fetchone()
        return Plan(**dict(row)) if row else None

    async def calibrate(self, plan_id: str, m_per_px: float) -> None:
        await self.db.conn.execute(
            "UPDATE floorplans SET m_per_px = ?, updated_at = ? WHERE id = ?",
            (m_per_px, utcnow().isoformat(), plan_id),
        )
        await self.db.conn.commit()

    async def plans_to_upload(self) -> list[Plan]:
        """Calibrated image plans that a survey uses and whose cloud copy is missing or stale."""
        cur = await self.db.conn.execute(
            "SELECT id, name, file, w, h, m_per_px, origin, sha256, cloud_sha256, updated_at"
            " FROM floorplans p"
            " WHERE origin = 'local' AND file IS NOT NULL AND m_per_px IS NOT NULL"
            " AND EXISTS (SELECT 1 FROM surveys s WHERE s.floorplan_id = p.id) ORDER BY updated_at"
        )
        plans = [Plan(**dict(r)) for r in await cur.fetchall()]
        return [p for p in plans if p.cloud_sha256 != upload_stamp(p)]

    async def set_cloud_sha(self, plan_id: str, sha: str | None) -> None:
        await self.db.conn.execute("UPDATE floorplans SET cloud_sha256 = ? WHERE id = ?", (sha, plan_id))
        await self.db.conn.commit()

    async def delete_plan(self, plan_id: str) -> bool:
        cur = await self.db.conn.execute("SELECT 1 FROM surveys WHERE floorplan_id = ? LIMIT 1", (plan_id,))
        if await cur.fetchone():
            return False
        old = await self.plan(plan_id)
        await self.db.conn.execute("DELETE FROM floorplans WHERE id = ?", (plan_id,))
        await self.db.conn.commit()
        if old and (path := self.plan_path(old)):
            with contextlib.suppress(OSError):
                await asyncio.to_thread(path.unlink)
        return True

    # ------------------------------------------------------------ surveys

    async def create(self, name: str, plan_id: str, mode: str, options: dict[str, Any]) -> SurveyRow:
        now = utcnow().isoformat()
        row = SurveyRow(new_id(), name, plan_id, mode, options, now, now)
        await self.db.conn.execute(
            "INSERT INTO surveys(id, name, floorplan_id, mode, options, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (row.id, name, plan_id, mode, json.dumps(options), now, now),
        )
        await self.db.conn.commit()
        return row

    async def all(self) -> list[SurveyRow]:
        cur = await self.db.conn.execute(
            "SELECT s.*, (SELECT COUNT(*) FROM survey_samples WHERE survey_id = s.id) AS samples"
            " FROM surveys s ORDER BY s.created_at DESC LIMIT 200"
        )
        return [_survey(r) for r in await cur.fetchall()]

    async def get(self, survey_id: str) -> SurveyRow | None:
        cur = await self.db.conn.execute(
            "SELECT s.*, (SELECT COUNT(*) FROM survey_samples WHERE survey_id = s.id) AS samples"
            " FROM surveys s WHERE s.id = ?",
            (survey_id,),
        )
        row = await cur.fetchone()
        return _survey(row) if row else None

    async def set_options(self, survey_id: str, options: dict[str, Any]) -> None:
        await self.db.conn.execute(
            "UPDATE surveys SET options = ? WHERE id = ?", (json.dumps(options), survey_id)
        )
        await self.db.conn.commit()

    async def delete(self, survey_id: str) -> None:
        await self.db.conn.execute("DELETE FROM survey_samples WHERE survey_id = ?", (survey_id,))
        await self.db.conn.execute("DELETE FROM surveys WHERE id = ?", (survey_id,))
        await self.db.conn.commit()

    # ------------------------------------------------------------ samples

    async def add_sample(
        self,
        survey_id: str,
        x: float,
        y: float,
        data: dict[str, Any],
        kind: str = "point",
        walk: int | None = None,
    ) -> int:
        conn = self.db.conn
        cur = await conn.execute(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM survey_samples WHERE survey_id = ?", (survey_id,)
        )
        seq = int((await cur.fetchone())[0])  # type: ignore[index]
        now = utcnow().isoformat()
        await conn.execute(
            "INSERT INTO survey_samples(survey_id, seq, x_m, y_m, ts, kind, walk, data)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (survey_id, seq, x, y, now, kind, walk, json.dumps(data, separators=(",", ":"))),
        )
        await conn.execute("UPDATE surveys SET updated_at = ? WHERE id = ?", (now, survey_id))
        await conn.commit()
        return seq

    async def next_walk(self, survey_id: str) -> int:
        cur = await self.db.conn.execute(
            "SELECT COALESCE(MAX(walk), 0) + 1 FROM survey_samples WHERE survey_id = ?", (survey_id,)
        )
        return int((await cur.fetchone())[0])  # type: ignore[index]

    async def finish_walk(
        self, survey_id: str, walk: int, start: tuple[float, float, float], end: tuple[float, float, float]
    ) -> int:
        """Place a walk's samples on the line start → end by their timestamps. Returns how many."""
        conn = self.db.conn
        cur = await conn.execute(
            "SELECT seq, ts FROM survey_samples WHERE survey_id = ? AND walk = ? ORDER BY seq",
            (survey_id, walk),
        )
        rows = list(await cur.fetchall())
        ts = [datetime.fromisoformat(r["ts"]).timestamp() for r in rows]
        for r, (x, y) in zip(rows, interpolate(ts, start, end), strict=True):
            await conn.execute(
                "UPDATE survey_samples SET x_m = ?, y_m = ? WHERE survey_id = ? AND seq = ?",
                (x, y, survey_id, r["seq"]),
            )
        await conn.commit()
        return len(rows)

    async def undo(self, survey_id: str) -> int:
        """Remove the last point, or the whole last walk. Returns how many samples were removed."""
        conn = self.db.conn
        cur = await conn.execute(
            "SELECT seq, walk FROM survey_samples WHERE survey_id = ? ORDER BY seq DESC LIMIT 1", (survey_id,)
        )
        last = await cur.fetchone()
        if last is None:
            return 0
        if last["walk"] is not None:
            cur = await conn.execute(
                "DELETE FROM survey_samples WHERE survey_id = ? AND walk = ?", (survey_id, last["walk"])
            )
        else:
            cur = await conn.execute(
                "DELETE FROM survey_samples WHERE survey_id = ? AND seq = ?", (survey_id, last["seq"])
            )
        await conn.commit()
        return cur.rowcount

    async def samples(self, survey_id: str) -> list[SampleRow]:
        cur = await self.db.conn.execute(
            "SELECT seq, x_m, y_m, ts, kind, walk, data FROM survey_samples WHERE survey_id = ? ORDER BY seq",
            (survey_id,),
        )
        return [
            SampleRow(r["seq"], r["x_m"], r["y_m"], r["ts"], r["kind"], r["walk"], json.loads(r["data"]))
            for r in await cur.fetchall()
        ]

    # ------------------------------------------------------------ end + sync

    async def end(self, survey_id: str) -> None:
        await self.db.conn.execute(
            "UPDATE surveys SET ended_at = COALESCE(ended_at, ?) WHERE id = ?",
            (utcnow().isoformat(), survey_id),
        )
        await self.db.conn.commit()

    async def body(self, survey_id: str) -> dict[str, Any] | None:
        s = await self.get(survey_id)
        plan = await self.plan(s.floorplan_id) if s else None
        if s is None or plan is None:
            return None
        return aggregate(plan, await self.samples(survey_id), s.options)

    async def enqueue_sync(self, survey_id: str, site_id: str | None, force: bool = False) -> bool:
        """Queue the aggregated survey for the cloud (throttled while it runs, always at the end)."""
        s = await self.get(survey_id)
        if s is None or not s.samples:
            return False
        now = utcnow()
        recent = s.synced_at and (now - datetime.fromisoformat(s.synced_at)).total_seconds() < SYNC_EVERY_S
        if recent and not force:
            return False
        body = await self.body(survey_id)
        rec = Survey(
            id=s.id,
            site_id=site_id,
            floorplan_id=s.floorplan_id,
            name=s.name[:80],
            mode="active" if s.mode == "active" else "passive",
            created_at=datetime.fromisoformat(s.created_at),
            updated_at=datetime.fromisoformat(s.updated_at),
            ended_at=datetime.fromisoformat(s.ended_at) if s.ended_at else None,
            clock_synced=clock_synced(),
            body=body or {},
        )
        conn = self.db.conn
        try:
            await enqueue(conn, rec)
            await conn.execute("UPDATE surveys SET synced_at = ? WHERE id = ?", (now.isoformat(), survey_id))
            await conn.commit()
        except BaseException:
            await conn.rollback()
            raise
        return True


def _survey(r: Any) -> SurveyRow:
    d = dict(r)
    d["options"] = json.loads(d.get("options") or "{}")
    return SurveyRow(**d)
