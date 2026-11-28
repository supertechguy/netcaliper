# SPDX-License-Identifier: GPL-3.0-only
"""Offline MAC vendor lookup (IEEE MA-L / MA-M / MA-S registries).

The registries are downloaded by `netcaliper oui update` (installer runs it once; core, management
network) and compacted into a small SQLite file — they are not shipped in the repo. Without the file
lookups return None; the locally-administered bit (randomized / virtual MACs) needs no database.
"""

from __future__ import annotations

import asyncio
import csv
import io
import os
import sqlite3
from collections.abc import Iterable
from pathlib import Path

from .https import request

SOURCES = {
    36: "https://standards-oui.ieee.org/oui36/oui36.csv",
    28: "https://standards-oui.ieee.org/oui28/mam.csv",
    24: "https://standards-oui.ieee.org/oui/oui.csv",
}
MAX_CSV = 16 * 1024 * 1024


def norm(mac: str) -> str:
    return "".join(c for c in mac.lower() if c in "0123456789abcdef")


def is_local(mac: str) -> bool:
    """Locally administered (U/L bit): randomized phone/laptop MACs, VMs, containers."""
    h = norm(mac)
    return len(h) >= 2 and bool(int(h[:2], 16) & 0x02)


def parse_csv(text: str, bits: int) -> list[tuple[str, int, str]]:
    """Rows of an IEEE registry CSV → (hex prefix, bits, organization)."""
    out = []
    for row in csv.DictReader(io.StringIO(text)):
        prefix = norm(row.get("Assignment", ""))
        org = " ".join((row.get("Organization Name") or "").split())[:80]
        if len(prefix) == bits // 4 and org:
            out.append((prefix, bits, org))
    return out


def write_db(path: Path, rows: Iterable[tuple[str, int, str]]) -> int:
    """Atomically replace the database with `rows`."""
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    con = sqlite3.connect(tmp)
    try:
        con.execute("CREATE TABLE oui (prefix TEXT PRIMARY KEY, bits INTEGER NOT NULL, org TEXT NOT NULL)")
        con.executemany("INSERT OR REPLACE INTO oui VALUES (?,?,?)", rows)
        n = con.execute("SELECT count(*) FROM oui").fetchone()[0]
        con.commit()
    finally:
        con.close()
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return int(n)


class OuiDb:
    def __init__(self, path: Path) -> None:
        self.path = path

    @property
    def available(self) -> bool:
        return self.path.exists()

    def lookup_many(self, macs: Iterable[str]) -> dict[str, str]:
        """mac -> organization for the MACs the registry knows (blocking; call via to_thread)."""
        macs = [m for m in macs if m]
        if not macs or not self.available:
            return {}
        out: dict[str, str] = {}
        con = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
        try:
            for mac in macs:
                h = norm(mac)
                if len(h) != 12 or is_local(h):
                    continue
                for n in (9, 7, 6):  # most specific block first
                    row = con.execute("SELECT org FROM oui WHERE prefix = ?", (h[:n],)).fetchone()
                    if row:
                        out[mac] = str(row[0])
                        break
        finally:
            con.close()
        return out

    async def lookup(self, macs: Iterable[str]) -> dict[str, str]:
        return await asyncio.to_thread(self.lookup_many, list(macs))

    def count(self) -> int:
        if not self.available:
            return 0
        con = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
        try:
            return int(con.execute("SELECT count(*) FROM oui").fetchone()[0])
        finally:
            con.close()


async def update(path: Path, timeout_s: float = 120.0) -> dict[str, int]:
    """Download all three registries and rebuild the database. Raises if MA-L fails."""
    rows: list[tuple[str, int, str]] = []
    counts: dict[str, int] = {}
    for bits, url in SOURCES.items():
        try:
            r = await request(
                "GET", url, headers={"Accept": "text/csv"}, timeout=timeout_s, max_response=MAX_CSV
            )
        except (OSError, TimeoutError):
            if bits == 24:
                raise
            counts[f"ma{bits}_error"] = 1
            continue
        if r.status != 200:
            if bits == 24:
                raise OSError(f"{url}: HTTP {r.status}")
            continue
        got = parse_csv(r.body.decode("utf-8", errors="replace"), bits)
        counts[f"ma{bits}"] = len(got)
        rows += got
    path.parent.mkdir(parents=True, exist_ok=True)
    counts["total"] = await asyncio.to_thread(write_db, path, rows)
    return counts
