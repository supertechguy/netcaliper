# SPDX-License-Identifier: GPL-3.0-only
"""CPE → CVE enrichment over the management network (core): NIST NVD API 2.0 + CISA KEV.

Only the CPE strings nmap's version detection produced are sent (to NIST); nothing about hosts,
addresses or the network. Lookups are cached for 7 days and paced to NVD's public limits (5 requests
per 30 s without a key, 50 with one). The KEV catalog is refreshed at most daily. When NVD can't be
reached a CPE is "not checked" — never reported as "no CVEs".
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from pydantic import BaseModel

from .db import Database
from .https import Response, request
from .ids import utcnow

NVD_SECRET = "nvd"  # noqa: S105 - secret-store entry: {"enabled": "1"|"0", "api_key": "..."}
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_TTL = timedelta(days=7)
KEV_TTL_S = 24 * 3600
MAX_PER_CPE = 50
Fetch = Callable[..., Awaitable[Response]]


class Cve(BaseModel):
    id: str
    cvss: float | None = None
    severity: str = ""  # NVD base severity: LOW / MEDIUM / HIGH / CRITICAL
    published: str = ""
    summary: str = ""
    kev: bool = False


def to_cpe23(cpe: str) -> str | None:
    """nmap's CPE 2.2 URI → a CPE 2.3 match string; None unless it names a precise version.
    No version, or a bare major ("samba:4"), would match nearly every CVE of the product."""
    m = re.fullmatch(r"cpe:/([aho]):([^:]+):([^:]+):([^:]+)(?::.*)?", cpe.strip().lower())
    if not m or not re.match(r"[0-9]+[._-]?[0-9a-z]", m[4]) or re.fullmatch(r"[0-9]+", m[4]):
        return None
    if not all(re.fullmatch(r"[a-z0-9._~%+-]+", g) for g in m.groups()):
        return None
    return f"cpe:2.3:{m[1]}:{m[2]}:{m[3]}:{m[4]}"


def parse_nvd(body: bytes) -> list[Cve]:
    data = json.loads(body)
    out: list[Cve] = []
    for v in data.get("vulnerabilities") or []:
        c = v.get("cve") or {}
        cid = str(c.get("id", ""))
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cid):
            continue
        score, sev = None, ""
        metrics = c.get("metrics") or {}
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                d = metrics[key][0].get("cvssData") or {}
                score = d.get("baseScore")
                sev = d.get("baseSeverity") or metrics[key][0].get("baseSeverity") or ""
                break
        desc = next((d["value"] for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
        out.append(
            Cve(
                id=cid,
                cvss=float(score) if isinstance(score, int | float) else None,
                severity=str(sev).upper(),
                published=str(c.get("published", ""))[:10],
                summary=desc[:200],
            )
        )
    out.sort(key=lambda x: (-(x.cvss or 0), x.id))
    return out[:MAX_PER_CPE]


class CveLookup:
    def __init__(
        self, db: Database, data_dir: Path, api_key: str | None = None, fetch: Fetch = request
    ) -> None:
        self.db = db
        self.kev_path = data_dir / "kev.json"
        self.api_key = api_key
        self.fetch = fetch
        self.interval = 0.7 if api_key else 6.5
        self._last = 0.0
        self._lock = asyncio.Lock()
        self.requests = 0

    async def _paced(self, url: str, headers: dict[str, str], max_response: int) -> Response:
        async with self._lock:
            wait = self._last + self.interval - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            try:
                return await self.fetch("GET", url, headers=headers, timeout=30.0, max_response=max_response)
            finally:
                self._last = time.monotonic()
                self.requests += 1

    async def _cached(self, cpe: str) -> list[Cve] | None:
        cur = await self.db.conn.execute("SELECT fetched_at, body FROM cve_cache WHERE cpe = ?", (cpe,))
        row = await cur.fetchone()
        if row is None:
            return None

        if utcnow() - datetime.fromisoformat(row[0]) > CACHE_TTL:
            return None
        return [Cve.model_validate(c) for c in json.loads(row[1])]

    async def lookup(self, cpe: str) -> list[Cve] | None:
        """CVEs for one nmap CPE; None = couldn't check (offline, rate-limited, no precise version)."""
        m = to_cpe23(cpe)
        if m is None:
            return None
        hit = await self._cached(m)
        if hit is not None:
            return hit
        headers = {"apiKey": self.api_key} if self.api_key else {}
        url = f"{NVD_URL}?virtualMatchString={quote(m, safe=':')}&resultsPerPage=500"
        try:
            r = await self._paced(url, headers, 16 * 1024 * 1024)
        except (OSError, TimeoutError):
            return None
        if r.status != 200:
            return None
        try:
            cves = await asyncio.to_thread(parse_nvd, r.body)
        except (ValueError, TypeError, KeyError):
            return None
        await self.db.conn.execute(
            "INSERT INTO cve_cache(cpe, fetched_at, body) VALUES (?,?,?) ON CONFLICT(cpe) DO UPDATE"
            " SET fetched_at = excluded.fetched_at, body = excluded.body",
            (m, utcnow().isoformat(), json.dumps([c.model_dump() for c in cves])),
        )
        await self.db.conn.commit()
        return cves

    async def kev(self, refresh: bool = False) -> set[str] | None:
        """CVE ids on CISA's Known Exploited Vulnerabilities list (None if never fetched and offline)."""
        fresh = self.kev_path.exists() and time.time() - self.kev_path.stat().st_mtime < KEV_TTL_S
        if refresh or not fresh:
            try:
                r = await self.fetch("GET", KEV_URL, timeout=30.0, max_response=16 * 1024 * 1024)
                if r.status == 200:
                    ids = _kev_ids(r.body)
                    await asyncio.to_thread(_atomic_write, self.kev_path, json.dumps(sorted(ids)))
                    return ids
            except (OSError, TimeoutError, ValueError):
                pass
        if not self.kev_path.exists():
            return None
        return set(json.loads(await asyncio.to_thread(self.kev_path.read_text)))

    def kev_status(self) -> dict[str, Any]:
        if not self.kev_path.exists():
            return {"available": False}
        return {"available": True, "updated": self.kev_path.stat().st_mtime}


def _kev_ids(body: bytes) -> set[str]:
    data = json.loads(body)
    return {
        str(v["cveID"])
        for v in data.get("vulnerabilities") or []
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(v.get("cveID", "")))
    }


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text)
    tmp.replace(path)
