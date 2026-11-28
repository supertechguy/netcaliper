# SPDX-License-Identifier: GPL-3.0-only
"""Repository: stores records and enqueues them for sync atomically."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .db import Database
from .ids import new_id, utcnow
from .outbox import enqueue
from .records import ArtifactRef, Finding, Record, TestResult, TestRun

MAX_ARTIFACT = 8 * 1024 * 1024


class Repository:
    def __init__(self, db: Database, artifacts_dir: Path | None = None) -> None:
        self.db = db
        self.artifacts_dir = artifacts_dir

    async def add_artifact(self, run_id: str, name: str, data: bytes) -> ArtifactRef | None:
        """Store a raw artifact locally (only its name/size/hash are ever synced)."""
        if self.artifacts_dir is None or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name) or ".." in name:
            return None
        if len(data) > MAX_ARTIFACT or not re.fullmatch(r"[0-9a-f-]{36}", run_id):
            return None
        path = self.artifacts_dir / run_id / name
        await asyncio.to_thread(_write, path, data)
        ref = ArtifactRef(name=name, size=len(data), sha256=hashlib.sha256(data).hexdigest())
        await self.db.conn.execute(
            "INSERT INTO artifacts(id, run_id, name, path, size, sha256, created_at) VALUES (?,?,?,?,?,?,?)",
            (new_id(), run_id, name, str(path), ref.size, ref.sha256, utcnow().isoformat()),
        )
        await self.db.conn.commit()
        return ref

    async def artifact_path(self, run_id: str, name: str) -> Path | None:
        cur = await self.db.conn.execute(
            "SELECT path FROM artifacts WHERE run_id = ? AND name = ?", (run_id, name)
        )
        row = await cur.fetchone()
        return Path(row[0]) if row else None

    async def save(self, record: Record) -> None:
        conn = self.db.conn
        try:
            await self._store(record)
            await enqueue(conn, record)
            await conn.commit()
        except BaseException:
            await conn.rollback()
            raise

    async def _store(self, r: Record) -> None:
        conn = self.db.conn
        if isinstance(r, TestRun):
            await conn.execute(
                "INSERT INTO test_runs(id, site_id, profile_id, started_at, finished_at, status,"
                " clock_synced, summary) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET"
                " finished_at=excluded.finished_at, status=excluded.status, summary=excluded.summary",
                (
                    r.id,
                    r.site_id,
                    r.profile_id,
                    r.started_at.isoformat(),
                    r.finished_at.isoformat() if r.finished_at else None,
                    r.status,
                    int(r.clock_synced),
                    json.dumps(r.summary),
                ),
            )
        elif isinstance(r, TestResult):
            await conn.execute(
                "INSERT INTO test_results(id, run_id, module_id, status, started_at, finished_at, body)"
                " VALUES (?,?,?,?,?,?,?)",
                (
                    r.id,
                    r.run_id,
                    r.module_id,
                    r.status,
                    r.started_at.isoformat(),
                    r.finished_at.isoformat(),
                    r.model_dump_json(),
                ),
            )
        elif isinstance(r, Finding):
            await conn.execute(
                "INSERT INTO findings(id, run_id, severity, rule_id, created_at, body) VALUES (?,?,?,?,?,?)",
                (r.id, r.run_id, r.severity, r.rule_id, r.created_at.isoformat(), r.model_dump_json()),
            )
        else:
            raise TypeError(f"Repository cannot store {type(r).__name__}; use its dedicated store")

    # ------------------------------------------------------------ reads (UI)

    async def recent_runs(self, limit: int = 50) -> list[TestRun]:
        cur = await self.db.conn.execute(
            "SELECT id, site_id, profile_id, started_at, finished_at, status, clock_synced, summary"
            " FROM test_runs ORDER BY started_at DESC LIMIT ?",
            (limit,),
        )
        return [_run(r) for r in await cur.fetchall()]

    async def get_run(self, run_id: str) -> TestRun | None:
        cur = await self.db.conn.execute(
            "SELECT id, site_id, profile_id, started_at, finished_at, status, clock_synced, summary"
            " FROM test_runs WHERE id = ?",
            (run_id,),
        )
        row = await cur.fetchone()
        return _run(row) if row else None

    async def results(self, run_id: str) -> list[TestResult]:
        cur = await self.db.conn.execute(
            "SELECT body FROM test_results WHERE run_id = ? ORDER BY started_at", (run_id,)
        )
        return [TestResult.model_validate_json(r[0]) for r in await cur.fetchall()]

    async def findings(self, run_id: str) -> list[Finding]:
        cur = await self.db.conn.execute(
            "SELECT body FROM findings WHERE run_id = ? ORDER BY created_at", (run_id,)
        )
        return [Finding.model_validate_json(r[0]) for r in await cur.fetchall()]


def _run(r: Any) -> TestRun:
    return TestRun(
        id=r[0],
        site_id=r[1],
        profile_id=r[2],
        started_at=r[3],
        finished_at=r[4],
        status=r[5],
        clock_synced=bool(r[6]),
        summary=json.loads(r[7] or "{}"),
    )


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)
