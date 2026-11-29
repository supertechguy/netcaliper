# SPDX-License-Identifier: GPL-3.0-only
"""Cloud sync client against a small in-process fake of the Worker API (the real Worker has its own
tests in cloud/test; the two meet in the end-to-end check described in docs)."""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import pytest
from PIL import Image

from netcaliper.core.audit import AuditLog
from netcaliper.core.db import Database
from netcaliper.core.https import check_url, request
from netcaliper.core.outbox import Outbox
from netcaliper.core.records import Finding, TestRun
from netcaliper.core.repo import Repository
from netcaliper.core.secrets import SecretStore
from netcaliper.core.survey import SurveyStore
from netcaliper.core.sync import CloudSync, SyncError
from netcaliper.modules.autotest import load_profiles

TOKEN = "t" * 43


class FakeCloud:
    def __init__(self) -> None:
        self.records: dict[str, dict[str, Any]] = {}
        self.reject: dict[str, tuple[str, bool]] = {}
        self.backoff_s: int | None = None
        self.status_override: int | None = None
        self.revoked = False
        self.profiles: list[dict[str, Any]] = []
        self.policies: list[dict[str, Any]] | None = None
        self.version = 1
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.plans: dict[str, tuple[dict[str, str], bytes]] = {}  # uploaded by the device
        self.floorplans: list[dict[str, Any]] | None = None  # dashboard plans in the config
        self.plan_images: dict[str, bytes] = {}

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        line = (await reader.readline()).decode()
        method, path, _ = line.split(" ", 2)
        headers: dict[str, str] = {}
        while (h := (await reader.readline()).decode()) not in ("\r\n", ""):
            k, _, v = h.partition(":")
            headers[k.strip().lower()] = v.strip()
        body = await reader.readexactly(int(headers.get("content-length", "0")))
        self.requests.append((method, path, headers))
        status, out, extra = self.route(method, path, headers, body)
        data = out if isinstance(out, bytes) else json.dumps(out).encode() if out is not None else b""
        ctype = "image/jpeg" if isinstance(out, bytes) else "application/json"
        head = f"HTTP/1.1 {status} X\r\ncontent-type: {ctype}\r\n"
        head += "".join(f"{k}: {v}\r\n" for k, v in extra.items())
        # chunked, like Cloudflare often answers
        writer.write(head.encode() + b"transfer-encoding: chunked\r\n\r\n")
        if data:
            writer.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        writer.write(b"0\r\n\r\n")
        await writer.drain()
        writer.close()

    def route(
        self, method: str, path: str, h: dict[str, str], body: bytes
    ) -> tuple[int, Any, dict[str, str]]:
        if path == "/api/v1/enroll":
            req = json.loads(body)
            if req["code"] != "ABCDE-12345":
                return 401, {"error": "invalid, used or expired enrollment code"}, {}
            return 200, {"device_id": "dev-1", "name": "bench", "token": TOKEN}, {}
        if h.get("authorization") != f"Bearer {TOKEN}" or self.revoked:
            return 401, {"error": "unknown or revoked device token"}, {}
        if self.status_override:
            return self.status_override, {"error": "boom"}, {}
        if path == "/api/v1/sync":
            assert h["content-encoding"] == "gzip"
            req = json.loads(gzip.decompress(body))
            acked, rejected = [], []
            for r in req["records"]:
                if r["id"] in self.reject:
                    reason, retry = self.reject[r["id"]]
                    rejected.append({"id": r["id"], "reason": reason, "retry": retry})
                else:
                    self.records[r["id"]] = r
                    acked.append(r["id"])
            out: dict[str, Any] = {
                "acked": acked,
                "rejected": rejected,
                "limits": {"max_records": 200, "max_bytes": 256000},
            }
            if self.backoff_s:
                out["backoff_s"] = self.backoff_s
            return 200, out, {}
        if path == "/api/v1/config":
            etag = f'"v{self.version}"'
            if h.get("if-none-match") == etag:
                return 304, None, {"etag": etag}
            return (
                200,
                {"version": self.version, "site": {"id": "s", "name": "HQ"}, "profiles": self.profiles}
                | ({"policies": self.policies} if self.policies is not None else {})
                | ({"floorplans": self.floorplans} if self.floorplans is not None else {}),
                {"etag": etag},
            )
        if path.startswith("/api/v1/floorplans/"):
            pid, _, query = path.removeprefix("/api/v1/floorplans/").partition("?")
            if method == "PUT":
                assert h["content-type"] == "image/jpeg"
                self.plans[pid] = (dict(parse_qsl(query)), body)
                return 200, {"ok": True}, {}
            if pid in self.plan_images:
                return 200, self.plan_images[pid], {}
        return 404, {"error": "not found"}, {}


@pytest.fixture
async def env(tmp_path: Path) -> AsyncIterator[dict[str, Any]]:
    cloud = FakeCloud()
    server = await asyncio.start_server(cloud.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    db = await Database(tmp_path / "db.sqlite").open()
    secrets = SecretStore(tmp_path / "secrets.json")
    sync = CloudSync(
        Outbox(db),
        secrets,
        AuditLog(db),
        tmp_path / "cloud-profiles",
        f"http://127.0.0.1:{port}",
        known_modules=lambda: {"wired.link", "net.dhcp", "wifi.scan"},
        policies_dir=tmp_path / "cloud-policies",
        surveys=SurveyStore(db, tmp_path / "plans"),
    )
    try:
        yield {
            "cloud": cloud,
            "sync": sync,
            "db": db,
            "repo": Repository(db),
            "secrets": secrets,
            "tmp": tmp_path,
        }
    finally:
        await db.close()
        server.close()
        await server.wait_closed()


def test_server_url_rules() -> None:
    assert check_url("https://netcaliper.example.net/") == "https://netcaliper.example.net"
    assert check_url("http://127.0.0.1:8787") == "http://127.0.0.1:8787"
    for bad in (
        "http://netcaliper.example.net",
        "ftp://x",
        "https://u:p@x",
        "https://x/path",
        "https://x?q=1",
    ):
        with pytest.raises(ValueError):
            check_url(bad)


async def test_plain_http_only_to_loopback() -> None:
    with pytest.raises(OSError, match="refusing"):
        await request("GET", "http://192.0.2.1/", timeout=2)


async def test_enroll_push_and_audit_first(env: dict[str, Any]) -> None:
    sync: CloudSync = env["sync"]
    cloud: FakeCloud = env["cloud"]
    with pytest.raises(SyncError, match="invalid"):
        await sync.enroll("WRONG-00000")
    assert not sync.enrolled
    r = await sync.enroll("ABCDE-12345")
    assert r["device_id"] == "dev-1" and sync.enrolled
    stored = json.loads((env["tmp"] / "secrets.json").read_text())
    assert stored["cloud"]["token"] == TOKEN
    assert oct((env["tmp"] / "secrets.json").stat().st_mode & 0o777) == "0o600"

    run = TestRun(profile_id="wired-basic")
    await env["repo"].save(run)
    await env["repo"].save(Finding(run_id=run.id, severity="low", rule_id="x", title="t"))
    res = await sync.push_once()
    assert res == {"sent": 3, "acked": 3, "rejected": 0}  # run, finding + the enrollment audit entry
    kinds = [r["kind"] for r in cloud.records.values()]
    assert kinds[0] == "audit"  # audit log syncs first
    # the token never appears in what we send as data
    assert TOKEN not in json.dumps(list(cloud.records.values()))
    assert await Outbox(env["db"]).pending_count() == 0
    assert (await sync.push_once())["sent"] == 0


async def test_rejections_and_backoff(env: dict[str, Any]) -> None:
    sync: CloudSync = env["sync"]
    cloud: FakeCloud = env["cloud"]
    await sync.enroll("ABCDE-12345")
    bad, later = TestRun(), TestRun()
    await env["repo"].save(bad)
    await env["repo"].save(later)
    cloud.reject = {bad.id: ("bad status", False), later.id: ("schema_version 2 not supported", True)}
    cloud.backoff_s = 900
    await sync.push_once()
    ob = Outbox(env["db"])
    assert await ob.rejected_count() == 1
    assert await ob.pending_count() == 1  # the retryable one stays queued (with its own backoff)
    assert sync.backoff_until - time.monotonic() > 800

    cloud.status_override = 503
    with pytest.raises(SyncError, match="503"):
        await sync.pull_config()


async def test_cycle_backs_off_on_errors_and_stops_when_revoked(env: dict[str, Any]) -> None:
    sync: CloudSync = env["sync"]
    cloud: FakeCloud = env["cloud"]
    await sync.enroll("ABCDE-12345")
    cloud.status_override = 500
    wait = await sync._cycle()
    assert 15 <= wait <= 30 and sync.last_error and "500" in sync.last_error
    wait2 = await sync._cycle()
    assert wait2 >= 30  # exponential
    cloud.status_override = None
    cloud.revoked = True
    await sync._cycle()
    assert sync.revoked and not sync.active
    st = sync.status()
    assert st["revoked"] and "revoked" in (st["last_error"] or "")


async def test_config_pull_writes_valid_profiles(env: dict[str, Any]) -> None:
    sync: CloudSync = env["sync"]
    cloud: FakeCloud = env["cloud"]
    await sync.enroll("ABCDE-12345")
    cloud.profiles = [
        {
            "id": "branch",
            "name": "Branch",
            "interface": "test-wired",
            "steps": [{"module": "wired.link"}, {"module": "net.dhcp"}],
        },
        {"id": "broken", "name": "x"},  # no steps → invalid
        {"id": "unknown", "name": "x", "steps": [{"module": "nmap.exploit"}]},  # module we don't have
    ]
    assert await sync.pull_config() is True
    assert sync.site == "HQ"
    assert sync.profile_ids == ["branch"]
    assert any(s.startswith("unknown: unknown module") for s in sync.profiles_skipped)
    assert any(s.startswith("broken: invalid") for s in sync.profiles_skipped)
    assert await sync.pull_config() is False  # ETag → 304
    profiles = load_profiles(env["tmp"] / "local", env["tmp"] / "cloud-profiles")
    assert profiles["branch"].source == "cloud"
    # a profile removed in the dashboard disappears from the device
    cloud.profiles, cloud.version = [], 2
    assert await sync.pull_config() is True
    assert "branch" not in load_profiles(None, env["tmp"] / "cloud-profiles")


async def test_config_pull_writes_cloud_policies(env: dict[str, Any]) -> None:
    from netcaliper.core.policy import BUILTIN_POLICIES, load_policy

    sync: CloudSync = env["sync"]
    cloud: FakeCloud = env["cloud"]
    d = env["tmp"] / "cloud-policies"
    await sync.enroll("ABCDE-12345")
    assert await sync.pull_config() is True and not d.exists()  # older server: no `policies` key
    cloud.policies = [
        {
            "id": "site-rules",
            "name": "Site",
            "rules": [
                {
                    "id": "svc.no-snmp",
                    "title": "SNMP exposed",
                    "severity": "medium",
                    "entity": "service",
                    "when": {"all": [{"field": "port", "op": "eq", "value": 161}]},
                },
                {"id": "bad", "title": "x", "severity": "loud", "entity": "service", "when": {"all": []}},
            ],
            "disable": ["svc.ftp-cleartext"],
            "known": {"dhcp_servers": ["192.168.1.1"]},
        },
        {"id": "../escape", "rules": []},
        {"id": "notalist", "rules": "x"},
    ]
    cloud.version = 2
    assert await sync.pull_config() is True
    assert sync.policy_ids == ["site-rules"]
    assert any(s.startswith("site-rules#bad") for s in sync.policies_skipped)
    assert any("invalid id" in s for s in sync.policies_skipped)
    assert any(s.startswith("notalist: invalid") for s in sync.policies_skipped)
    assert sorted(p.name for p in d.iterdir()) == ["site-rules.json"]
    pol = load_policy([(BUILTIN_POLICIES, "builtin"), (d, "cloud")])
    ids = {r.id: r.source for r in pol.rules}
    assert ids["svc.no-snmp"] == "cloud" and "svc.ftp-cleartext" not in ids
    assert pol.known.dhcp_servers == ["192.168.1.1"]
    cloud.policies, cloud.version = [], 3
    assert await sync.pull_config() is True and list(d.iterdir()) == []


async def test_unenroll_forgets_token(env: dict[str, Any]) -> None:
    sync: CloudSync = env["sync"]
    await sync.enroll("ABCDE-12345")
    await sync.unenroll()
    assert not sync.enrolled
    assert "cloud" not in json.loads((env["tmp"] / "secrets.json").read_text())
    ok, _ = await AuditLog(env["db"]).verify()
    assert ok


def _jpeg(w: int, h: int) -> bytes:
    out = io.BytesIO()
    Image.new("RGB", (w, h), (240, 240, 240)).save(out, "JPEG")
    return out.getvalue()


async def test_floor_plans_up_and_down(env: dict[str, Any]) -> None:
    from netcaliper.core import floorplan as fp

    sync: CloudSync = env["sync"]
    cloud: FakeCloud = env["cloud"]
    store: SurveyStore = sync.surveys  # type: ignore[assignment]
    await sync.enroll("ABCDE-12345")
    # a local plan is uploaded once a survey uses it, again when its calibration changes
    big = io.BytesIO()
    Image.new("RGB", (3000, 1500), (255, 255, 255)).save(big, "PNG")
    plan = await store.save_plan("Ground", await fp.decode(big.getvalue()))
    await store.save_plan("Unused", await fp.decode(big.getvalue()))
    assert await sync.push_plans() == 0  # uncalibrated / no survey yet
    await store.calibrate(plan.id, 0.02)
    await store.create("Survey", plan.id, "passive", {})
    assert await sync.push_plans() == 1 and await sync.push_plans() == 0
    meta, jpeg = cloud.plans[plan.id]
    assert meta == {"name": "Ground", "m_per_px": "0.02"} and fp.sniff(jpeg) == "jpeg"
    assert len(jpeg) <= fp.CLOUD_MAX_BYTES and max(await fp.check_cloud_image(jpeg)) <= fp.CLOUD_MAX_PX
    await store.calibrate(plan.id, 0.025)
    assert await sync.push_plans() == 1 and cloud.plans[plan.id][0]["m_per_px"] == "0.025"
    # dashboard plans arrive with the config; bad ones are skipped
    good, evil = _jpeg(640, 400), b"\x89PNG\r\n\x1a\n" + b"x" * 50
    gid, eid = "01a2b3c4-0000-7000-8000-000000000001", "01a2b3c4-0000-7000-8000-000000000002"
    cloud.plan_images = {gid: good, eid: evil}
    cloud.floorplans = [
        {"id": gid, "name": "Annex", "sha256": hashlib.sha256(good).hexdigest(), "m_per_px": 0.05},
        {"id": eid, "name": "Evil", "sha256": hashlib.sha256(evil).hexdigest(), "m_per_px": 0.05},
        {"id": "../../etc", "name": "x", "sha256": "0" * 64},
        {"id": plan.id, "name": "Clash", "sha256": "0" * 64},
    ]
    assert await sync.pull_config()
    annex = await store.plan(gid)
    assert annex is not None and annex.origin == "cloud" and (annex.w, annex.h) == (640, 400)
    assert annex.size_m == (32.0, 20.0) and await store.plan(eid) is None
    assert sync.floorplans == ["Annex"] and len(sync.floorplans_skipped) == 3
    gets = [r for r in cloud.requests if r[1].startswith(f"/api/v1/floorplans/{gid}")]
    # renamed in the dashboard → no new download; removed → deleted locally
    cloud.floorplans[0]["name"], cloud.version = "Annex B", 2
    assert await sync.pull_config()
    assert (await store.plan(gid)).name == "Annex B"  # type: ignore[union-attr]
    assert len([r for r in cloud.requests if r[1].startswith(f"/api/v1/floorplans/{gid}")]) == len(gets)
    path = store.plan_path(annex)
    cloud.floorplans, cloud.version = [], 3
    assert await sync.pull_config()
    assert await store.plan(gid) is None and path is not None and not path.exists()
