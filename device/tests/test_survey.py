# SPDX-License-Identifier: GPL-3.0-only
"""AirMapper core: heatmap maths against the shared vector, the survey session (passive/active) on the
mock office, walk interpolation, undo, aggregation and its size cap, sync throttling, agent RPCs.
Synthetic data only."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from netcaliper.agent.server import make_handlers
from netcaliper.core import heatmap as hm
from netcaliper.core.db import Database
from netcaliper.core.rpc import Peer, RpcError
from netcaliper.core.survey import Plan, SampleRow, SurveyStore, aggregate, interpolate
from netcaliper.net.mock import MockNet
from netcaliper.net.survey import SurveySession
from netcaliper.net.wifi_base import WifiCreds

VECTOR = Path(__file__).parent / "fixtures" / "heatmap_vector.json"
PEER = Peer(pid=1, uid=0, gid=0)
CREDS = WifiCreds(ssid="CorpNet", passphrase="correct-horse")


def test_heatmap_matches_shared_vector() -> None:
    v = json.loads(VECTOR.read_text())
    for case in v["cases"]:
        fld = hm.Field(v["body"], case["layer"], case["filter"])
        for (x, y), want in zip(v["queries"], case["values"], strict=True):
            got = fld.value_at(x, y)
            assert (got is None) == (want is None), (case, x, y)
            if got is not None:
                assert got == pytest.approx(want, abs=1e-9), (case, x, y)
    for name, want in v["coverage"].items():
        assert (
            hm.coverage(v["body"], {k: float(x) for k, x in hm.PRESETS[name].items()}, {"ssids": ["CorpNet"]})
            == want
        )


async def test_vector_is_current() -> None:
    """The fixture must come from today's code (run tests/gen_heatmap_vector.py after changing it)."""
    import gen_heatmap_vector  # type: ignore[import-not-found]

    assert json.loads(json.dumps(await gen_heatmap_vector.build())) == json.loads(VECTOR.read_text())


def test_layers_on_a_hand_built_body() -> None:
    bss = [
        ["02:00:00:00:01:01", "Lab", 2412, 20, "WPA2", 0, 0],
        ["02:00:00:00:01:02", "Lab", 5180, 80, "WPA2", 1, 0],  # same AP, other band
        ["02:00:00:00:02:01", "Lab", 2412, 20, "WPA2", 2, 1],  # another AP, same channel
        ["06:11:00:00:00:01", "Other", 2412, 20, "Open", 3, 2],
    ]
    cell = {
        "x": 1.0,
        "y": 1.0,
        "n": 1,
        "b": [[0, -50.0], [1, -58.0], [2, -66.0], [3, -80.0]],
        "nz": {"2.4": -90.0},
    }
    body = {"size_m": [4, 4], "bss": bss, "cells": [cell]}
    f = {"ssids": ["Lab"]}
    assert hm.cell_value(cell, bss, "signal", f) == -50.0
    assert hm.cell_value(cell, bss, "signal", {"ssids": ["Lab"], "band": "5"}) == -58.0
    assert hm.cell_value(cell, bss, "signal", {"ssids": ["Nope"]}) == hm.NO_SIGNAL_DBM
    assert hm.cell_value(cell, bss, "snr", f) == 40.0
    assert hm.cell_value(cell, bss, "snr", {"ssids": ["Lab"], "band": "5"}) == 43.0  # default 5 GHz noise
    assert hm.cell_value(cell, bss, "aps", {**f, "min_dbm": -67}) == 2.0  # 2 physical APs, not 3 radios
    assert hm.cell_value(cell, bss, "cochannel", {}) == 2.0  # AP 2 + the neighbour on channel 1
    assert hm.cell_value(cell, bss, "ap", {"bss_index": 2}) == -66.0
    assert hm.cell_value(cell, bss, "rate", {}) is None  # passive cell
    fld = hm.Field(body, "signal", f)
    assert fld.value_at(1.0, 1.0) == -50.0 and fld.value_at(3.9, 3.9) == -50.0
    assert hm.Field({**body, "size_m": [20, 20]}, "signal").value_at(15, 15) is None  # > 5 m: no guessing
    assert hm.coverage(body, {"min_dbm": -67, "min_snr": 25, "min_aps": 2}, f)["ok_pct"] == 100.0
    assert hm.coverage(body, {"min_dbm": -67, "min_snr": 25, "min_aps": 3}, f)["ok_pct"] == 0.0
    with pytest.raises(ValueError):
        hm.cell_value(cell, bss, "nope", {})


def test_walk_interpolation() -> None:
    assert interpolate([10.0, 15.0, 20.0, 25.0], (0.0, 0.0, 10.0), (10.0, 4.0, 20.0)) == [
        (0.0, 0.0),
        (5.0, 2.0),
        (10.0, 4.0),
        (10.0, 4.0),  # after the end mark: clamped
    ]
    assert interpolate([5.0], (1.0, 1.0, 5.0), (9.0, 9.0, 5.0)) == [(1.0, 1.0)]


async def test_passive_and_active_sessions() -> None:
    net = MockNet()
    net.delay = 0
    net.survey_pos = (8.0, 7.0)
    p = SurveySession(net, "passive", ["wlan0", "wlan1"])
    assert (await p.start())["ok"]
    d = await p.sample()
    assert d["scan"]["bss"][0][0][3:].startswith("d9:e7:10:00:0") and d["scan"]["bss"][0][4] > -45
    assert "link" not in d and d["scan"]["noise"]
    only5 = await p.sample([5180])
    assert {row[2] for row in only5["scan"]["bss"]} == {5180}

    a = SurveySession(net, "active", ["wlan1"], "wlan1", CREDS)  # one radio: no scans while connected
    start = await a.start()
    assert start["ok"] and start["gateway"] and start["scan_radios"] == []
    d = await a.sample()
    assert d["scan"] is None and d["link"]["connected"] and d["ping"]["received"] == 5
    first = d["link"]["bssid"]
    net.survey_pos = (34.0, 7.0)  # walk over to AP 2: the client roams
    d = await a.sample()
    assert d["link"]["roamed_from"] == first and d["link"]["bssid"] != first
    await a.end()
    assert net._assoc == {}
    with pytest.raises(RuntimeError):
        await SurveySession(net, "passive", []).start()
    bad = await SurveySession(net, "active", ["wlan1"], "wlan1", WifiCreds(ssid="Missing")).start()
    assert not bad["ok"] and bad["connect"]["reason"] == "NETWORK_NOT_FOUND"


async def test_agent_survey_rpcs(tmp_path: Path) -> None:
    (tmp_path / "class/net/eth1").mkdir(parents=True)
    (tmp_path / "class/net/wlan1/phy80211").mkdir(parents=True)
    (tmp_path / "class/net/wlan2/phy80211").mkdir(parents=True)
    net = MockNet()
    net.delay = 0
    net.survey_pos = (20.0, 10.0)
    h = make_handlers("ncal-test", tmp_path, net=net)
    with pytest.raises(RpcError):
        await h["survey.sample"]({}, PEER)  # nothing started
    for bad in (
        {"mode": "loud", "scan_ifnames": ["wlan1"]},
        {"mode": "passive", "scan_ifnames": ["eth1"]},
        {"mode": "passive", "scan_ifnames": ["../wlan1"]},
        {"mode": "passive", "scan_ifnames": "wlan1"},
        {"mode": "active", "scan_ifnames": ["wlan2"], "test_ifname": "wlan1", "creds": {"ssid": ""}},
    ):
        with pytest.raises(RpcError):
            await h["survey.start"](bad, PEER)
    r = await h["survey.start"](
        {
            "mode": "active",
            "scan_ifnames": ["wlan1", "wlan2"],
            "test_ifname": "wlan1",
            "creds": CREDS.model_dump(),
        },
        PEER,
    )
    assert r["ok"] and r["scan_radios"] == ["wlan2"]
    d = await h["survey.sample"]({"freqs": [2412, 2437]}, PEER)
    assert d["link"]["connected"] and {row[2] for row in d["scan"]["bss"]} <= {2412, 2437}
    for bad_freqs in ([900], ["2412"], list(range(2412, 2412 + 65))):
        with pytest.raises(RpcError):
            await h["survey.sample"]({"freqs": bad_freqs}, PEER)
    assert await h["survey.end"]({}, PEER) == {"ok": True} and net._assoc == {}
    with pytest.raises(RpcError):
        await h["survey.sample"]({}, PEER)


def _sample(seq: int, x: float, y: float, dbm: float, walk: int | None = None) -> SampleRow:
    scan = {"bss": [["02:00:00:00:01:01", "Lab", 2412, 20, dbm, "WPA2"]], "noise": {"2412": -92}}
    return SampleRow(seq, x, y, "", "walk" if walk else "point", walk, {"scan": scan})


def test_aggregate_cells_and_size_cap() -> None:
    plan = Plan("p", "lab", None, 100, 50, 0.1)  # 10 x 5 m
    body = aggregate(
        plan, [_sample(1, 0.2, 0.2, -60), _sample(2, 0.8, 0.6, -50), _sample(3, 5.5, 2.5, -70)], {}
    )
    assert body["size_m"] == [10.0, 5.0] and body["cell_m"] == 1.0 and len(body["cells"]) == 2
    first = body["cells"][0]
    assert first["n"] == 2 and first["b"] == [[0, -50.0]] and first["nz"] == {"2.4": -92.0}
    assert (first["x"], first["y"]) == (0.5, 0.4)
    assert body["coverage"]["area_m2"] > 0 and body["requirement"]["min_dbm"] == -70.0
    # a huge survey (many distinct BSSIDs everywhere) is coarsened until it fits
    big_plan = Plan("p", "hall", None, 2000, 2000, 0.1)
    rows = []
    for i in range(1600):
        bss: list[list[Any]] = [
            [f"02:00:00:{i % 7:02x}:{k:02x}:01", f"n{k}", 2412, 20, -60.0, "WPA2"] for k in range(60)
        ]
        rows.append(
            SampleRow(i, (i % 40) * 5 + 0.5, (i // 40) * 5 + 0.5, "", "point", None, {"scan": {"bss": bss}})
        )
    big = aggregate(big_plan, rows, {})
    assert len(json.dumps(big, separators=(",", ":"))) <= 512 * 1024 and big["coarse"]
    assert big["cell_m"] == 4.0 and max(len(c["b"]) for c in big["cells"]) <= 16


async def test_store_walks_undo_and_sync(db: Database, tmp_path: Path) -> None:
    store = SurveyStore(db, tmp_path / "plans")
    await store.add_plan(Plan("plan-1", "lab", None, 100, 50, 0.1))
    s = await store.create("Ground floor", "plan-1", "passive", {"ssids": ["Lab"], "preset": "voice"})
    await store.add_sample(s.id, 1.0, 1.0, {"scan": {"bss": []}})
    walk = await store.next_walk(s.id)
    for _ in range(3):
        await store.add_sample(s.id, 2.0, 2.0, {"scan": {"bss": []}}, kind="walk", walk=walk)
    rows = await store.samples(s.id)
    from datetime import datetime

    t0 = datetime.fromisoformat(rows[1].ts).timestamp()
    t1 = datetime.fromisoformat(rows[-1].ts).timestamp()
    assert await store.finish_walk(s.id, walk, (2.0, 2.0, t0), (8.0, 2.0, t1)) == 3
    xs = [r.x_m for r in await store.samples(s.id)]
    assert xs[1] == 2.0 and xs[-1] == 8.0 and xs[1] <= xs[2] <= xs[3]
    assert await store.undo(s.id) == 3  # the whole walk
    assert await store.undo(s.id) == 1 and await store.undo(s.id) == 0
    await store.add_sample(
        s.id, 1.0, 1.0, {"scan": {"bss": [["02:00:00:00:01:01", "Lab", 2412, 20, -55.0, "WPA2"]]}}
    )
    assert await store.enqueue_sync(s.id, "site-1")
    assert not await store.enqueue_sync(s.id, "site-1")  # throttled while it runs
    await store.end(s.id)
    assert await store.enqueue_sync(s.id, "site-1", force=True)
    cur = await db.conn.execute("SELECT kind, payload FROM outbox WHERE record_id = ?", (s.id,))
    row = await cur.fetchone()
    assert row is not None and row["kind"] == "survey"
    rec = json.loads(row["payload"])
    assert rec["site_id"] == "site-1" and rec["ended_at"] and rec["body"]["samples"] == 1
    assert rec["body"]["bss"][0][1] == "Lab" and "scan" not in json.dumps(rec)  # aggregated, not raw
    assert not await store.delete_plan("plan-1")  # still used
    await store.delete(s.id)
    assert await store.delete_plan("plan-1") and await store.all() == []
