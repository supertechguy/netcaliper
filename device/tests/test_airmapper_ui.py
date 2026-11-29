# SPDX-License-Identifier: GPL-3.0-only
"""AirMapper screens: plans (upload, blank grid, calibration, USB via a fake helper, delete), surveys
(create, start, point samples, a walk, undo, options, CSV, finish → sync record), the radio lock
against AutoTest/Locate, active mode on the saved network. Mock office; generated images only."""

from __future__ import annotations

import io
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image

from netcaliper.core.config import Settings
from netcaliper.core.rpc import RpcError
from netcaliper.net.mock import MockNet
from netcaliper.web.app import create_app


@pytest.fixture
async def app(settings: Settings) -> AsyncIterator[Any]:
    net = MockNet()
    net.delay = 0
    a = create_app(settings, test_net=net)
    a.state.mock_net = net
    async with a.router.lifespan_context(a):
        yield a


def _kiosk(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 40000)), base_url="http://t"
    )


def _png(w: int = 800, h: int = 500) -> bytes:
    out = io.BytesIO()
    Image.new("RGB", (w, h), (250, 250, 250)).save(out, "PNG")
    return out.getvalue()


async def _plan(k: httpx.AsyncClient, app: Any, width_m: float = 40) -> str:
    r = await k.post(
        "/airmapper/plan", data={"name": "Office"}, files={"file": ("office.png", _png(), "image/png")}
    )
    assert "Added “Office”" in r.text
    plan = (await app.state.surveys.plans())[-1]
    r = await k.post(f"/airmapper/plan/{plan.id}/calibrate", data={"width_m": str(width_m)})
    assert "Calibrated: 40.0 x 25.0 m" in r.text
    return str(plan.id)


async def test_pages_render(app: Any) -> None:
    async with _kiosk(app) as k:
        for tab in ("surveys", "plans"):
            assert (await k.get(f"/s/airmapper?v={tab}")).status_code == 200
            assert (await k.get(f"/partials/airmapper/{tab}")).status_code == 200
        assert (await k.get("/partials/airmapper/nope")).status_code == 404
        assert "Add and calibrate a floor plan first" in (await k.get("/s/airmapper")).text
        assert (await k.get("/airmapper/plan/not-an-id")).status_code == 400


async def test_plans_upload_calibrate_blank_delete(app: Any) -> None:
    async with _kiosk(app) as k:
        bad = await k.post("/airmapper/plan", files={"file": ("x.png", b"not an image", "image/png")})
        assert "Floor plan: not a PNG" in bad.text
        pid = await _plan(k, app)
        img = await k.get(f"/airmapper/plan/{pid}/image")
        assert img.status_code == 200 and img.headers["content-type"] == "image/png"
        assert img.headers["x-content-type-options"] == "nosniff"
        page = await k.get(f"/airmapper/plan/{pid}")
        assert "am-calibrate" in page.text and 'data-w="800"' in page.text
        r = await k.post(
            f"/airmapper/plan/{pid}/calibrate",
            data={"x1": "0", "y1": "0", "x2": "300", "y2": "400", "dist_m": "10"},
        )
        assert "Calibrated: 16.0 x 10.0 m" in r.text
        assert "Calibration:" in (await k.post(f"/airmapper/plan/{pid}/calibrate", data={})).text
        r = await k.post("/airmapper/plan/blank", data={"name": "Yard", "width_m": "30", "height_m": "12"})
        assert "Added blank grid “Yard”" in r.text and "30.0 \u00d7 12.0 m" in r.text
        assert (
            "Blank grid:"
            in (await k.post("/airmapper/plan/blank", data={"width_m": "0", "height_m": "5"})).text
        )
        yard = next(p for p in await app.state.surveys.plans() if p.name == "Yard")
        assert (await k.get(f"/airmapper/plan/{yard.id}/image")).status_code == 404
        assert "Deleted “Yard”" in (await k.post(f"/airmapper/plan/{yard.id}/delete")).text


async def test_usb_import_through_the_helper(app: Any, tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    stick_file = "0123456789abcdef0123456789abcdef.png"

    async def helper(method: str, params: dict[str, Any]) -> Any:
        calls.append((method, params))
        if method == "usb.list":
            return {"devices": [{"dev": "sda1", "files": [{"path": "plans/ground.png", "size": 2048}]}]}
        if params["path"] == "plans/missing.png":
            raise RpcError("not_found", "no such file (or a symlink)")
        (tmp_path / stick_file).write_bytes(_png(400, 300))
        return {"file": stick_file, "size": 1}

    async with _kiosk(app) as k:
        assert "needs the installed privileged helper" in (await k.post("/airmapper/usb")).text
        app.state.usb_helper = helper
        app.state.usb_import_dir = tmp_path
        r = await k.post("/airmapper/usb")
        assert "plans/ground.png" in r.text and "sda1" in r.text
        r = await k.post("/airmapper/usb/import", data={"dev": "sda1", "path": "plans/ground.png"})
        assert "Imported “ground” from USB" in r.text
        assert not (tmp_path / stick_file).exists()  # core deletes the hand-over copy
        r = await k.post("/airmapper/usb/import", data={"dev": "sda1", "path": "plans/missing.png"})
        assert "USB: no such file" in r.text
    assert calls[1] == ("usb.import", {"dev": "sda1", "path": "plans/ground.png"})


async def test_passive_survey_end_to_end(app: Any) -> None:
    async with _kiosk(app) as k:
        pid = await _plan(k, app)
        r = await k.post(
            "/airmapper/survey",
            data={"name": "Floor 2", "plan_id": pid, "ssids": "CorpNet", "preset": "voice"},
        )
        sid = r.headers["hx-redirect"].rsplit("/", 1)[1]
        page = await k.get(f"/airmapper/survey/{sid}")
        assert 'data-mpp="0.05"' in page.text and "survey.js" in page.text
        assert (await k.post(f"/api/v1/survey/{sid}/sample", json={"x": 1, "y": 1})).status_code == 409
        start = await k.post(f"/api/v1/survey/{sid}/start")
        assert start.json()["ok"] and start.json()["scan_radios"]
        # the radios are held: AutoTest and Locate wait
        assert "AirMapper survey" in (await k.post("/autotest/start/wifi-security")).text
        loc = await k.get("/api/v1/wifi/sample", params={"mac": "44:d9:e7:10:00:01", "freq": 2412})
        assert loc.status_code == 409 and "AirMapper" in loc.json()["detail"]
        for x, y in ((4, 4), (8, 7), (16, 7), (24, 7), (31, 7), (36, 20)):
            j = (await k.post(f"/api/v1/survey/{sid}/sample", json={"x": x, "y": y})).json()
        assert j["summary"]["best"]["ssid"] == "CorpNet" and len(j["points"]) == 6
        near = (await k.post(f"/api/v1/survey/{sid}/sample", json={"x": 8.5, "y": 7.5})).json()
        assert near["summary"]["best"]["dbm"] > -45
        # a walk from (2, 20) to (10, 20)
        w = (await k.post(f"/api/v1/survey/{sid}/walk/start", json={"x": 2, "y": 20})).json()["walk"]
        assert (await k.post(f"/api/v1/survey/{sid}/walk/start", json={"x": 2, "y": 20})).status_code == 409
        for x in (3, 6, 9):
            await k.post(f"/api/v1/survey/{sid}/sample", json={"x": x, "y": 20, "walk": w})
        assert (await k.post(f"/api/v1/survey/{sid}/undo")).status_code == 409  # finish the walk first
        end = (await k.post(f"/api/v1/survey/{sid}/walk/end", json={"x": 10, "y": 20})).json()
        assert end["placed"] == 3
        walk_pts = [p for p in end["points"] if p[2] == "walk"]
        assert walk_pts[0][0] >= 2 and walk_pts[-1][0] <= 10 and all(p[1] == 20 for p in walk_pts)
        assert (
            await k.post(f"/api/v1/survey/{sid}/sample", json={"x": 1, "y": 1, "walk": w})
        ).status_code == 409
        assert (await k.post(f"/api/v1/survey/{sid}/undo")).json()["removed"] == 3
        data = (await k.get(f"/api/v1/survey/{sid}/data")).json()
        body = data["body"]
        assert data["live"] and len(data["points"]) == 7 and body["size_m"] == [40.0, 25.0]
        assert body["coverage"]["ok_pct"] is not None and body["requirement"]["min_aps"] == 2.0
        opts = (await k.post(f"/api/v1/survey/{sid}/options", json={"ssids": [], "preset": "data"})).json()
        assert opts["body"]["requirement"]["min_dbm"] == -70.0 and opts["body"]["filter"]["ssids"] == []
        csv_text = (await k.get(f"/airmapper/survey/{sid}/samples.csv")).text
        assert csv_text.startswith("seq,ts,kind,x_m,y_m,bssid") and "CorpNet" in csv_text
        assert (await k.post(f"/api/v1/survey/{sid}/end")).json()["ok"]
        assert app.state.autotest.external_busy is None and app.state.survey_live is None
        assert "Floor 2" in (await k.get("/partials/airmapper/surveys")).text
        cur = await app.state.db.conn.execute("SELECT payload FROM outbox WHERE kind = 'survey'")
        rec = json.loads((await cur.fetchone())["payload"])
        assert (
            rec["id"] == sid
            and rec["ended_at"]
            and rec["floorplan_id"] == pid
            and rec["body"]["samples"] == 7
        )
        assert "That plan has surveys" in (await k.post(f"/airmapper/plan/{pid}/delete")).text
        assert "Survey deleted" in (await k.post(f"/airmapper/survey/{sid}/delete")).text


async def test_active_survey_needs_the_saved_network(app: Any) -> None:
    async with _kiosk(app) as k:
        pid = await _plan(k, app)
        r = await k.post("/airmapper/survey", data={"plan_id": pid, "mode": "active"})
        assert "save one first" in r.text
        app.state.secrets.put("wifi", {"ssid": "CorpNet", "security": "auto", "passphrase": "correct-horse"})
        r = await k.post("/airmapper/survey", data={"plan_id": pid, "mode": "active"})
        sid = r.headers["hx-redirect"].rsplit("/", 1)[1]
        start = (await k.post(f"/api/v1/survey/{sid}/start")).json()
        assert start["ok"] and start["gateway"]
        first = (await k.post(f"/api/v1/survey/{sid}/sample", json={"x": 8, "y": 7})).json()["summary"]
        assert first["link"]["connected"] and first["ping"]["received"] == 5
        far = (await k.post(f"/api/v1/survey/{sid}/sample", json={"x": 36, "y": 7})).json()["summary"]
        assert far["link"]["roamed_from"] == first["link"]["bssid"]
        data = (await k.get(f"/api/v1/survey/{sid}/data")).json()
        assert data["body"]["roams"] == 1 and any("l" in c for c in data["body"]["cells"])
        assert "passphrase" not in json.dumps(data) and "correct-horse" not in json.dumps(data)
        await k.post(f"/api/v1/survey/{sid}/stop")
        assert app.state.mock_net._assoc == {} and app.state.autotest.external_busy is None


async def test_survey_create_validation(app: Any) -> None:
    async with _kiosk(app) as k:
        r = await k.post("/airmapper/plan", files={"file": ("p.png", _png(), "image/png")})
        assert "Calibrate it" in r.text
        pid = (await app.state.surveys.plans())[0].id
        assert "calibrated floor plan" in (await k.post("/airmapper/survey", data={"plan_id": pid})).text
        assert "calibrated floor plan" in (await k.post("/airmapper/survey", data={"plan_id": "x"})).text
