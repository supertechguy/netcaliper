# SPDX-License-Identifier: GPL-3.0-only
"""AirMapper screen: floor plans (browser upload, USB stick via the helper, cloud, blank grid),
calibration, and surveys — a live recorder (point + walk) that is also the heatmap viewer.

The survey session runs in the agent (real hardware) or in-process on MockNet. While a survey is
open it holds the Wi-Fi radios: AutoTest and Locate refuse to start (`AutoTest.external_busy`), and
an idle survey lets go of them after IDLE_S.
"""

from __future__ import annotations

import asyncio
import contextlib
import csv
import io
import re
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, ValidationError

from ..core import floorplan as fp
from ..core.heatmap import PRESETS
from ..core.ids import new_id
from ..core.rpc import RpcClient, RpcError
from ..core.secrets import SecretStore
from ..core.survey import Plan, SurveyRow, SurveyStore
from ..modules.autotest import AutoTest
from ..modules.runner import ModuleStep
from ..net.survey import SurveySession
from ..net.wifi_base import WifiCreds
from .sections import BY_SLUG
from .security import csv_cell
from .wifi import resolve_wifi

TABS = (("surveys", "Surveys"), ("plans", "Floor plans"))
IDLE_S = 600.0  # an open survey nobody samples lets go of the radios after 10 min
FULL_SCAN_EVERY = 10  # "only my channels": still scan everything every Nth sample (new APs)
_ID = re.compile(r"^[0-9a-f-]{36}$")
HelperCall = Callable[[str, dict[str, Any]], Awaitable[Any]]


class SamplePos(BaseModel):
    x: float = Field(ge=0, le=10_000)
    y: float = Field(ge=0, le=10_000)
    walk: int | None = Field(None, ge=1)


class Live:
    """The one open survey: its session in the test plane, walk state, idle watchdog."""

    def __init__(self, survey_id: str, mode: str, session: Any) -> None:
        self.survey_id = survey_id
        self.mode = mode
        self.session = session  # SurveySession (in-process) or None (agent holds it)
        self.walk: dict[str, Any] | None = None  # {"n", "x", "y", "t"}
        self.samples = 0
        self.last = time.monotonic()
        self.start_info: dict[str, Any] = {}


def _good_id(v: str) -> str:
    if not _ID.match(v):
        raise HTTPException(400, "bad id")
    return v


def install(
    app: FastAPI,
    templates: Jinja2Templates,
    ctx: Callable[..., dict[str, Any]],
    notice: Callable[..., HTMLResponse],
    agent: RpcClient | None,
    helper: HelperCall | None,
) -> None:
    settings = app.state.settings
    secrets: SecretStore = app.state.secrets
    plans_dir: Path = settings.data_dir / "floorplans"
    app.state.usb_helper = helper  # tests replace it (and the directory the helper copies into)
    app.state.usb_import_dir = Path("/run/netcaliper/import")
    app.state.survey_live = None
    lock = asyncio.Lock()

    def store() -> SurveyStore:
        s: SurveyStore = app.state.surveys
        return s

    def at() -> AutoTest:
        a: AutoTest = app.state.autotest
        return a

    def live() -> Live | None:
        lv: Live | None = app.state.survey_live
        return lv

    # ------------------------------------------------------------ pages

    async def plan_views() -> list[dict[str, Any]]:
        out = []
        for p in await store().plans():
            out.append({"plan": p, "size": p.size_m})
        return out

    async def survey_views() -> list[dict[str, Any]]:
        plans = {p.id: p for p in await store().plans()}
        return [{"s": s, "plan": plans.get(s.floorplan_id)} for s in await store().all()]

    async def pane_ctx(request: Request, tab: str, **extra: Any) -> dict[str, Any]:
        saved = secrets.get("wifi") or {}
        radios = at().radios()
        return ctx(
            request,
            section=BY_SLUG["airmapper"],
            tabs=TABS,
            tab=tab,
            plans=await plan_views(),
            surveys=await survey_views(),
            presets=PRESETS,
            saved_ssid=saved.get("ssid", ""),
            radios=radios,
            live=live(),
            **extra,
        )

    @app.get("/s/airmapper", response_class=HTMLResponse)
    async def airmapper_page(request: Request, v: str = "surveys") -> HTMLResponse:
        tab = v if v in dict(TABS) else "surveys"
        return templates.TemplateResponse(request, "sections/airmapper.html", await pane_ctx(request, tab))

    @app.get("/partials/airmapper/{tab}", response_class=HTMLResponse)
    async def airmapper_pane(request: Request, tab: str) -> HTMLResponse:
        if tab not in dict(TABS):
            raise HTTPException(404)
        return templates.TemplateResponse(
            request, f"partials/airmapper_{tab}.html", await pane_ctx(request, tab)
        )

    def pane(request: Request, tab: str) -> Callable[..., Awaitable[HTMLResponse]]:
        async def render(msg: str = "", cls: str = "ok", **extra: Any) -> HTMLResponse:
            c = await pane_ctx(request, tab, msg=msg, msg_cls=cls, **extra)
            return templates.TemplateResponse(request, f"partials/airmapper_{tab}.html", c)

        return render

    # ------------------------------------------------------------ floor plans

    async def save_plan(
        name: str, dec: fp.Decoded, origin: str = "local", plan_id: str | None = None
    ) -> Plan:
        pid = plan_id or new_id()
        await asyncio.to_thread(plans_dir.mkdir, parents=True, exist_ok=True)
        fname = f"{pid}.{dec.ext}"
        await asyncio.to_thread((plans_dir / fname).write_bytes, dec.data)
        old = await store().plan(pid)
        plan = Plan(
            pid,
            name,
            fname,
            dec.w,
            dec.h,
            old.m_per_px if old and (old.w, old.h) == (dec.w, dec.h) else None,
            origin,
            dec.sha256,
            old.cloud_sha256 if old else None,
        )
        return await store().add_plan(plan)

    def plan_name(name: str, fallback: str) -> str:
        name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()[:60]
        return name or fallback

    @app.post("/airmapper/plan", response_class=HTMLResponse)
    async def plan_upload(
        request: Request,
        name: str = Form(""),
        file: UploadFile = File(...),  # noqa: B008 - FastAPI idiom
    ) -> HTMLResponse:
        render = pane(request, "plans")
        data = await file.read(fp.MAX_UPLOAD + 1)
        try:
            dec = await fp.decode(data)
        except fp.PlanError as e:
            return await render(f"Floor plan: {e}", "warn")
        plan = await save_plan(plan_name(name, Path(file.filename or "plan").stem), dec)
        return await render(f"Added “{plan.name}” ({dec.w} x {dec.h} px). Calibrate it before surveying.")

    @app.post("/airmapper/plan/blank", response_class=HTMLResponse)
    async def plan_blank(
        request: Request, name: str = Form(""), width_m: float = Form(0), height_m: float = Form(0)
    ) -> HTMLResponse:
        render = pane(request, "plans")
        try:
            w, h = fp.blank_size(width_m, height_m)
        except fp.PlanError as e:
            return await render(f"Blank grid: {e}", "warn")
        plan = Plan(
            new_id(), plan_name(name, f"Grid {width_m:g} x {height_m:g} m"), None, w, h, 1 / fp.BLANK_PX_PER_M
        )
        await store().add_plan(plan)
        return await render(f"Added blank grid “{plan.name}”.")

    @app.post("/airmapper/usb", response_class=HTMLResponse)
    async def usb_list(request: Request) -> HTMLResponse:
        render = pane(request, "plans")
        call: HelperCall | None = app.state.usb_helper
        if call is None:
            return await render("USB import needs the installed privileged helper (not in --dev).", "warn")
        try:
            found = await call("usb.list", {})
        except RpcError as e:
            return await render(f"USB: {e.message}", "warn")
        devices = found.get("devices") or []
        if not devices:
            return await render("No USB stick found. Plug one in and try again.", "warn")
        return await render("", usb=devices)

    @app.post("/airmapper/usb/import", response_class=HTMLResponse)
    async def usb_import(
        request: Request, dev: str = Form(...), path: str = Form(...), name: str = Form("")
    ) -> HTMLResponse:
        render = pane(request, "plans")
        call: HelperCall | None = app.state.usb_helper
        if call is None:
            return await render("USB import needs the installed privileged helper.", "warn")
        try:
            got = await call("usb.import", {"dev": dev, "path": path})
        except RpcError as e:
            return await render(f"USB: {e.message}", "warn")
        fname = str(got.get("file", ""))
        if not re.fullmatch(r"[0-9a-f]{32}\.(png|jpg|jpeg|webp|pdf)", fname):
            return await render("USB: unexpected reply from the helper", "warn")
        src = Path(app.state.usb_import_dir) / fname
        try:
            data = await asyncio.to_thread(src.read_bytes)
        except OSError as e:
            return await render(f"USB: {e.strerror}", "warn")
        finally:
            with contextlib.suppress(OSError):
                await asyncio.to_thread(src.unlink)
        try:
            dec = await fp.decode(data)
        except fp.PlanError as e:
            return await render(f"Floor plan: {e}", "warn")
        plan = await save_plan(plan_name(name, Path(path).stem), dec)
        return await render(f"Imported “{plan.name}” from USB. Calibrate it before surveying.")

    @app.get("/airmapper/plan/{plan_id}/image")
    async def plan_image(plan_id: str) -> Response:
        p = await store().plan(_good_id(plan_id))
        if p is None or p.file is None:
            raise HTTPException(404)
        path = plans_dir / p.file
        if not path.exists():
            raise HTTPException(404)
        media = "image/png" if p.file.endswith(".png") else "image/jpeg"
        return FileResponse(path, media_type=media, headers={"X-Content-Type-Options": "nosniff"})

    @app.get("/airmapper/plan/{plan_id}", response_class=HTMLResponse)
    async def plan_page(request: Request, plan_id: str) -> HTMLResponse:
        p = await store().plan(_good_id(plan_id))
        if p is None:
            raise HTTPException(404)
        return templates.TemplateResponse(
            request, "sections/airmapper_plan.html", ctx(request, section=BY_SLUG["airmapper"], plan=p)
        )

    @app.post("/airmapper/plan/{plan_id}/calibrate", response_class=HTMLResponse)
    async def plan_calibrate(
        request: Request,
        plan_id: str,
        width_m: float = Form(0),
        x1: float = Form(0),
        y1: float = Form(0),
        x2: float = Form(0),
        y2: float = Form(0),
        dist_m: float = Form(0),
    ) -> HTMLResponse:
        p = await store().plan(_good_id(plan_id))
        if p is None:
            raise HTTPException(404)
        try:
            if dist_m:
                m = fp.m_per_px((x1, y1), (x2, y2), dist_m)
            elif 1 <= width_m <= 10_000:
                m = width_m / p.w
            else:
                raise fp.PlanError("give the plan width, or two points and the distance between them")
        except fp.PlanError as e:
            return notice(request, f"Calibration: {e}")
        await store().calibrate(p.id, m)
        return notice(
            request, f"Calibrated: {p.w * m:.1f} x {p.h * m:.1f} m ({1 / m:.1f} px per metre).", "ok"
        )

    @app.post("/airmapper/plan/{plan_id}/delete", response_class=HTMLResponse)
    async def plan_delete(request: Request, plan_id: str) -> HTMLResponse:
        render = pane(request, "plans")
        p = await store().plan(_good_id(plan_id))
        if p is None:
            return await render("No such plan.", "warn")
        if not await store().delete_plan(p.id):
            return await render("That plan has surveys; delete them first.", "warn")
        if p.file:
            with contextlib.suppress(OSError):
                await asyncio.to_thread((plans_dir / p.file).unlink)
        return await render(f"Deleted “{p.name}”.")

    # ------------------------------------------------------------ surveys

    @app.post("/airmapper/survey", response_class=HTMLResponse)
    async def survey_create(
        request: Request,
        name: str = Form(""),
        plan_id: str = Form(""),
        mode: str = Form("passive"),
        ssids: str = Form(""),
        preset: str = Form("data"),
        channels: str = Form("all"),
    ) -> Response:
        render = pane(request, "surveys")
        p = await store().plan(plan_id) if _ID.match(plan_id) else None
        if p is None or not p.m_per_px:
            return await render("Pick a calibrated floor plan (Floor plans tab).", "warn")
        if mode not in ("passive", "active") or preset not in (*PRESETS, "custom"):
            return await render("Invalid mode or requirement.", "warn")
        if mode == "active" and not (secrets.get("wifi") or {}).get("ssid"):
            return await render(
                "Active mode connects to the network saved on the Wi-Fi screen; save one first.", "warn"
            )
        wanted = [s.strip()[:32] for s in ssids.split(",") if s.strip()][:8]
        options = {"ssids": wanted, "preset": preset, "channels": "mine" if channels == "mine" else "all"}
        s = await store().create(plan_name(name, f"{p.name} survey"), p.id, mode, options)
        return Response(status_code=204, headers={"HX-Redirect": f"/airmapper/survey/{s.id}"})

    @app.post("/airmapper/survey/{survey_id}/delete", response_class=HTMLResponse)
    async def survey_delete(request: Request, survey_id: str) -> HTMLResponse:
        render = pane(request, "surveys")
        lv = live()
        if lv and lv.survey_id == survey_id:
            await stop_live()
        await store().delete(_good_id(survey_id))
        return await render("Survey deleted (on this device; the cloud copy stays until deleted there).")

    @app.get("/airmapper/survey/{survey_id}", response_class=HTMLResponse)
    async def survey_page(request: Request, survey_id: str) -> HTMLResponse:
        s = await store().get(_good_id(survey_id))
        p = await store().plan(s.floorplan_id) if s else None
        if s is None or p is None:
            raise HTTPException(404)
        return templates.TemplateResponse(
            request,
            "sections/airmapper_survey.html",
            ctx(request, section=BY_SLUG["airmapper"], survey=s, plan=p, presets=PRESETS),
        )

    @app.get("/airmapper/survey/{survey_id}/samples.csv")
    async def survey_csv(survey_id: str) -> Response:
        s = await store().get(_good_id(survey_id))
        if s is None:
            raise HTTPException(404)
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["seq", "ts", "kind", "x_m", "y_m", "bssid", "ssid", "freq", "dbm", "security"])
        for r in await store().samples(s.id):
            for bssid, ssid, freq, _width, dbm, sec in (r.data.get("scan") or {}).get("bss", []):
                w.writerow(
                    [csv_cell(v) for v in (r.seq, r.ts, r.kind, r.x_m, r.y_m, bssid, ssid, freq, dbm, sec)]
                )
            lk = r.data.get("link")
            if lk and lk.get("connected"):
                row = (r.seq, r.ts, "link", r.x_m, r.y_m, lk.get("bssid"), lk.get("ssid"), lk.get("freq"))
                w.writerow([csv_cell(v) for v in (*row, lk.get("signal_dbm"), "")])
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", s.name)[:40] or "survey"
        return Response(
            out.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{safe}.csv"'},
        )

    @app.get("/api/v1/survey/{survey_id}/data")
    async def survey_data(survey_id: str) -> JSONResponse:
        s = await store().get(_good_id(survey_id))
        if s is None:
            raise HTTPException(404)
        return JSONResponse(await data_for(s))

    async def data_for(s: SurveyRow) -> dict[str, Any]:
        rows = await store().samples(s.id)
        lv = live()
        return {
            "survey": {
                "id": s.id,
                "name": s.name,
                "mode": s.mode,
                "options": s.options,
                "ended": bool(s.ended_at),
            },
            "body": await store().body(s.id),
            "points": [[r.x_m, r.y_m, r.kind] for r in rows],
            "live": bool(lv and lv.survey_id == s.id),
            "walk": lv.walk if lv and lv.survey_id == s.id else None,
        }

    # ------------------------------------------------------------ live session

    def creds() -> WifiCreds | None:
        step = resolve_wifi(ModuleStep(module="wifi.connect"), secrets, app.state.certs)
        cfg = {k: v for k, v in step.config.items() if k in WifiCreds.model_fields}
        try:
            return WifiCreds.model_validate(cfg)
        except ValidationError:
            return None

    async def stop_live() -> None:
        lv = live()
        app.state.survey_live = None
        at().external_busy = None
        if lv is None:
            return
        try:
            if lv.session is not None:
                await lv.session.end()
            elif agent is not None:
                await agent.call("survey.end", {}, timeout=30)
        except RpcError:
            pass
        with contextlib.suppress(Exception):
            await store().enqueue_sync(lv.survey_id, None, force=True)

    async def watchdog() -> None:
        while True:
            await asyncio.sleep(30)
            lv = live()
            if lv and time.monotonic() - lv.last > IDLE_S:
                async with lock:
                    await stop_live()

    app.state.survey_watchdog = None
    app.state.survey_stop = stop_live

    @app.post("/api/v1/survey/{survey_id}/start")
    async def survey_start(survey_id: str) -> JSONResponse:
        s = await store().get(_good_id(survey_id))
        if s is None:
            raise HTTPException(404)
        async with lock:
            lv = live()
            if lv and lv.survey_id == s.id:
                return JSONResponse({"ok": True, **lv.start_info})
            if at().busy:
                return JSONResponse({"detail": "an AutoTest run is using the radios"}, status_code=409)
            if lv:
                await stop_live()
            radios = at().radios()
            scan = list(dict.fromkeys(r for r in (radios.get("test-wifi"), radios.get("monitor")) if r))
            test = radios.get("test-wifi")
            c = creds() if s.mode == "active" else None
            if s.mode == "active" and (test is None or c is None):
                return JSONResponse({"detail": "active mode needs a test radio and the saved network"}, 409)
            if not scan:
                return JSONResponse({"detail": "no Wi-Fi test radio"}, status_code=409)
            session = None
            try:
                if agent is not None:
                    params = {"mode": s.mode, "scan_ifnames": scan, "test_ifname": test}
                    if c is not None:
                        params["creds"] = c.model_dump()
                    info = await agent.call("survey.start", params, timeout=90)
                else:
                    session = SurveySession(at().net, s.mode, scan, test, c)  # type: ignore[arg-type]
                    info = await session.start()
            except (RpcError, RuntimeError, TimeoutError) as e:
                return JSONResponse({"detail": getattr(e, "message", str(e)) or "timed out"}, status_code=502)
            if not info.get("ok"):
                conn = info.get("connect") or {}
                why = info.get("error") or conn.get("reason") or conn.get("error") or "could not start"
                return JSONResponse({"detail": f"not connected: {why}"}, status_code=502)
            lv = Live(s.id, s.mode, session)
            lv.start_info = {k: info.get(k) for k in ("scan_radios", "gateway") if k in info}
            app.state.survey_live = lv
            at().external_busy = "an AirMapper survey is using the Wi-Fi radios"
            if app.state.survey_watchdog is None:
                app.state.survey_watchdog = asyncio.create_task(watchdog())
            return JSONResponse({"ok": True, **lv.start_info})

    @app.post("/api/v1/survey/{survey_id}/stop")
    async def survey_stop(survey_id: str) -> JSONResponse:
        async with lock:
            lv = live()
            if lv and lv.survey_id == survey_id:
                if lv.walk:
                    await finish_walk(lv, lv.walk["x"], lv.walk["y"])
                await stop_live()
        return JSONResponse({"ok": True})

    @app.post("/api/v1/survey/{survey_id}/end")
    async def survey_end(survey_id: str) -> JSONResponse:
        await survey_stop(survey_id)
        await store().end(_good_id(survey_id))
        await store().enqueue_sync(survey_id, None, force=True)
        return JSONResponse({"ok": True})

    def freqs_for(s: SurveyRow, lv: Live) -> list[int] | None:
        if s.options.get("channels") != "mine" or lv.samples % FULL_SCAN_EVERY == 0:
            return None
        return [int(f) for f in s.options.get("freqs") or []] or None

    async def learn_freqs(s: SurveyRow, data: dict[str, Any]) -> None:
        if s.options.get("channels") != "mine":
            return
        wanted = set(s.options.get("ssids") or [])
        heard = {int(r[2]) for r in (data.get("scan") or {}).get("bss", []) if not wanted or r[1] in wanted}
        known = set(s.options.get("freqs") or [])
        if heard - known:
            s.options["freqs"] = sorted(known | heard)
            await store().set_options(s.id, s.options)

    @app.post("/api/v1/survey/{survey_id}/sample")
    async def survey_sample(survey_id: str, pos: SamplePos) -> JSONResponse:
        s = await store().get(_good_id(survey_id))
        lv = live()
        if s is None or lv is None or lv.survey_id != s.id:
            return JSONResponse({"detail": "survey not started"}, status_code=409)
        if pos.walk is not None and (lv.walk is None or lv.walk["n"] != pos.walk):
            return JSONResponse({"detail": "that walk has ended"}, status_code=409)
        lv.last = time.monotonic()
        net = at().net
        if hasattr(net, "survey_pos"):  # MockNet: the simulated device stands where the cursor is
            net.survey_pos = (pos.x, pos.y)
        freqs = freqs_for(s, lv)
        try:
            if lv.session is not None:
                data = await lv.session.sample(freqs)
            elif agent is not None:
                data = await agent.call("survey.sample", {"freqs": freqs or []}, timeout=60)
            else:  # pragma: no cover - a live survey always has one of the two
                return JSONResponse({"detail": "no test plane"}, status_code=409)
        except RpcError as e:
            return JSONResponse({"detail": f"{e.code}: {e.message}"}, status_code=502)
        except TimeoutError:
            return JSONResponse({"detail": "the scan timed out"}, status_code=504)
        lv.samples += 1
        if lv.walk is not None and pos.walk is not None:
            x, y, kind, walk = lv.walk["x"], lv.walk["y"], "walk", lv.walk["n"]
        else:
            x, y, kind, walk = pos.x, pos.y, "point", None
        seq = await store().add_sample(s.id, x, y, data, kind, walk)
        await learn_freqs(s, data)
        await store().enqueue_sync(s.id, None)
        return JSONResponse({"seq": seq, "summary": summarize(data, s.options), **(await data_for(s))})

    def summarize(data: dict[str, Any], options: dict[str, Any]) -> dict[str, Any]:
        wanted = set(options.get("ssids") or [])
        rows = (data.get("scan") or {}).get("bss", [])
        mine = [r for r in rows if not wanted or r[1] in wanted]
        best = max(mine, key=lambda r: r[4], default=None)
        out: dict[str, Any] = {"heard": len(rows), "mine": len(mine), "ms": data.get("ms")}
        if best:
            out["best"] = {"bssid": best[0], "ssid": best[1], "freq": best[2], "dbm": best[4]}
        if errs := (data.get("scan") or {}).get("errors"):
            out["errors"] = errs
        if data.get("link") is not None:
            out["link"] = data["link"]
            out["ping"] = data.get("ping")
        return out

    async def finish_walk(lv: Live, x: float, y: float) -> int:
        w = lv.walk
        lv.walk = None
        if w is None:
            return 0
        return await store().finish_walk(lv.survey_id, w["n"], (w["x"], w["y"], w["t"]), (x, y, time.time()))

    @app.post("/api/v1/survey/{survey_id}/walk/start")
    async def walk_start(survey_id: str, pos: SamplePos) -> JSONResponse:
        lv = live()
        if lv is None or lv.survey_id != survey_id:
            return JSONResponse({"detail": "survey not started"}, status_code=409)
        if lv.walk is not None:
            return JSONResponse({"detail": "already walking"}, status_code=409)
        n = await store().next_walk(survey_id)
        lv.walk = {"n": n, "x": pos.x, "y": pos.y, "t": time.time()}
        lv.last = time.monotonic()
        return JSONResponse({"walk": n})

    @app.post("/api/v1/survey/{survey_id}/walk/end")
    async def walk_end(survey_id: str, pos: SamplePos) -> JSONResponse:
        lv = live()
        if lv is None or lv.survey_id != survey_id or lv.walk is None:
            return JSONResponse({"detail": "not walking"}, status_code=409)
        placed = await finish_walk(lv, pos.x, pos.y)
        s = await store().get(survey_id)
        assert s is not None
        return JSONResponse({"placed": placed, **(await data_for(s))})

    @app.post("/api/v1/survey/{survey_id}/undo")
    async def survey_undo(survey_id: str) -> JSONResponse:
        s = await store().get(_good_id(survey_id))
        if s is None:
            raise HTTPException(404)
        lv = live()
        if lv and lv.survey_id == s.id and lv.walk is not None:
            return JSONResponse({"detail": "finish the walk first"}, status_code=409)
        removed = await store().undo(s.id)
        s = await store().get(s.id)
        assert s is not None
        return JSONResponse({"removed": removed, **(await data_for(s))})

    @app.post("/api/v1/survey/{survey_id}/options")
    async def survey_options(survey_id: str, request: Request) -> JSONResponse:
        """Viewer settings that belong to the survey: SSID filter and requirement preset."""
        s = await store().get(_good_id(survey_id))
        if s is None:
            raise HTTPException(404)
        body = await request.json()
        if not isinstance(body, dict):
            raise HTTPException(400)
        if "ssids" in body and isinstance(body["ssids"], list):
            s.options["ssids"] = [str(x)[:32] for x in body["ssids"]][:8]
        if body.get("preset") in (*PRESETS, "custom"):
            s.options["preset"] = body["preset"]
        if isinstance(body.get("req"), dict):
            req = body["req"]
            try:
                s.options["req"] = {
                    "min_dbm": max(-95.0, min(-30.0, float(req.get("min_dbm", -70)))),
                    "min_snr": max(0.0, min(60.0, float(req.get("min_snr", 20)))),
                    "min_aps": max(1.0, min(6.0, float(req.get("min_aps", 1)))),
                }
            except (TypeError, ValueError):
                raise HTTPException(400) from None
        await store().set_options(s.id, s.options)
        await store().enqueue_sync(s.id, None)
        return JSONResponse(await data_for(s))
