# SPDX-License-Identifier: GPL-3.0-only
"""FastAPI application: UI shell + JSON API."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__
from ..core import cve_mock
from ..core.audit import AuditLog
from ..core.certs import CertStore
from ..core.clock import clock_synced
from ..core.config import Settings
from ..core.cve import NVD_SECRET, CveLookup
from ..core.db import Database
from ..core.engagement import EngagementStore
from ..core.https import request as https_request
from ..core.ids import utcnow
from ..core.oui import OuiDb
from ..core.outbox import Outbox
from ..core.policy import load_policy
from ..core.repo import Repository
from ..core.rpc import RpcClient
from ..core.secrets import SecretStore
from ..core.survey import SurveyStore
from ..core.sync import CloudSync
from ..core.testplane import TestPlane, watch_hotplug
from ..drivers.registry import HardwareRegistry
from ..modules.autotest import AutoTest, Busy, Profile, load_profiles
from ..modules.registry import all_modules
from ..modules.runner import ModuleRunner, ModuleStep
from ..net.base import TestNet
from .airmapper import install as install_airmapper
from .auth import COOKIE, Auth
from .discovery import install as install_discovery
from .discovery import snmp_credentials
from .icons import icon, wordmark
from .kiosk import blank_after_s, on_ac, read_env
from .sections import BY_SLUG, SECTIONS
from .security import install as install_security
from .security import load_matrix
from .settings import install as install_settings
from .wifi import install as install_wifi
from .wifi import resolve_wifi

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=HERE / "templates")
templates.env.globals.update(icon=icon, wordmark=wordmark)
log = logging.getLogger(__name__)


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# One-shot tests on the Wired screen: (title, hint, steps). Run through AutoTest like any profile.
WIRED_TESTS: dict[str, tuple[str, str, list[ModuleStep]]] = {
    "link": ("Link", "speed, duplex, link-up time", [ModuleStep(module="wired.link")]),
    "switch": (
        "Switch",
        "LLDP/CDP/EDP, up to 65 s",
        [ModuleStep(module="wired.link"), ModuleStep(module="wired.switchinfo", config={"listen_s": 65})],
    ),
    "dhcp": (
        "DHCP",
        "lease, timing, rogue servers",
        [ModuleStep(module="wired.link"), ModuleStep(module="wired.dhcp")],
    ),
    "ipv6": (
        "IPv6",
        "routers, prefixes, DHCPv6",
        [ModuleStep(module="wired.link"), ModuleStep(module="wired.ipv6")],
    ),
    "cable": ("Cable test", "PHY diagnostics, if supported", [ModuleStep(module="wired.cable")]),
    "blink": ("Port blink", "toggle link 10 times to find the port", [ModuleStep(module="wired.blink")]),
}
DOT1X_METHODS = ("peap", "ttls", "md5", "tls")


def _parse_vlans(text: str) -> list[int]:
    vids = [int(t) for t in text.replace(",", " ").split() if t.isdigit()]
    if not vids or len(vids) > 16 or any(not 1 <= v <= 4094 for v in vids):
        raise ValueError("enter 1 to 16 VLAN IDs between 1 and 4094")
    return list(dict.fromkeys(vids))


def _same_origin(request: Request) -> bool:
    """State-changing requests from another origin (a page the kiosk browser was sent to) are refused."""
    origin = request.headers.get("origin")
    if origin is None or origin == "null":
        return origin is None
    return origin.split("://", 1)[-1] == request.headers.get("host")


def create_app(
    settings: Settings,
    registry: HardwareRegistry | None = None,
    plane: TestPlane | None = None,
    test_net: TestNet | None = None,
) -> FastAPI:
    real = settings.hardware.mode == "real"
    if registry is None:
        registry = HardwareRegistry.from_mode(settings.hardware.mode, settings.hardware.roles)
        if real:
            registry.agent = RpcClient(settings.agent_socket)
    reg = registry
    plane_lock = asyncio.Lock()

    async def refresh_and_place() -> None:
        """Detect, move test-role devices into/out of the test netns, re-detect if anything moved."""
        async with plane_lock:
            inv = await reg.refresh()
            if app.state.plane is None or not settings.test_plane.auto_assign:
                return
            outcomes = await app.state.plane.reconcile(inv)
            if any(o.ok for o in outcomes):
                await asyncio.sleep(1.0)  # let the kernel finish re-registering moved links
                await reg.refresh()
            if app.state.plane.last_error:
                reg.inventory.warnings.append(f"test plane: {app.state.plane.last_error}")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db = await Database(settings.db_path).open()
        app.state.db = db
        app.state.outbox = Outbox(db)
        app.state.repo = repo = Repository(db, settings.artifacts_dir)
        app.state.engagements = engagements = EngagementStore(db, AuditLog(db))
        app.state.surveys = SurveyStore(db, settings.data_dir / "floorplans")
        secrets = app.state.secrets

        def cve_lookup() -> CveLookup | None:
            """NVD/KEV over the management network; canned data in mock mode (never hits NIST)."""
            cfg = secrets.get(NVD_SECRET) or {}
            if cfg.get("enabled", "1") != "1":
                return None
            fetch = https_request if real else cve_mock.fetch
            return CveLookup(db, settings.data_dir, cfg.get("api_key") or None, fetch=fetch)

        def resolve_step(step: ModuleStep) -> ModuleStep:
            """Steps get locally stored credentials / cert paths filled in (never synced)."""
            if step.module == "wired.dot1x" and not step.config.get("password"):
                cred = secrets.get("dot1x") or {}
                cfg = {**cred, **{k: v for k, v in step.config.items() if v not in (None, "")}}
                step = step.model_copy(update={"config": cfg})
            if step.module == "discovery.snmp":
                # always from the local store: profiles (local or cloud) never carry SNMP secrets
                step = step.model_copy(
                    update={"config": {**step.config, "credentials": snmp_credentials(secrets)}}
                )
            if step.module == "security.segmentation":
                cfg = dict(step.config)
                if not cfg.get("sources") and not cfg.get("probes"):  # the matrix from the Security screen
                    cfg.update(load_matrix(settings.data_dir / "segmentation.json").model_dump(mode="json"))
                if any(s.get("kind") == "wifi" for s in cfg.get("sources") or []):
                    saved = resolve_wifi(ModuleStep(module="wifi.connect"), secrets, app.state.certs).config
                    cfg["wifi"] = saved if saved.get("ssid") else None
                return step.model_copy(update={"config": cfg})
            return resolve_wifi(step, secrets, app.state.certs)

        modules = all_modules()
        net = test_net
        if net is None and not real:
            from ..net.mock import MockNet

            net = MockNet(delay=0.4)  # a little latency so the live view is watchable
        app.state.autotest = AutoTest(
            ModuleRunner(modules, repo, AuditLog(db)),
            reg,
            repo,
            net=net,
            agent=RpcClient(settings.agent_socket, timeout=300) if real else None,
            test_netns=settings.test_netns,
            clock_synced=clock_synced,
            resolve=resolve_step,
            guard_factory=engagements.guard,
            oui=OuiDb(settings.oui_path),
            cve=cve_lookup,
            policy=lambda: asyncio.to_thread(load_policy, settings.policy_dirs()),
        )
        if app.state.plane is None and real:
            app.state.plane = TestPlane(RpcClient(settings.helper_socket), settings.test_netns, AuditLog(db))
        app.state.sync = cloud = CloudSync(
            app.state.outbox,
            secrets,
            AuditLog(db),
            settings.cloud_profiles_dir,
            settings.sync.server_url,
            allowed=settings.sync.enabled,
            known_modules=lambda: set(modules),
            platform_name=lambda: registry.inventory.platform.name,
            policies_dir=settings.cloud_policies_dir,
            surveys=app.state.surveys,
        )
        sync_task = asyncio.create_task(cloud.run())
        await refresh_and_place()
        watcher = None
        if real and settings.test_plane.hotplug_poll_s > 0:
            watcher = asyncio.create_task(
                watch_hotplug(refresh_and_place, settings.test_plane.hotplug_poll_s)
            )
        try:
            yield
        finally:
            await app.state.autotest.cancel()
            if app.state.survey_live is not None:
                with contextlib.suppress(Exception):
                    await app.state.survey_stop()
            if app.state.survey_watchdog is not None:
                app.state.survey_watchdog.cancel()
            sync_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await sync_task
            if watcher:
                watcher.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await watcher
            await db.close()

    app = FastAPI(title="netcaliper", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.settings = settings
    app.state.registry = registry
    app.state.plane = plane
    app.state.secrets = SecretStore(settings.data_dir / "secrets.json")
    app.state.certs = CertStore(settings.data_dir / "certs")

    app.state.auth = auth = Auth(app.state.secrets)

    @app.middleware("http")
    async def access(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        # Loopback (the kiosk) needs no login. Anything else: TLS listener + a valid session.
        if not _is_loopback(request.client.host if request.client else None):
            if request.url.scheme != "https":
                return JSONResponse({"detail": "remote access is HTTPS-only"}, status_code=403)
            path = request.url.path
            if path.startswith("/settings/remote/"):
                return JSONResponse({"detail": "only at the device itself"}, status_code=403)
            if (
                path != "/login"
                and not path.startswith("/static/")
                and not auth.valid(request.cookies.get(COOKIE))
            ):
                if request.headers.get("hx-request"):
                    return Response(status_code=401, headers={"HX-Redirect": "/login"})
                if request.method == "GET" and "text/html" in request.headers.get("accept", ""):
                    return RedirectResponse("/login", status_code=303)
                return JSONResponse({"detail": "login required"}, status_code=401)
        if request.method not in ("GET", "HEAD", "OPTIONS") and not _same_origin(request):
            return JSONResponse({"detail": "cross-origin request refused"}, status_code=403)
        resp = await call_next(request)
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        return resp

    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    def ctx(request: Request, **extra: Any) -> dict[str, Any]:
        inv = registry.inventory
        return {
            "request": request,
            "version": __version__,
            "inv": inv,
            "mock": registry.is_mock,
            "sections": SECTIONS,
            "blank_after": blank_after_s(read_env(settings.kiosk_env), on_ac()),
            **extra,
        }

    def ready(needs: tuple[Any, ...]) -> bool:
        return all(registry.inventory.by_capability(c) for c in needs)

    @app.get("/", response_class=HTMLResponse)
    async def home(request: Request) -> HTMLResponse:
        tiles = [{"s": s, "ready": ready(s.needs)} for s in SECTIONS]
        return templates.TemplateResponse(request, "home.html", ctx(request, tiles=tiles))

    def profiles() -> dict[str, Any]:
        return load_profiles(settings.config_dir / "profiles", settings.cloud_profiles_dir)

    def wired_iface() -> Any:
        devs = registry.inventory.by_role("test-wired")
        return devs[0] if devs else None

    def wifi_iface() -> Any:
        devs = registry.inventory.by_role("test-wifi")
        return devs[0] if devs else None

    def start_partial(request: Request, profile: Profile) -> HTMLResponse:
        at: AutoTest = app.state.autotest
        try:
            run = at.start(profile)
        except Busy:
            if at.external_busy:
                return notice(request, f"Not started: {at.external_busy}.")
            run = at.current
        return templates.TemplateResponse(request, "partials/run.html", ctx(request, run=run))

    def notice(request: Request, text: str, cls: str = "warn") -> HTMLResponse:
        return templates.TemplateResponse(request, "partials/notice.html", ctx(request, text=text, cls=cls))

    @app.get("/s/autotest", response_class=HTMLResponse)
    async def autotest_page(request: Request) -> HTMLResponse:
        at: AutoTest = app.state.autotest
        return templates.TemplateResponse(
            request,
            "sections/autotest.html",
            ctx(
                request,
                section=BY_SLUG["autotest"],
                profiles=list(profiles().values()),
                run=at.current,
                iface=wired_iface(),
                wifi=wifi_iface(),
            ),
        )

    @app.post("/autotest/start/{profile_id}", response_class=HTMLResponse)
    async def autotest_start(request: Request, profile_id: str) -> HTMLResponse:
        p = profiles().get(profile_id)
        if p is None:
            raise HTTPException(404, "unknown profile")
        return start_partial(request, p)

    @app.post("/autotest/cancel")
    async def autotest_cancel() -> dict[str, Any]:
        await app.state.autotest.cancel()
        return {"ok": True}

    @app.get("/partials/run/{run_id}", response_class=HTMLResponse)
    async def run_partial(request: Request, run_id: str) -> HTMLResponse:
        run = app.state.autotest.history.get(run_id)
        if run is None:
            raise HTTPException(404)
        return templates.TemplateResponse(request, "partials/run.html", ctx(request, run=run))

    @app.get("/s/wired", response_class=HTMLResponse)
    async def wired_page(request: Request) -> HTMLResponse:
        at: AutoTest = app.state.autotest
        run = at.current if at.current and at.current.profile_id.startswith("wired.") else None
        cred = app.state.secrets.get("dot1x") or {}
        return templates.TemplateResponse(
            request,
            "sections/wired.html",
            ctx(
                request,
                section=BY_SLUG["wired"],
                tests=WIRED_TESTS,
                run=run,
                iface=wired_iface(),
                dot1x={
                    "method": cred.get("method", "peap"),
                    "identity": cred.get("identity", ""),
                    "has_password": bool(cred.get("password")),
                    "client_cert": cred.get("client_cert", ""),
                },
                methods=DOT1X_METHODS,
                certs=app.state.certs.list(),
            ),
        )

    @app.post("/wired/run/{key}", response_class=HTMLResponse)
    async def wired_run(request: Request, key: str) -> HTMLResponse:
        if key not in WIRED_TESTS:
            raise HTTPException(404)
        title, _, steps = WIRED_TESTS[key]
        return start_partial(
            request, Profile(id=f"wired.{key}", name=title, steps=[s.model_copy(deep=True) for s in steps])
        )

    @app.post("/wired/vlan", response_class=HTMLResponse)
    async def wired_vlan(request: Request, vlans: str = Form("")) -> HTMLResponse:
        try:
            vids = _parse_vlans(vlans)
        except ValueError as e:
            return notice(request, str(e))
        steps = [ModuleStep(module="wired.link"), ModuleStep(module="wired.vlan", config={"vlans": vids})]
        return start_partial(
            request, Profile(id="wired.vlan", name=f"VLANs {', '.join(map(str, vids))}", steps=steps)
        )

    @app.post("/wired/dot1x", response_class=HTMLResponse)
    async def wired_dot1x(request: Request) -> HTMLResponse:
        if not (app.state.secrets.get("dot1x") or {}).get("identity"):
            return notice(request, "Save 802.1X credentials first.")
        steps = [ModuleStep(module="wired.link"), ModuleStep(module="wired.dot1x")]
        return start_partial(request, Profile(id="wired.dot1x", name="802.1X", steps=steps))

    @app.post("/wired/dot1x/credentials", response_class=HTMLResponse)
    async def wired_dot1x_save(
        request: Request,
        method: str = Form("peap"),
        identity: str = Form(""),
        password: str = Form(""),
        client_cert: str = Form(""),
    ) -> HTMLResponse:
        if method not in DOT1X_METHODS:
            return notice(request, "unsupported EAP method")
        listed = app.state.certs.list()
        if method == "tls" and not {"cert", "key"} <= set(listed.get(client_cert, [])):
            return notice(request, "EAP-TLS: pick a client certificate (import it on the Wi-Fi screen).")
        identity = identity.strip()
        bad = any(c in v for v in (identity, password) for c in '"\\\n\r')
        if not identity or len(identity) > 128 or len(password) > 256 or bad:
            return notice(request, "Identity required; no quotes, backslashes or line breaks.")
        old = app.state.secrets.get("dot1x") or {}
        cred = {"method": method, "identity": identity, "password": password or old.get("password", "")}
        if method == "tls":
            cred |= {"client_cert": client_cert, "private_key": client_cert}
        app.state.secrets.put("dot1x", cred)
        return notice(
            request, f"Saved {method.upper()} credentials for {identity} (stored on this device only).", "ok"
        )

    @app.post("/wired/dot1x/clear", response_class=HTMLResponse)
    async def wired_dot1x_clear(request: Request) -> HTMLResponse:
        app.state.secrets.delete("dot1x")
        return notice(request, "802.1X credentials removed.", "ok")

    @app.get("/s/results", response_class=HTMLResponse)
    async def results_page(request: Request) -> HTMLResponse:
        runs = await app.state.repo.recent_runs(50)
        return templates.TemplateResponse(
            request, "sections/results.html", ctx(request, section=BY_SLUG["results"], runs=runs)
        )

    @app.get("/results/{run_id}", response_class=HTMLResponse)
    async def result_page(request: Request, run_id: str) -> HTMLResponse:
        repo: Repository = app.state.repo
        run = await repo.get_run(run_id)
        if run is None:
            raise HTTPException(404)
        titles = {k: v.title for k, v in all_modules().items()}
        return templates.TemplateResponse(
            request,
            "result.html",
            ctx(
                request,
                run=run,
                results=await repo.results(run_id),
                findings=await repo.findings(run_id),
                titles=titles,
            ),
        )

    install_wifi(
        app,
        templates,
        ctx,
        start_partial,
        notice,
        RpcClient(settings.agent_socket, timeout=30) if real else None,
    )
    install_settings(app, templates, ctx, notice, profiles)
    install_discovery(app, templates, ctx, start_partial, notice)
    install_security(app, templates, ctx, start_partial, notice)
    helper_rpc = RpcClient(settings.helper_socket, timeout=60) if real else None
    install_airmapper(
        app,
        templates,
        ctx,
        notice,
        RpcClient(settings.agent_socket, timeout=90) if real else None,
        helper_rpc.call if helper_rpc else None,
    )

    # JSON API
    @app.get("/api/v1/profiles")
    async def api_profiles() -> list[dict[str, Any]]:
        return [p.model_dump() for p in profiles().values()]

    @app.post("/api/v1/autotest/{profile_id}")
    async def api_autotest(profile_id: str) -> JSONResponse:
        p = profiles().get(profile_id)
        if p is None:
            raise HTTPException(404, "unknown profile")
        try:
            run = app.state.autotest.start(p)
        except Busy as e:
            raise HTTPException(409, str(e)) from e
        return JSONResponse(run.model_dump(mode="json"), status_code=202)

    @app.get("/api/v1/runs")
    async def api_runs(limit: int = 50) -> list[dict[str, Any]]:
        return [r.model_dump(mode="json") for r in await app.state.repo.recent_runs(min(max(limit, 1), 500))]

    @app.get("/api/v1/runs/{run_id}")
    async def api_run(run_id: str) -> dict[str, Any]:
        live = app.state.autotest.history.get(run_id)
        repo: Repository = app.state.repo
        run = await repo.get_run(run_id)
        if run is None and live is None:
            raise HTTPException(404)
        return {
            "run": run.model_dump(mode="json") if run else None,
            "live": live.model_dump(mode="json") if live else None,
            "results": [r.model_dump(mode="json") for r in await repo.results(run_id)],
            "findings": [f.model_dump(mode="json") for f in await repo.findings(run_id)],
        }

    @app.get("/s/{slug}", response_class=HTMLResponse)
    async def section(request: Request, slug: str) -> HTMLResponse:
        s = BY_SLUG.get(slug)
        if s is None:
            raise HTTPException(404)
        devices = [d for d in registry.inventory.devices if any(d.has(c, True) for c in s.needs)]
        return templates.TemplateResponse(
            request,
            f"sections/{slug}.html"
            if (HERE / "templates/sections" / f"{slug}.html").exists()
            else "sections/placeholder.html",
            ctx(request, section=s, devices=devices),
        )

    @app.get("/partials/status", response_class=HTMLResponse)
    async def status(request: Request) -> HTMLResponse:
        pending = await app.state.outbox.pending_count()
        mgmt = registry.inventory.by_role("mgmt")
        return templates.TemplateResponse(
            request,
            "partials/status.html",
            ctx(
                request,
                pending=pending,
                mgmt=mgmt[0] if mgmt else None,
                now=utcnow(),
                sync=app.state.sync.status(),
            ),
        )

    @app.get("/partials/hardware", response_class=HTMLResponse)
    async def hardware_partial(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "partials/hardware.html", ctx(request))

    @app.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        return {"ok": True, "version": __version__, "hardware_source": registry.inventory.source}

    @app.get("/api/v1/hardware")
    async def hardware() -> dict[str, Any]:
        return registry.inventory.model_dump(mode="json")

    @app.post("/api/v1/hardware/refresh")
    async def hardware_refresh() -> dict[str, Any]:
        await refresh_and_place()
        return registry.inventory.model_dump(mode="json")

    return app
