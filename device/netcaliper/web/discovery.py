# SPDX-License-Identifier: GPL-3.0-only
"""Discovery screen (hosts, problems, topology, host detail) and the Settings pieces it depends on:
the engagement (scope for ACTIVE modules) and SNMP credentials (local secret store, write-only)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
from collections import Counter
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from ..core.engagement import Engagement, EngagementStore
from ..core.ids import utcnow
from ..core.oui import OuiDb
from ..core.repo import Repository
from ..core.secrets import SecretStore
from ..modules.autotest import AutoTest, Profile, RunState, load_profiles
from ..modules.discovery import SnmpConfig
from ..modules.inventory import CATEGORIES
from ..net.snmp import Credentials
from .sections import BY_SLUG
from .topology import render as render_topology

SECRET = "snmp"  # noqa: S105 - name of the secret-store entry
ACTIVE_CHOICES = ("discovery.snmp", "security.nmap", "security.segmentation")
MAX_CREDS = 8


def snmp_credentials(secrets: SecretStore) -> list[dict[str, Any]]:
    """Stored credentials as config dicts (core → agent only; never in results or logs)."""
    raw = (secrets.get(SECRET) or {}).get("creds", "[]")
    out = []
    for c in json.loads(raw):
        try:
            out.append(Credentials.model_validate(c).model_dump())
        except ValidationError:
            continue
    return out


def snmp_labels(secrets: SecretStore) -> list[dict[str, str]]:
    """What the UI may show: label, version, user, security level — never a secret."""
    return [
        {
            "label": c["label"],
            "version": c["version"],
            "user": c.get("user", ""),
            "level": ("authPriv" if c.get("priv") else "authNoPriv" if c.get("auth") else "noAuth")
            if c["version"] == "3"
            else "community",
        }
        for c in snmp_credentials(secrets)
    ]


def actor(request: Request) -> str:
    host = request.client.host if request.client else ""
    return "kiosk" if host in ("127.0.0.1", "::1") else "remote"


def install(
    app: FastAPI,
    templates: Jinja2Templates,
    ctx: Callable[..., dict[str, Any]],
    start_partial: Callable[[Request, Profile], HTMLResponse],
    notice: Callable[..., HTMLResponse],
) -> None:
    secrets: SecretStore = app.state.secrets
    settings = app.state.settings

    def store() -> EngagementStore:
        s: EngagementStore = app.state.engagements
        return s

    def profile() -> Profile | None:
        return load_profiles(settings.config_dir / "profiles", settings.cloud_profiles_dir).get("discovery")

    async def last_run_id() -> str | None:
        repo: Repository = app.state.repo
        for r in await repo.recent_runs(50):
            if r.profile_id.startswith("discovery"):
                return r.id
        return None

    async def view_data(run_id: str) -> dict[str, Any] | None:
        repo: Repository = app.state.repo
        results = await repo.results(run_id)
        inv = next((r for r in results if r.module_id == "discovery.inventory"), None)
        if inv is None or not inv.details.get("hosts"):
            return None
        snmp = next((r for r in results if r.module_id == "discovery.snmp"), None)
        hosts_r = next((r for r in results if r.module_id == "discovery.hosts"), None)
        return {
            "run_id": run_id,
            "hosts": inv.details.get("hosts", []),
            "problems": inv.details.get("problems", []),
            "topology": inv.details.get("topology", {}),
            "snmp": snmp.details.get("devices", []) if snmp else [],
            "snmp_status": (snmp.status, snmp.message) if snmp else None,
            "subnet": hosts_r.details.get("subnet", "") if hosts_r else "",
            "at": inv.finished_at,
        }

    async def page_ctx(request: Request, **extra: Any) -> dict[str, Any]:
        at: AutoTest = app.state.autotest
        run: RunState | None = (
            at.current if at.current and at.current.profile_id.startswith("discovery") else None
        )
        devs = app.state.registry.inventory.by_role("test-wired")
        oui: OuiDb = OuiDb(settings.oui_path)
        return ctx(
            request,
            section=BY_SLUG["discovery"],
            run=run,
            last_id=None if run else await last_run_id(),
            iface=devs[0] if devs else None,
            engagement=await store().active(),
            creds=snmp_labels(secrets),
            oui_count=await asyncio.to_thread(oui.count),
            **extra,
        )

    @app.get("/s/discovery", response_class=HTMLResponse)
    async def discovery_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "sections/discovery.html", await page_ctx(request))

    @app.post("/discovery/run", response_class=HTMLResponse)
    async def discovery_run(request: Request, snmp_targets: str = Form("")) -> HTMLResponse:
        p = profile()
        if p is None:
            raise HTTPException(404, "no discovery profile")
        p = p.model_copy(deep=True)
        if snmp_targets.strip():
            targets = [t for t in snmp_targets.replace(",", " ").split() if t]
            try:
                SnmpConfig(targets=targets)
            except ValidationError as e:
                return notice(request, "SNMP targets: " + e.errors()[0]["msg"])
            for step in p.steps:
                if step.module == "discovery.snmp":
                    step.config = {**step.config, "targets": targets}
        return start_partial(request, p)

    @app.get("/partials/discovery/view/{run_id}", response_class=HTMLResponse)
    async def discovery_view(request: Request, run_id: str, cat: str = "") -> HTMLResponse:
        data = await view_data(run_id)
        if data is None:
            return HTMLResponse('<p class="dim small">No inventory in this run.</p>')
        counts = Counter(h["category"] for h in data["hosts"])
        hosts = [h for h in data["hosts"] if not cat or h["category"] == cat]
        return templates.TemplateResponse(
            request,
            "partials/discovery_view.html",
            ctx(
                request,
                d=data,
                hosts=hosts,
                counts=[(c, counts[c]) for c in CATEGORIES if counts[c]],
                cat=cat,
                topo=render_topology(data["topology"]),
            ),
        )

    @app.get("/partials/discovery/host/{run_id}/{ip}", response_class=HTMLResponse)
    async def discovery_host(request: Request, run_id: str, ip: str) -> HTMLResponse:
        try:
            ipaddress.ip_address(ip)
        except ValueError as e:
            raise HTTPException(400) from e
        data = await view_data(run_id)
        host = next((h for h in (data or {}).get("hosts", []) if h["ip"] == ip), None)
        if data is None or host is None:
            raise HTTPException(404)
        dev = next((d for d in data["snmp"] if d.get("target") == ip), None)
        probs = [
            p
            for p in data["problems"]
            if ip in p["subject"] or (dev and dev.get("sys_name") and dev["sys_name"] in p["subject"])
        ]
        return templates.TemplateResponse(
            request, "partials/discovery_host.html", ctx(request, h=host, dev=dev, probs=probs)
        )

    # ------------------------------------------------------------ settings: engagement

    @app.post("/settings/engagement", response_class=HTMLResponse)
    async def engagement_create(
        request: Request,
        name: str = Form(""),
        authorized_by: str = Form(""),
        cidrs: str = Form(""),
        excluded: str = Form(""),
        hours: float = Form(8.0),
        snmp_only: str = Form(""),
        modules: str = Form(""),
        confirm: str = Form(""),
    ) -> HTMLResponse:
        if confirm != "yes":
            return notice(request, "Confirm that you are authorized to test these networks.")
        if not 0.25 <= hours <= 720:
            return notice(request, "Duration: 15 minutes to 30 days.")
        now = utcnow()
        try:
            e = Engagement(
                name=name.strip()[:80],
                authorized_by=authorized_by.strip()[:80],
                authorized_cidrs=[c for c in cidrs.replace(",", " ").split() if c],
                excluded_cidrs=[c for c in excluded.replace(",", " ").split() if c],
                allowed_modules=["discovery.snmp"]
                if snmp_only
                else [modules]
                if modules in ACTIVE_CHOICES
                else None,
                starts_at=now,
                expires_at=now + timedelta(hours=hours),
                created_via=actor(request),
            )
            await store().create(e, f"web.{actor(request)}")
        except ValidationError as err:
            return notice(request, "Networks: " + str(err.errors()[0]["msg"]))
        except ValueError as err:
            return notice(request, str(err))
        return notice(request, f"Engagement “{e.name}” active until {e.expires_at:%Y-%m-%d %H:%M} UTC.", "ok")

    @app.post("/settings/engagement/end", response_class=HTMLResponse)
    async def engagement_end(request: Request) -> HTMLResponse:
        e = await store().end(f"web.{actor(request)}")
        return notice(request, f"Engagement “{e.name}” ended." if e else "No active engagement.", "ok")

    # ------------------------------------------------------------ settings: SNMP credentials

    @app.post("/settings/snmp", response_class=HTMLResponse)
    async def snmp_add(
        request: Request,
        label: str = Form(""),
        version: str = Form("2c"),
        community: str = Form(""),
        user: str = Form(""),
        auth: str = Form(""),
        auth_password: str = Form(""),
        priv: str = Form(""),
        priv_password: str = Form(""),
    ) -> HTMLResponse:
        current = snmp_credentials(secrets)
        label = label.strip()[:32] or f"{version}-{len(current) + 1}"
        if any(c["label"] == label for c in current):
            return notice(request, f"A credential named {label} exists; delete it first.")
        if len(current) >= MAX_CREDS:
            return notice(request, f"At most {MAX_CREDS} SNMP credentials.")
        try:
            cred = Credentials(
                version=version,  # type: ignore[arg-type]
                community=community,
                user=user.strip(),
                auth=auth or None,  # type: ignore[arg-type]
                auth_password=auth_password,
                priv=priv or None,  # type: ignore[arg-type]
                priv_password=priv_password,
                label=label,
            )
        except ValidationError as e:
            return notice(request, "SNMP: " + str(e.errors()[0]["msg"]).removeprefix("Value error, "))
        if cred.priv == "des":
            return notice(request, "DES privacy isn't supported; use AES.")
        secrets.put(SECRET, {"creds": json.dumps([*current, cred.model_dump()])})
        return notice(request, f"SNMP credential {label} saved (tried in order).", "ok")

    @app.post("/settings/snmp/{label}/delete", response_class=HTMLResponse)
    async def snmp_delete(request: Request, label: str) -> HTMLResponse:
        current = snmp_credentials(secrets)
        keep = [c for c in current if c["label"] != label]
        if len(keep) == len(current):
            return notice(request, "No such credential.")
        if keep:
            secrets.put(SECRET, {"creds": json.dumps(keep)})
        else:
            secrets.delete(SECRET)
        return notice(request, f"SNMP credential {label} deleted.", "ok")
