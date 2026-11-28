# SPDX-License-Identifier: GPL-3.0-only
"""Security screen: engagement, scans (nmap → CVEs → policy → rogues), Wi-Fi posture, segmentation
matrix, baseline ("Trust current"), audit log, inventory export, and the Settings → Security bits.

Scans are ACTIVE: before starting one, the targets are checked against the engagement and, if they
aren't covered, the engagement form comes back pre-filled instead (the confirmation screen). The
runner still enforces the guard; this is only the friendlier front door.
"""

from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import json
from collections import Counter, defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from ..core.audit import AuditLog
from ..core.cve import NVD_SECRET, CveLookup
from ..core.engagement import EngagementStore
from ..core.https import request as https_request
from ..core.policy import Known, KnownSsid, load_policy
from ..core.records import TestResult
from ..core.repo import Repository
from ..core.secrets import SecretStore
from ..modules.autotest import AutoTest, Profile, RunState, load_profiles
from ..modules.policy import MIN_RANK, SEC_RANK, sec_class, seen_switches
from ..modules.security import NmapConfig
from ..modules.segmentation import SegMatrix, SegProbe, SegSource
from .sections import BY_SLUG

TABS = (
    ("overview", "Overview"),
    ("scan", "Scan"),
    ("policy", "Policy"),
    ("rogues", "Rogues"),
    ("posture", "Wi-Fi posture"),
    ("segmentation", "Segmentation"),
    ("audit", "Audit"),
)
SECURITY_PROFILES = ("security", "wifi-security", "segmentation")
EXPORT_COLS = (
    "ip",
    "mac",
    "name",
    "vendor",
    "category",
    "os",
    "switch",
    "port",
    "open_ports",
    "services",
    "cves",
    "max_cvss",
    "kev",
    "findings",
)


def csv_cell(v: Any) -> str:
    """Spreadsheet-safe: a cell starting with = + - @ (or tab/CR) would be a formula."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def load_matrix(path: Path) -> SegMatrix:
    try:
        return SegMatrix.model_validate_json(path.read_text())
    except (OSError, ValidationError):
        return SegMatrix()


def save_matrix(path: Path, m: SegMatrix) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(m.model_dump_json(indent=1))
    tmp.replace(path)


def by_module(results: list[TestResult]) -> dict[str, TestResult]:
    return {r.module_id: r for r in results}


def inventory_rows(results: dict[str, TestResult], findings: list[Any]) -> list[dict[str, Any]]:
    """One row per host: discovery inventory + nmap services + CVE counts + policy subjects."""
    rows: dict[str, dict[str, Any]] = {}
    inv = results.get("discovery.inventory")
    for h in inv.details.get("hosts", []) if inv else []:
        rows[h["ip"]] = {
            "ip": h["ip"],
            "mac": h.get("mac", ""),
            "name": h.get("name", ""),
            "vendor": h.get("vendor", ""),
            "category": h.get("category", ""),
            "switch": h.get("switch", ""),
            "port": h.get("port", ""),
        }
    nm = results.get("security.nmap")
    if nm:
        for h in nm.details.get("hosts", []):
            r = rows.setdefault(h["ip"], {"ip": h["ip"], "mac": h.get("mac", ""), "name": h.get("name", "")})
            r["os"] = h.get("os", "")
            r.setdefault("vendor", h.get("vendor", ""))
        ports: dict[str, list[str]] = defaultdict(list)
        svcs: dict[str, set[str]] = defaultdict(set)
        for s in nm.details.get("services", []):
            ports[s["ip"]].append(f"{s['port']}/{s['proto']}")
            if s.get("service"):
                svcs[s["ip"]].add(s["service"])
        for ip, ps in ports.items():
            rows.setdefault(ip, {"ip": ip})["open_ports"] = " ".join(ps)
            rows[ip]["services"] = " ".join(sorted(svcs[ip]))
    vu = results.get("security.vuln")
    if vu:
        per: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for c in vu.details.get("cves", []):
            for w in str(c.get("where", "")).split(", "):
                if w:
                    per[w.rsplit(":", 1)[0]].append(c)
        for ip, cs in per.items():
            r = rows.setdefault(ip, {"ip": ip})
            r["cves"] = len({c["cve"] for c in cs})
            r["max_cvss"] = max((c.get("cvss") or 0 for c in cs), default=0)
            r["kev"] = sum(1 for c in cs if c.get("kev"))
    hits: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        for subj in f.evidence.get("suspects", []):
            ip = str(subj).split(":", 1)[0].split(" ", 1)[0]
            if ip in rows:
                hits[ip].add(f.rule_id)
    for ip, rules in hits.items():
        rows[ip]["findings"] = " ".join(sorted(rules))
    return sorted(rows.values(), key=lambda r: _ip_key(r["ip"]))


def _ip_key(ip: str) -> tuple[int, int]:
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


def trust_current(results: dict[str, TestResult], ssids: list[str], scan: list[dict[str, Any]]) -> Known:
    """A baseline from what the most recent runs saw (SSIDs only the ones the user ticked)."""
    known = Known()
    for ssid in ssids:
        bss = [b for b in scan if b.get("ssid") == ssid]
        if not bss:
            continue
        weakest = min(SEC_RANK[sec_class(b)] for b in bss)
        floor = next(k for k, v in sorted(MIN_RANK.items(), key=lambda kv: -kv[1]) if v <= weakest)
        known.ssids[ssid] = KnownSsid(
            bssids=sorted({str(b["bssid"]).lower() for b in bss}), min_security=floor
        )  # type: ignore[arg-type]
    dhcp = results.get("wired.dhcp")
    if dhcp and dhcp.details.get("server_id"):
        known.dhcp_servers = [str(dhcp.details["server_id"])]  # the server that gave us the lease
    v6 = results.get("wired.ipv6")
    if v6:
        known.ipv6_routers = sorted(
            {str(r["router"]) for r in v6.details.get("routers", []) if r.get("lifetime_s", 0) > 0}
        )
    neighbors: list[dict[str, Any]] = []
    for m in ("discovery.hosts", "wired.switchinfo"):
        r = results.get(m)
        neighbors += r.details.get("neighbors") or [] if r else []
    snmp = results.get("discovery.snmp")
    names = set(seen_switches(neighbors, snmp.details.get("devices") or [] if snmp else []))
    inv = results.get("discovery.inventory")
    for node in (inv.details.get("topology") or {}).get("nodes", []) if inv else []:
        if node.get("kind") not in ("us",) and node.get("name"):
            names.add(str(node["name"]))
    known.switches = sorted(names)
    return known


def install(
    app: FastAPI,
    templates: Jinja2Templates,
    ctx: Callable[..., dict[str, Any]],
    start_partial: Callable[[Request, Profile], HTMLResponse],
    notice: Callable[..., HTMLResponse],
) -> None:
    settings = app.state.settings
    secrets: SecretStore = app.state.secrets
    seg_path: Path = settings.data_dir / "segmentation.json"
    baseline_path: Path = settings.local_policies_dir / "baseline.yaml"

    def repo() -> Repository:
        r: Repository = app.state.repo
        return r

    def store() -> EngagementStore:
        s: EngagementStore = app.state.engagements
        return s

    def profile(pid: str) -> Profile | None:
        return load_profiles(settings.config_dir / "profiles", settings.cloud_profiles_dir).get(pid)

    async def latest(
        prefixes: tuple[str, ...], module: str | None = None
    ) -> tuple[str | None, dict[str, TestResult]]:
        """The newest finished run whose profile starts with one of `prefixes` (and has `module`)."""
        for r in await repo().recent_runs(100):
            if r.status == "running" or not (r.profile_id or "").startswith(prefixes):
                continue
            res = by_module(await repo().results(r.id))
            if module is None or module in res:
                return r.id, res
        return None, {}

    async def latest_module(module: str) -> TestResult | None:
        for r in await repo().recent_runs(100):
            for res in await repo().results(r.id):
                if res.module_id == module:
                    return res
        return None

    def subnet() -> str:
        at: AutoTest = app.state.autotest
        last = at.current or (list(at.history.values())[-1] if at.history else None)
        return last.subnet if last and last.subnet else ""

    def nvd_cfg() -> dict[str, str]:
        return secrets.get(NVD_SECRET) or {}

    async def pane_ctx(request: Request, tab: str) -> dict[str, Any]:
        at: AutoTest = app.state.autotest
        run: RunState | None = (
            at.current if at.current and at.current.profile_id in SECURITY_PROFILES else None
        )
        eng = await store().active()
        data: dict[str, Any] = {"tab": tab, "engagement": eng, "run": run, "suggest_cidr": subnet()}
        if tab == "overview":
            rid, res = await latest(SECURITY_PROFILES)
            data["last_id"], data["last"] = rid, list(res.values())
            data["findings"] = await repo().findings(rid) if rid else []
            data["engagements"] = await store().recent(5)
        elif tab == "scan":
            rid, _ = await latest(("security",), "security.nmap")
            data["last_id"] = rid
        elif tab == "policy":
            pol = await _policy()
            data["policy"] = pol
            data["rule_counts"] = Counter(r.source for r in pol.rules)
            sync = getattr(app.state, "sync", None)
            data["cloud_skipped"] = [f"cloud/{x}" for x in (sync.policies_skipped if sync else [])]
            res = await latest_module("security.policy")
            data["violations"] = res.details.get("violations", []) if res else []
        elif tab == "rogues":
            pol = await _policy()
            data["known"] = pol.known
            data["baseline_exists"] = await asyncio.to_thread(baseline_path.exists)
            res = await latest_module("security.rogue")
            data["rogue"] = res
            scan = await latest_module("wifi.scan")
            heard = Counter(
                b.get("ssid") for b in (scan.details.get("bss", []) if scan else []) if b.get("ssid")
            )
            data["heard"] = sorted(heard.items(), key=lambda kv: (-kv[1], kv[0]))[:40]
            data["preselect"] = (
                set(pol.known.ssids)
                | set(eng.authorized_ssids if eng else [])
                | {(secrets.get("wifi") or {}).get("ssid", "")}
            )
        elif tab == "posture":
            res = await latest_module("security.wifiposture")
            data["posture"] = res
        elif tab == "segmentation":
            data["matrix"] = await asyncio.to_thread(load_matrix, seg_path)
            res = await latest_module("security.segmentation")
            data["seg"] = res
            data["grid"] = _grid(res) if res else None
        elif tab == "audit":
            audit = AuditLog(app.state.db)
            before = request.query_params.get("before")
            action = request.query_params.get("action", "")[:40]
            data["entries"] = await audit.page(
                int(before) if before and before.isdigit() else None, 50, action
            )
            data["action"] = action
            data["chain"] = await audit.verify()
        return ctx(request, section=BY_SLUG["security"], tabs=TABS, **data)

    async def _policy() -> Any:
        return await asyncio.to_thread(load_policy, settings.policy_dirs())

    async def pane(request: Request, tab: str, msg: str, ok: bool = True) -> HTMLResponse:
        data = await pane_ctx(request, tab)
        return templates.TemplateResponse(
            request, f"partials/security_{tab}.html", {**data, "msg": msg, "msg_cls": "ok" if ok else "warn"}
        )

    @app.get("/s/security", response_class=HTMLResponse)
    async def security_page(request: Request, v: str = "overview") -> HTMLResponse:
        tab = v if v in dict(TABS) else "overview"
        return templates.TemplateResponse(request, "sections/security.html", await pane_ctx(request, tab))

    @app.get("/partials/security/{tab}", response_class=HTMLResponse)
    async def security_pane(request: Request, tab: str) -> HTMLResponse:
        if tab not in dict(TABS):
            raise HTTPException(404)
        return templates.TemplateResponse(
            request, f"partials/security_{tab}.html", await pane_ctx(request, tab)
        )

    # ------------------------------------------------------------ runs

    @app.post("/security/run/{pid}", response_class=HTMLResponse)
    async def security_run(
        request: Request,
        pid: str,
        preset: str = Form("standard"),
        targets: str = Form(""),
        ports: str = Form(""),
    ) -> HTMLResponse:
        if pid not in SECURITY_PROFILES:
            raise HTTPException(404)
        p = profile(pid)
        if p is None:
            raise HTTPException(404, "no such profile")
        p = p.model_copy(deep=True)
        if pid == "security":
            tl = [t for t in targets.replace(",", " ").split() if t]
            try:
                cfg = NmapConfig(preset=preset, targets=tl, ports=ports)  # type: ignore[arg-type]
            except ValidationError as e:
                return notice(request, "Scan: " + str(e.errors()[0]["msg"]).removeprefix("Value error, "))
            scope = cfg.scope_targets() or ([subnet()] if subnet() else [])
            if scope:
                d = await (await store().guard()).check(scope, "security.nmap")
                if not d.allowed:  # the confirmation screen: offer an engagement for exactly these networks
                    return templates.TemplateResponse(
                        request,
                        "partials/engagement_needed.html",
                        ctx(
                            request, reason=d.reason, targets=d.out_of_scope or scope, suggest=" ".join(scope)
                        ),
                    )
            for step in p.steps:
                if step.module == "security.nmap":
                    step.config = {
                        **step.config,
                        "preset": cfg.preset,
                        "targets": cfg.targets,
                        "ports": cfg.ports,
                    }
        if pid == "segmentation":
            m = await asyncio.to_thread(load_matrix, seg_path)
            if not m.sources or not m.probes:
                return notice(request, "Add at least one source and one probe first.")
            probe_ips = sorted({pr.target for pr in m.probes}, key=ipaddress.ip_address)
            d = await (await store().guard()).check(probe_ips, "security.segmentation")
            if not d.allowed:
                return templates.TemplateResponse(
                    request,
                    "partials/engagement_needed.html",
                    ctx(
                        request,
                        reason=d.reason,
                        targets=d.out_of_scope or probe_ips,
                        suggest=" ".join(d.out_of_scope or probe_ips),
                    ),
                )
        return start_partial(request, p)

    @app.get("/partials/security/view/{run_id}", response_class=HTMLResponse)
    async def security_view(request: Request, run_id: str) -> HTMLResponse:
        res = by_module(await repo().results(run_id))
        if not res:
            raise HTTPException(404)
        findings = await repo().findings(run_id)
        rows = inventory_rows(res, findings) if "security.nmap" in res or "discovery.inventory" in res else []
        sev = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        return templates.TemplateResponse(
            request,
            "partials/security_view.html",
            ctx(
                request,
                run_id=run_id,
                res=res,
                rows=rows,
                findings=sorted(findings, key=lambda f: (sev.get(f.severity, 9), f.rule_id)),
                grid=_grid(res["security.segmentation"]) if "security.segmentation" in res else None,
            ),
        )

    @app.get("/partials/security/host/{run_id}/{ip}", response_class=HTMLResponse)
    async def security_host(request: Request, run_id: str, ip: str) -> HTMLResponse:
        try:
            ipaddress.ip_address(ip)
        except ValueError as e:
            raise HTTPException(400) from e
        res = by_module(await repo().results(run_id))
        nm = res.get("security.nmap")
        services = [s for s in (nm.details.get("services", []) if nm else []) if s["ip"] == ip]
        vu = res.get("security.vuln")
        cves = [
            c
            for c in (vu.details.get("cves", []) if vu else [])
            if any(w.startswith(ip + ":") for w in str(c.get("where", "")).split(", "))
        ]
        host = next((h for h in (nm.details.get("hosts", []) if nm else []) if h["ip"] == ip), {"ip": ip})
        return templates.TemplateResponse(
            request, "partials/security_host.html", ctx(request, h=host, services=services, cves=cves[:60])
        )

    @app.get("/export/inventory/{run_id}.{fmt}")
    async def export_inventory(run_id: str, fmt: str) -> Response:
        if fmt not in ("csv", "json"):
            raise HTTPException(404)
        res = by_module(await repo().results(run_id))
        if not res:
            raise HTTPException(404)
        rows = inventory_rows(res, await repo().findings(run_id))
        name = f"netcaliper-inventory-{run_id[:13]}.{fmt}"
        headers = {"Content-Disposition": f'attachment; filename="{name}"'}
        if fmt == "json":
            return Response(
                json.dumps({"run_id": run_id, "hosts": rows}, indent=1),
                media_type="application/json",
                headers=headers,
            )
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(EXPORT_COLS)
        for r in rows:
            w.writerow([csv_cell(r.get(c, "")) for c in EXPORT_COLS])
        return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers=headers)

    # ------------------------------------------------------------ baseline

    @app.post("/security/baseline/trust", response_class=HTMLResponse)
    async def baseline_trust(request: Request) -> HTMLResponse:
        form = await request.form()
        ssids = [str(s)[:32] for s in form.getlist("ssid")][:20]
        res: dict[str, TestResult] = {}
        for m in (
            "wired.dhcp",
            "wired.ipv6",
            "wired.switchinfo",
            "discovery.hosts",
            "discovery.snmp",
            "discovery.inventory",
            "wifi.scan",
        ):
            r = await latest_module(m)
            if r:
                res[m] = r
        scan = res["wifi.scan"].details.get("bss", []) if "wifi.scan" in res else []
        known = trust_current(res, ssids, scan)
        if known.empty:
            return await pane(
                request,
                "rogues",
                "Nothing to trust yet — run an AutoTest, Discovery or Wi-Fi scan first.",
                ok=False,
            )
        text = "# Written by Security → Rogues → Trust current. Edit or delete freely.\n"
        text += yaml.safe_dump({"known": known.model_dump(exclude_defaults=True)}, sort_keys=False)
        await asyncio.to_thread(_write_text, baseline_path, text)
        await AuditLog(app.state.db).append(
            f"web.{_actor(request)}",
            "baseline.trust",
            {
                "ssids": sorted(known.ssids),
                "dhcp_servers": len(known.dhcp_servers),
                "ipv6_routers": len(known.ipv6_routers),
                "switches": len(known.switches),
            },
        )
        n = len(known.ssids) + len(known.dhcp_servers) + len(known.ipv6_routers) + len(known.switches)
        return await pane(
            request, "rogues", f"Baseline saved: {n} known items; future runs are compared with it."
        )

    @app.post("/security/baseline/clear", response_class=HTMLResponse)
    async def baseline_clear(request: Request) -> HTMLResponse:
        if not await asyncio.to_thread(baseline_path.exists):
            return await pane(request, "rogues", "No device baseline.", ok=False)
        await asyncio.to_thread(baseline_path.unlink)
        await AuditLog(app.state.db).append(f"web.{_actor(request)}", "baseline.clear", {})
        return await pane(request, "rogues", "Device baseline deleted.")

    # ------------------------------------------------------------ segmentation matrix

    @app.post("/security/seg/source", response_class=HTMLResponse)
    async def seg_source(
        request: Request, name: str = Form(""), kind: str = Form("native"), vlan: str = Form("")
    ) -> HTMLResponse:
        m = await asyncio.to_thread(load_matrix, seg_path)
        try:
            src = SegSource(name=name.strip(), kind=kind, vlan=int(vlan) if vlan.strip() else None)  # type: ignore[arg-type]
            m = SegMatrix(sources=[*m.sources, src], probes=m.probes)
        except (ValidationError, ValueError) as e:
            return await pane(request, "segmentation", "Source: " + _msg(e), ok=False)
        await asyncio.to_thread(save_matrix, seg_path, m)
        return await pane(request, "segmentation", f"Source {src.name} added.")

    @app.post("/security/seg/source/{name}/delete", response_class=HTMLResponse)
    async def seg_source_del(request: Request, name: str) -> HTMLResponse:
        m = await asyncio.to_thread(load_matrix, seg_path)
        probes = [
            p.model_copy(update={"expect": {k: v for k, v in p.expect.items() if k != name}})
            for p in m.probes
        ]
        await asyncio.to_thread(
            save_matrix, seg_path, SegMatrix(sources=[s for s in m.sources if s.name != name], probes=probes)
        )
        return await pane(request, "segmentation", f"Source {name} removed.")

    @app.post("/security/seg/probe", response_class=HTMLResponse)
    async def seg_probe(request: Request) -> HTMLResponse:
        form = await request.form()
        m = await asyncio.to_thread(load_matrix, seg_path)
        expect = {
            s.name: str(form.get(f"expect_{s.name}"))
            for s in m.sources
            if form.get(f"expect_{s.name}") in ("allow", "deny")
        }
        port = str(form.get("port") or "").strip()
        try:
            p = SegProbe(
                name=str(form.get("name") or "").strip(),
                target=str(form.get("target") or ""),
                port=int(port) if port else None,
                expect=expect,  # type: ignore[arg-type]
            )
            m = SegMatrix(sources=m.sources, probes=[*m.probes, p])
        except (ValidationError, ValueError) as e:
            return await pane(request, "segmentation", "Probe: " + _msg(e), ok=False)
        await asyncio.to_thread(save_matrix, seg_path, m)
        return await pane(request, "segmentation", "Probe added.")

    @app.post("/security/seg/probe/{idx}/delete", response_class=HTMLResponse)
    async def seg_probe_del(request: Request, idx: int) -> HTMLResponse:
        m = await asyncio.to_thread(load_matrix, seg_path)
        if not 0 <= idx < len(m.probes):
            return await pane(request, "segmentation", "No such probe.", ok=False)
        save_matrix(
            seg_path, SegMatrix(sources=m.sources, probes=[p for i, p in enumerate(m.probes) if i != idx])
        )
        return await pane(request, "segmentation", "Probe removed.")

    # ------------------------------------------------------------ settings: CVE lookup

    @app.post("/settings/security", response_class=HTMLResponse)
    async def settings_security(
        request: Request, enabled: str = Form(""), api_key: str = Form(""), clear_key: str = Form("")
    ) -> HTMLResponse:
        cur = nvd_cfg()
        key = "" if clear_key else (api_key.strip() or cur.get("api_key", ""))
        if len(key) > 64 or (key and not all(c.isalnum() or c == "-" for c in key)):
            return notice(request, "That doesn't look like an NVD API key.")
        secrets.put(NVD_SECRET, {"enabled": "1" if enabled else "0", "api_key": key})
        state = "on" if enabled else "off"
        return notice(request, f"CVE lookup {state}{' with an API key' if key and enabled else ''}.", "ok")

    @app.post("/settings/security/kev", response_class=HTMLResponse)
    async def settings_kev(request: Request) -> HTMLResponse:
        if settings.hardware.mode != "real":
            from ..core import cve_mock

            look = CveLookup(app.state.db, settings.data_dir, fetch=cve_mock.fetch)
        else:
            look = CveLookup(app.state.db, settings.data_dir, fetch=https_request)
        ids = await look.kev(refresh=True)
        if ids is None:
            return notice(
                request, "Couldn't download the CISA KEV catalog (no internet on the management network?)."
            )
        return notice(request, f"KEV catalog: {len(ids):,} known exploited CVEs.", "ok")


def _grid(res: TestResult) -> dict[str, Any]:
    """Segmentation result → probes x sources for the matrix view."""
    rows = res.details.get("segments", [])
    sources = list(dict.fromkeys(r["source"] for r in rows))
    probes = list(dict.fromkeys(r["probe"] for r in rows))
    cell = {(r["probe"], r["source"]): r for r in rows}
    return {"sources": sources, "probes": probes, "cell": cell, "info": res.details.get("sources", [])}


def _actor(request: Request) -> str:
    host = request.client.host if request.client else ""
    return "kiosk" if host in ("127.0.0.1", "::1") else "remote"


def _msg(e: Exception) -> str:
    if isinstance(e, ValidationError):
        return str(e.errors()[0]["msg"]).removeprefix("Value error, ")
    return str(e)


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text)
    tmp.replace(path)
