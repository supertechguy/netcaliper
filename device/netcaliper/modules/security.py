# SPDX-License-Identifier: GPL-3.0-only
"""Security modules (Phase 6).

* `security.nmap` (test-ns, **ACTIVE**): port/service/OS scan of explicit targets (or the attached
  subnet) inside the engagement. Presets only; NSE from an allowlist of safe scripts (net/nmap.py).
  Raw XML is kept as a local artifact; results carry the parsed summary.
* `security.vuln` (core, PASSIVE): CPE → CVE via NIST NVD + CISA KEV over the management network.
* `security.policy`, `security.rogue`, `security.wifiposture`: see modules/policy.py.
* `security.segmentation` (test-ns, **ACTIVE**): see modules/segmentation.py.
"""

from __future__ import annotations

import base64
import ipaddress
import json
from collections import Counter
from typing import Any

from pydantic import Field, field_validator

from ..core.cve import to_cpe23
from ..core.engagement import ScopeError
from ..core.records import Finding, Severity
from ..drivers.base import Capability as C
from ..net.nmap import MAX_ADDRESSES, NmapOptions, NmapScan, as_networks, count_addresses, nmap_target
from .base import Activity, ModuleConfig, ModuleResult, RunContext, TestModule
from .registry import register

DETAILS_BUDGET = 400_000  # bytes of JSON; a result must stay well under the cloud's 512 KiB


class NmapConfig(ModuleConfig, NmapOptions):
    targets: list[str] = Field(default_factory=list, max_length=32)
    auto_targets: bool = True  # no targets: the attached subnet from the DHCP lease (≤ 1024 addresses)

    @field_validator("targets")
    @classmethod
    def _targets(cls, v: list[str]) -> list[str]:
        out = list(dict.fromkeys(nmap_target(t) for t in v))
        if out and count_addresses(out) > MAX_ADDRESSES:
            raise ValueError(f"at most {MAX_ADDRESSES} addresses per scan")
        return out

    def scope_targets(self) -> list[str]:
        return as_networks(self.targets)

    def bind_session(self, session: dict[str, Any]) -> None:
        if self.targets or not self.auto_targets:
            return
        lease = session.get("lease") or {}
        if lease.get("ip") and lease.get("prefixlen"):
            net = ipaddress.ip_network(f"{lease['ip']}/{lease['prefixlen']}", strict=False)
            if net.num_addresses <= MAX_ADDRESSES:
                self.targets = [str(net)]


@register
class SecurityNmap(TestModule[NmapConfig]):
    id = "security.nmap"
    title = "Port scan"
    requires = frozenset({C.WIRED_TEST})
    activity = Activity.ACTIVE
    executor = "test-ns"
    Config = NmapConfig
    timeout_s = 1800.0

    async def run(self, ctx: RunContext, cfg: NmapConfig) -> ModuleResult:
        net, ifname = self.net(ctx)
        if not cfg.targets:
            return ModuleResult(status="skipped", message="no targets (subnet unknown or larger than /22)")
        try:  # defence in depth: the agent's guard holds exactly the authorized networks
            await ctx.guard.authorize(cfg.scope_targets(), self.id)
        except ScopeError as e:
            return ModuleResult(status="error", message=f"not authorized: {e}")
        opts = NmapOptions.model_validate(cfg.model_dump(include=set(NmapOptions.model_fields)))
        scan, xml = await net.nmap(ifname, cfg.targets, opts, self.timeout_s - 60)
        ctx.session["nmap"] = scan.model_dump(mode="json")
        return summarize(scan, xml)


def _service_row(ip: str, p: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "ip": ip,
        "port": p.port,
        "proto": p.proto,
        "service": p.service,
        "product": " ".join(x for x in (p.product, p.version) if x),
        "tls": ", ".join(p.facts.get("tls_versions", [])) or ("yes" if p.tunnel == "ssl" else ""),
        "cpe": p.cpe[0] if p.cpe else "",
    }
    if p.scripts:
        row["scripts"] = p.scripts
    return row


def summarize(scan: NmapScan, xml: bytes) -> ModuleResult:
    ports = [(h.ip, p) for h in scan.hosts for p in h.ports]
    services = [_service_row(ip, p) for ip, p in ports[:4000]]
    hosts = [
        {
            "ip": h.ip,
            "mac": h.mac,
            "vendor": h.vendor,
            "name": h.hostnames[0] if h.hostnames else "",
            "os": h.os[0] if h.os else "",
            "open_ports": len(h.ports),
        }
        for h in scan.hosts
    ]
    details: dict[str, Any] = {
        "preset": scan.preset,
        "hosts": hosts,
        "services": services,
        "errors": scan.errors,
    }
    if len(json.dumps(details)) > DETAILS_BUDGET:  # drop script output first, then trim the tables
        for s in services:
            s.pop("scripts", None)
        details["truncated"] = True
        while len(json.dumps(details)) > DETAILS_BUDGET and len(services) > 100:
            del services[len(services) * 3 // 4 :]
    top = Counter(f"{p.port}/{p.service or '?'}" for _, p in ports).most_common(4)
    metrics: dict[str, Any] = {
        "hosts_up": scan.hosts_up or len(scan.hosts),
        "hosts_scanned": scan.hosts_total,
        "open_ports": len(ports),
        "services_identified": sum(1 for _, p in ports if p.product),
        "cpes": len({c for _, p in ports for c in p.cpe}),
        "elapsed_s": scan.elapsed_s,
    }
    msg = f"{metrics['hosts_up']} of {scan.hosts_total} hosts up, {len(ports)} open ports"
    if top:
        msg += " (" + ", ".join(f"{k} x{n}" for k, n in top) + ")"
    return ModuleResult(
        status="pass",
        message=msg,
        metrics=metrics,
        details=details,
        artifacts={"nmap.xml.gz": base64.b64encode(xml).decode()},
    )


# ---------------------------------------------------------------- vuln


class VulnConfig(ModuleConfig):
    min_cvss: float = Field(4.0, ge=0, le=10)  # CVEs below this are counted but not listed as findings
    max_cpes: int = Field(40, ge=1, le=200)  # NVD lookups per run (each uncached one takes ~6 s)


def _sev(cvss: float | None) -> Severity:
    if cvss is None:
        return "info"
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"


@register
class SecurityVuln(TestModule[VulnConfig]):
    id = "security.vuln"
    title = "Vulnerabilities"
    executor = "root"
    needs_link = False
    Config = VulnConfig
    timeout_s = 600.0

    async def run(self, ctx: RunContext, cfg: VulnConfig) -> ModuleResult:
        raw = ctx.session.get("nmap")
        if not raw:
            return ModuleResult(status="skipped", message="no port scan in this run")
        if ctx.cve is None:
            return ModuleResult(status="skipped", message="CVE lookup is off (Settings → Security)")
        scan = NmapScan.model_validate(raw)
        where: dict[str, list[str]] = {}  # cpe -> ["ip:port"]
        for h in scan.hosts:
            for p in h.ports:
                for cp in p.cpe:
                    where.setdefault(cp, []).append(f"{h.ip}:{p.port}")
        if not where:
            return ModuleResult(
                status="pass", message="no software versions identified (use the standard or deep preset)"
            )
        vague = sorted(c for c in where if to_cpe23(c) is None)  # no precise version: not looked up
        kev = await ctx.cve.kev()
        rows: list[dict[str, Any]] = []
        unchecked: list[str] = []
        cpes = sorted(c for c in where if c not in vague)[: cfg.max_cpes]
        for i, cpe in enumerate(cpes):
            await ctx.progress(100 * i / len(cpes), f"NVD {cpe}", None)
            cves = await ctx.cve.lookup(cpe)
            if cves is None:
                unchecked.append(cpe)
                continue
            for c in cves:
                rows.append(
                    {
                        "cve": c.id,
                        "cvss": c.cvss,
                        "severity": c.severity,
                        "kev": bool(kev and c.id in kev),
                        "cpe": cpe,
                        "where": ", ".join(where[cpe][:8]),
                        "summary": c.summary,
                    }
                )
        rows.sort(key=lambda r: (not r["kev"], -(r["cvss"] or 0)))
        findings: list[Finding] = []
        for r in rows:
            if r["kev"]:
                findings.append(
                    Finding(
                        severity="high" if _sev(r["cvss"]) != "critical" else "critical",
                        rule_id="vuln.kev",
                        title=f"{r['cve']} is known to be exploited (CISA KEV)",
                        evidence={"cve": r["cve"], "cvss": r["cvss"], "cpe": r["cpe"], "where": r["where"]},
                    )
                )
            elif (r["cvss"] or 0) >= cfg.min_cvss and len(findings) < 100:
                findings.append(
                    Finding(
                        severity=_sev(r["cvss"]),
                        rule_id="vuln.cve",
                        title=f"{r['cve']} (CVSS {r['cvss']}) in {r['cpe'].split(':', 2)[-1]}",
                        evidence={"cve": r["cve"], "cvss": r["cvss"], "cpe": r["cpe"], "where": r["where"]},
                    )
                )
        ctx.session["cves"] = rows
        n_kev = sum(1 for r in rows if r["kev"])
        metrics: dict[str, Any] = {
            "cpes": len(where),
            "cpes_checked": len(cpes) - len(unchecked),
            "cpes_no_version": len(vague),
            "cves": len(rows),
            "kev": n_kev,
            "critical": sum(1 for r in rows if (r["cvss"] or 0) >= 9),
            "high": sum(1 for r in rows if 7 <= (r["cvss"] or 0) < 9),
            "kev_catalog": kev is not None,
            "nvd_requests": ctx.cve.requests,
        }
        msg = f"{len(rows)} CVEs across {len(cpes) - len(unchecked)} software versions"
        if n_kev:
            msg += f", {n_kev} known exploited"
        if unchecked:
            msg += f"; {len(unchecked)} not checked (NVD unreachable or rate-limited)"
        if vague:
            msg += f"; {len(vague)} without a precise version (not looked up)"
        status = (
            "fail" if n_kev else "warn" if any((r["cvss"] or 0) >= 7 for r in rows) or unchecked else "pass"
        )
        return ModuleResult(
            status=status,
            message=msg,
            metrics=metrics,
            findings=findings,
            details={
                "cves": rows[:300],
                "not_checked": unchecked,
                "no_version": vague,
                "kev_catalog": kev is not None,
            },
        )
