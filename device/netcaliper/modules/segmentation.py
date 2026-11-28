# SPDX-License-Identifier: GPL-3.0-only
"""`security.segmentation` (test-ns, **ACTIVE**): an allow/deny reachability matrix.

Sources are where the tester stands: the native wired port, a tagged VLAN (sub-interface + DHCP) or
the Wi-Fi network saved on the Wi-Fi screen. Probes are TCP connects or ICMP echoes to IP targets.
Each source gets its own address and /32 routes to the probe targets only (net/reach.py), and every
probe socket is bound to the source interface. Only the probe targets need to be in the engagement.

A probe expected `deny` that connects is a **leak** (high); one expected `allow` that doesn't is
**blocked** (medium). The matrix itself is configured on the Security screen (stored locally) or in a
profile; core fills it in, like credentials.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from ..core.records import Finding
from ..drivers.base import Capability as C
from ..net.base import Lease, ReachProbe
from ..net.wifi_base import TestWifi, WifiCreds
from .base import Activity, ModuleConfig, ModuleResult, RunContext, TestModule
from .registry import register
from .wired import _lease

Expect = Literal["allow", "deny"]


class SegSource(BaseModel):
    name: str = Field(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9 ._-]+$")
    kind: Literal["native", "vlan", "wifi"] = "native"
    vlan: int | None = Field(None, ge=1, le=4094)

    @model_validator(mode="after")
    def _vlan(self) -> SegSource:
        if (self.kind == "vlan") != (self.vlan is not None):
            raise ValueError("a vlan source needs a VLAN id (and only a vlan source has one)")
        return self


class SegProbe(BaseModel):
    name: str = Field("", max_length=40)
    target: str
    port: int | None = Field(None, ge=1, le=65535)  # None = ICMP echo
    expect: dict[str, Expect] = Field(
        default_factory=dict
    )  # source name -> expectation (absent = report only)

    @field_validator("target")
    @classmethod
    def _ip(cls, v: str) -> str:
        a = ipaddress.ip_address(v.strip())
        if a.version != 4:
            raise ValueError("segmentation targets are IPv4 addresses")
        return str(a)


class SegMatrix(BaseModel):
    sources: list[SegSource] = Field(default_factory=list, max_length=8)
    probes: list[SegProbe] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def _names(self) -> SegMatrix:
        names = [s.name for s in self.sources]
        if len(set(names)) != len(names):
            raise ValueError("source names must be unique")
        for p in self.probes:
            unknown = set(p.expect) - set(names)
            if unknown:
                raise ValueError(f"probe {p.name or p.target}: unknown source {sorted(unknown)[0]!r}")
        return self


class SegConfig(ModuleConfig, SegMatrix):
    timeout_s: float = Field(3.0, gt=0, le=10)
    # The saved Wi-Fi network for a `wifi` source — filled in by core from the local store.
    wifi: dict[str, Any] | None = Field(None, repr=False)

    def scope_targets(self) -> list[str]:
        return sorted({p.target for p in self.probes}, key=ipaddress.ip_address)


def verdict(expect: str | None, reachable: bool) -> str:
    if expect == "deny" and reachable:
        return "leak"
    if expect == "allow" and not reachable:
        return "blocked"
    return "ok" if expect else "info"


@register
class SecuritySegmentation(TestModule[SegConfig]):
    id = "security.segmentation"
    title = "Segmentation"
    requires = frozenset({C.WIRED_TEST})
    optional = frozenset({C.WIFI_CONNECT})
    activity = Activity.ACTIVE
    executor = "test-ns"
    Config = SegConfig
    timeout_s = 600.0

    async def run(self, ctx: RunContext, cfg: SegConfig) -> ModuleResult:
        _, ifname = self.net(ctx)
        if not cfg.sources or not cfg.probes:
            return ModuleResult(status="skipped", message="no segmentation matrix (Security → Segmentation)")
        probes = [ReachProbe(target=p.target, port=p.port) for p in cfg.probes]
        targets = cfg.scope_targets()
        rows: list[dict[str, Any]] = []
        sources: list[dict[str, Any]] = []
        for src in cfg.sources:
            info: dict[str, Any] = {
                "name": src.name,
                "kind": src.kind,
                "vlan": src.vlan,
                "ip": "",
                "error": "",
            }
            sources.append(info)
            try:
                results = await self._probe_from(ctx, cfg, src, ifname, probes, targets, info)
            except Exception as e:  # one source failing (no DHCP on a VLAN, no radio) mustn't stop the rest
                info["error"] = f"{type(e).__name__}: {e}"[:160]
                results = None
            for p, r in zip(cfg.probes, results or [None] * len(probes), strict=True):
                exp = p.expect.get(src.name)
                where = f"{p.target}:{p.port}" if p.port else f"{p.target} (ping)"
                rows.append(
                    {
                        "source": src.name,
                        "probe": p.name or where,
                        "target": p.target,
                        "port": p.port,
                        "expect": exp or "",
                        "reachable": r.reachable if r else None,
                        "detail": r.detail if r else "source unavailable",
                        "ms": r.ms if r else None,
                        "verdict": verdict(exp, r.reachable) if r else "error",
                        "label": f"{src.name} → {p.name + ' ' if p.name else ''}{where}",
                    }
                )
        ctx.session["segments"] = rows
        leaks = [r for r in rows if r["verdict"] == "leak"]
        blocked = [r for r in rows if r["verdict"] == "blocked"]
        failed = [s["name"] for s in sources if s["error"]]
        findings = []
        if leaks:
            findings.append(
                Finding(
                    severity="high",
                    rule_id="segmentation.leak",
                    title="Traffic that should be blocked gets through",
                    evidence={"suspects": [r["label"] + f" ({r['detail']})" for r in leaks][:20]},
                )
            )
        if blocked:
            findings.append(
                Finding(
                    severity="medium",
                    rule_id="segmentation.blocked",
                    title="Traffic that should be allowed is blocked",
                    evidence={"suspects": [r["label"] + f" ({r['detail']})" for r in blocked][:20]},
                )
            )
        checked = [r for r in rows if r["expect"] and r["verdict"] != "error"]
        msg = f"{len(cfg.sources)} sources, {len(probes)} probes"
        msg += f": {len(leaks)} leak(s), {len(blocked)} blocked of {len(checked)} expectations"
        if failed:
            msg += "; unavailable: " + ", ".join(failed)
        status = "fail" if leaks else "warn" if blocked or failed else "pass"
        return ModuleResult(
            status=status,
            message=msg,
            metrics={
                "sources": len(cfg.sources),
                "probes": len(probes),
                "leaks": len(leaks),
                "blocked": len(blocked),
                "checked": len(checked),
                "sources_failed": len(failed),
            },
            findings=findings,
            details={
                "segments": [{k: v for k, v in r.items() if k != "label"} for r in rows],
                "sources": sources,
            },
        )

    async def _probe_from(
        self,
        ctx: RunContext,
        cfg: SegConfig,
        src: SegSource,
        ifname: str,
        probes: list[ReachProbe],
        targets: list[str],
        info: dict[str, Any],
    ) -> list[Any]:
        net = ctx.net
        assert net is not None
        if src.kind == "native":
            lease = _lease(ctx)
            if lease is None:
                raise RuntimeError("no DHCP lease on the test port (run wired.dhcp first)")
            info["ip"] = lease.ip
            return await net.reach(ifname, lease.ip, probes, cfg.timeout_s)
        if src.kind == "vlan":
            assert src.vlan is not None
            sub = await net.vlan_add(ifname, src.vlan)
            try:
                lease = await net.dhcp(sub, 1.0, 8.0)
                return await self._via(net, sub, lease, probes, targets, cfg, info)
            finally:
                await net.vlan_del(sub)
        radio = ctx.radios.get("test-wifi")
        if not radio or not isinstance(net, TestWifi):
            raise RuntimeError("no Wi-Fi test radio")
        if not cfg.wifi:
            raise RuntimeError("no Wi-Fi network saved (Wi-Fi screen)")
        creds = WifiCreds.model_validate(cfg.wifi)
        r = await net.wifi_connect(radio, creds, 30.0)
        if not r.ok:
            raise RuntimeError(f"{creds.ssid}: {r.reason or r.error or 'connect failed'}")
        try:
            lease = await net.dhcp(radio, 1.0, 8.0)
            info["name"] = src.name
            return await self._via(net, radio, lease, probes, targets, cfg, info)
        finally:
            await net.wifi_disconnect(radio)
            await net.release(radio)

    @staticmethod
    async def _via(
        net: Any,
        dev: str,
        lease: Lease,
        probes: list[ReachProbe],
        targets: list[str],
        cfg: SegConfig,
        info: dict[str, Any],
    ) -> list[Any]:
        info["ip"] = f"{lease.ip}/{lease.prefixlen}"
        await net.source_add(dev, lease, targets)
        return list(await net.reach(dev, lease.ip, probes, cfg.timeout_s))
