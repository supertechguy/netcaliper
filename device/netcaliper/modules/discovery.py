# SPDX-License-Identifier: GPL-3.0-only
"""Discovery modules (Phase 5).

* `discovery.hosts` (test-ns, PASSIVE): who is on the attached subnet — ARP/ICMP, mDNS, SSDP,
  NetBIOS, reverse DNS — while listening for LLDP/CDP. Limited to the directly attached subnet.
* `discovery.snmp` (test-ns, **ACTIVE**): reads switches/routers over SNMP. Only explicit targets
  inside the active engagement; the runner authorizes and audits, the agent enforces the networks
  at the socket. Credentials come from the local secret store (core), never from profiles.
* `discovery.inventory` (core, PASSIVE): merges the above, vendor lookup, classification, topology
  and problem findings. Pure post-processing of the run's session.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections import Counter
from typing import Any

from pydantic import Field, field_validator

from ..core.oui import is_local
from ..core.records import Finding
from ..drivers.base import Capability as C
from ..net.base import HostScan, HostScanConfig, HostSeen, LinkStatus, Neighbor, SnmpDevice, SnmpPollConfig
from ..net.snmp import Credentials
from .base import Activity, ModuleConfig, ModuleResult, RunContext, TestModule
from .inventory import Problem, Thresholds, build_inventory, problems, topology
from .registry import register
from .wired import _lease

MAX_SNMP_HOSTS = 256

# ---------------------------------------------------------------- hosts


class HostsConfig(ModuleConfig, HostScanConfig):
    max_prefix: int = Field(22, ge=16, le=30)
    rate_pps: int = Field(200, ge=10, le=1000)
    lldp_s: float = Field(35.0, ge=0, le=180)  # listen for LLDP/CDP alongside the scan (0 = skip)


@register
class DiscoveryHosts(TestModule[HostsConfig]):
    id = "discovery.hosts"
    title = "Hosts"
    requires = frozenset({C.WIRED_TEST})
    executor = "test-ns"
    Config = HostsConfig
    timeout_s = 240.0

    async def run(self, ctx: RunContext, cfg: HostsConfig) -> ModuleResult:
        net, ifname = self.net(ctx)
        lease = _lease(ctx)
        if lease is None:
            return ModuleResult(status="error", message="no DHCP lease (run wired.dhcp first)")
        listen = asyncio.create_task(net.listen_neighbors(ifname, cfg.lldp_s)) if cfg.lldp_s > 0 else None
        try:
            scan = await net.discover_hosts(ifname, lease, HostScanConfig.model_validate(cfg.model_dump()))
            link = await net.link_status(ifname)
            neighbors = await listen if listen else []
        finally:
            if listen and not listen.done():
                listen.cancel()
        ctx.session["hosts"] = scan.model_dump(mode="json")
        ctx.session["neighbors"] = [n.model_dump(mode="json") for n in neighbors]
        ctx.session["link"] = link.model_dump(mode="json")
        services = Counter(s for h in scan.hosts for s in h.services)
        named = sum(1 for h in scan.hosts if h.names)
        metrics: dict[str, Any] = {
            "hosts": len(scan.hosts),
            "with_names": named,
            "mdns_services": len(services),
            "ssdp_devices": sum(1 for h in scan.hosts if h.ssdp),
            "netbios": sum(1 for h in scan.hosts if h.nbns),
            "randomized_macs": sum(1 for h in scan.hosts if h.mac and is_local(h.mac)),
            "duplicate_ips": len(scan.duplicates),
            "neighbors": len(neighbors),
            "sweep_ms": scan.sweep_ms,
        }
        msg = f"{len(scan.hosts)} hosts on {scan.subnet}, {named} named"
        if neighbors:
            n = neighbors[0]
            msg += f"; switch {n.system_name or n.chassis_id or n.src_mac} port {n.port_id or '?'}"
        if scan.duplicates:
            msg += f"; {len(scan.duplicates)} duplicate IP(s)"
        return ModuleResult(
            status="warn" if scan.duplicates else "pass",
            message=msg,
            metrics=metrics,
            details={
                "subnet": scan.subnet,
                "services": dict(services.most_common(30)),
                "errors": scan.errors,
                "neighbors": ctx.session["neighbors"][:16],  # LLDP/CDP heard here (baseline, rogue)
            },
        )


# ---------------------------------------------------------------- SNMP


def _snmp_target(t: str) -> str:
    t = t.strip()
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError as e:
        raise ValueError(f"{t!r}: SNMP targets must be IP addresses or networks") from e
    if net.version != 4 or net.prefixlen < 24:
        raise ValueError(f"{t}: IPv4, /24 or smaller")
    return str(net) if net.prefixlen < 32 else str(net.network_address)


class SnmpConfig(ModuleConfig, SnmpPollConfig):
    targets: list[str] = Field(default_factory=list, max_length=32)
    rate_interval_s: float = Field(10.0, ge=0, le=60)
    timeout_s: float = Field(1.5, gt=0, le=10)
    retries: int = Field(1, ge=0, le=3)
    max_rows: int = Field(2000, ge=50, le=10000)
    concurrency: int = Field(4, ge=1, le=16)
    # Filled in by core from the local secret store; anything a profile puts here is replaced.
    credentials: list[Credentials] = Field(default_factory=list, max_length=8, repr=False)

    @field_validator("targets")
    @classmethod
    def _targets(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(_snmp_target(t) for t in v))

    auto_targets: bool = True  # no targets given: the gateway + LLDP/CDP management addresses

    def scope_targets(self) -> list[str]:
        return list(self.targets)

    def bind_session(self, session: dict[str, Any]) -> None:
        if self.targets or not self.auto_targets:
            return
        found: list[str] = []
        lease = session.get("lease") or {}
        if lease.get("router"):
            found.append(str(lease["router"]))
        for n in session.get("neighbors") or []:
            found += [str(a) for a in n.get("mgmt_addresses") or []]
        ok = []
        for t in found:
            try:
                ok.append(_snmp_target(t))
            except ValueError:
                continue
        self.targets = list(dict.fromkeys(ok))[:32]

    def hosts(self) -> list[str]:
        out: list[str] = []
        for t in self.targets:
            n = ipaddress.ip_network(t)
            out += [str(h) for h in n.hosts()] if n.num_addresses > 1 else [str(n.network_address)]
        return list(dict.fromkeys(out))[:MAX_SNMP_HOSTS]


@register
class DiscoverySnmp(TestModule[SnmpConfig]):
    id = "discovery.snmp"
    title = "SNMP"
    requires = frozenset({C.WIRED_TEST})
    activity = Activity.ACTIVE
    executor = "test-ns"
    Config = SnmpConfig
    timeout_s = 300.0

    async def run(self, ctx: RunContext, cfg: SnmpConfig) -> ModuleResult:
        net, ifname = self.net(ctx)
        if not cfg.credentials:
            return ModuleResult(status="skipped", message="no SNMP credentials (Settings → SNMP)")
        hosts = cfg.hosts()
        if not hosts:
            return ModuleResult(status="skipped", message="no SNMP targets")
        poll = SnmpPollConfig.model_validate(cfg.model_dump(exclude={"targets", "credentials"}))
        # The authorized targets are also the only networks the transport may reach.
        devs = await net.snmp_poll(ifname, hosts, cfg.credentials, cfg.scope_targets(), poll)
        ctx.session["snmp"] = [d.model_dump(mode="json") for d in devs if d.ok]
        ok = [d for d in devs if d.ok]
        metrics: dict[str, Any] = {
            "targets": len(hosts),
            "responding": len(ok),
            "interfaces": sum(len(d.interfaces) for d in ok),
            "neighbors": sum(len(d.neighbors) for d in ok),
            "fdb_entries": sum(len(d.fdb) for d in ok),
            "requests": sum(d.requests for d in devs),
        }
        msg = f"{len(ok)} of {len(hosts)} answered"
        if ok:
            msg += ": " + ", ".join((d.sys_name or d.target) for d in ok[:6]) + ("…" if len(ok) > 6 else "")
        failed = [d for d in devs if not d.ok]
        details = {
            "devices": [
                d.model_dump(mode="json", exclude={"fdb", "arp"})
                | {"fdb_entries": len(d.fdb), "arp_entries": len(d.arp)}
                for d in ok
            ],
            # one line per silent target is plenty; a /24 sweep of non-agents would otherwise be noise
            "no_answer": [{"target": d.target, "error": d.error} for d in failed[:32]],
        }
        status = "pass" if ok and (len(ok) == len(hosts) or len(hosts) > 1) else "warn"
        if not ok:
            status = "warn"
        return ModuleResult(status=status, message=msg, metrics=metrics, details=details)


# ---------------------------------------------------------------- inventory


class InventoryConfig(ModuleConfig, Thresholds):
    pass


_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


@register
class DiscoveryInventory(TestModule[InventoryConfig]):
    id = "discovery.inventory"
    title = "Inventory"
    executor = "root"
    needs_link = False
    Config = InventoryConfig
    timeout_s = 60.0

    async def run(self, ctx: RunContext, cfg: InventoryConfig) -> ModuleResult:
        raw = ctx.session.get("hosts")
        if not raw:
            return ModuleResult(status="skipped", message="no host scan in this run")
        scan = HostScan.model_validate(raw)
        devs = [SnmpDevice.model_validate(d) for d in ctx.session.get("snmp") or []]
        neighbors = [Neighbor.model_validate(n) for n in ctx.session.get("neighbors") or []]
        link = LinkStatus.model_validate(ctx.session["link"]) if ctx.session.get("link") else None
        lease = _lease(ctx)
        macs = {h.mac for h in scan.hosts if h.mac} | {a["mac"] for d in devs for a in d.arp}
        vendors = await ctx.oui.lookup(macs) if ctx.oui else {}
        inv = build_inventory(scan.hosts, vendors, devs, neighbors, lease)
        ctx.session["inventory"] = [h.model_dump(mode="json") for h in inv]  # for security.policy
        topo = topology(devs, neighbors, inv, neighbors[0].port_id if neighbors else None)
        probs = problems(scan.duplicates, devs, neighbors, link, cfg)
        findings = _findings(probs)
        cats = Counter(h.category for h in inv)
        metrics: dict[str, Any] = {
            "hosts": len(inv),
            "infrastructure": sum(cats[c] for c in ("router", "switch", "ap", "network")),
            "classified": sum(1 for h in inv if h.category != "unknown"),
            "with_vendor": sum(1 for h in inv if h.vendor),
            "via_router": sum(1 for h in inv if h.via_router),
            "problems": len(probs),
            "oui_db": bool(ctx.oui and ctx.oui.available),
        }
        worst = max((_SEVERITY_ORDER[p.severity] for p in probs), default=-1)
        status = "warn" if worst >= 2 else "pass"
        msg = ", ".join(f"{n} {c}" for c, n in cats.most_common()) or "no hosts"
        if probs:
            msg += f"; {len(probs)} problem(s)"
        return ModuleResult(
            status=status,
            message=msg,
            metrics=metrics,
            findings=findings,
            details={
                "hosts": [h.model_dump(mode="json") for h in inv],
                "topology": topo,
                "problems": [p.model_dump() for p in probs],
            },
        )


def _findings(probs: list[Problem]) -> list[Finding]:
    """One finding per rule, listing everything it applies to (the dashboard shows the list)."""
    grouped: dict[str, list[Problem]] = {}
    for p in probs:
        grouped.setdefault(p.rule, []).append(p)
    return [
        Finding(
            severity=ps[0].severity,
            rule_id=rule,
            title=ps[0].title,
            evidence={"suspects": sorted({p.subject for p in ps})[:20]},
        )
        for rule, ps in grouped.items()
    ]


__all__ = ["DiscoveryHosts", "DiscoveryInventory", "DiscoverySnmp", "HostSeen"]
