# SPDX-License-Identifier: GPL-3.0-only
"""Discovery post-processing — pure functions, no I/O: merge what hosts/SNMP/LLDP saw into one
inventory, classify each host, build the topology and detect problems. Unit-tested on fixtures."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from typing import Any, Literal

from pydantic import BaseModel, Field

from ..core.oui import is_local
from ..net.base import HostSeen, Lease, LinkStatus, Neighbor, SnmpDevice

Category = Literal[
    "router",
    "switch",
    "ap",
    "network",
    "printer",
    "phone",
    "camera",
    "media",
    "nas",
    "computer",
    "iot",
    "unknown",
]
CATEGORIES: tuple[str, ...] = (
    "router",
    "switch",
    "ap",
    "network",
    "printer",
    "phone",
    "camera",
    "media",
    "nas",
    "computer",
    "iot",
    "unknown",
)
INFRA = frozenset({"router", "switch", "ap", "network"})


class InvHost(BaseModel):
    ip: str
    mac: str = ""
    name: str = ""
    vendor: str = ""
    category: Category = "unknown"
    reason: str = ""
    os_hint: str = ""
    services: str = ""  # comma-separated mDNS service types (short form)
    switch: str = ""
    port: str = ""
    vlan: int | None = None
    randomized: bool = False
    via_router: bool = False
    snmp: bool = False
    ttl: int | None = None
    rtt_ms: float | None = None
    model: str = ""  # SSDP manufacturer/model or SNMP sysDescr (short)
    sources: str = ""


class Problem(BaseModel):
    rule: str
    severity: Literal["info", "low", "medium", "high"]
    title: str
    subject: str  # e.g. "192.168.1.40 (aa:.., bb:..)" or "sw1 gi1/0/5 (240/min)"


class Thresholds(BaseModel):
    util_pct: float = Field(80.0, gt=0, le=100)
    errors_per_min: float = Field(10.0, ge=0)
    discards_per_min: float = Field(100.0, ge=0)


# ---------------------------------------------------------------- classification

PRINTER_ENTERPRISES = {"11", "2435", "1602", "1248", "641", "253", "1347", "367", "2001", "18334"}
_SVC = {
    "printer": (
        "_ipp._tcp",
        "_ipps._tcp",
        "_printer._tcp",
        "_pdl-datastream._tcp",
        "_scanner._tcp",
        "_uscan._tcp",
    ),
    "media": ("_airplay._tcp", "_raop._tcp", "_googlecast._tcp", "_spotify-connect._tcp", "_sonos._tcp"),
    "camera": ("_rtsp._tcp",),
    "iot": ("_hap._tcp", "_hap._udp", "_matter._tcp", "_matterc._udp", "_esphomelib._tcp", "_miio._udp"),
    "phone": ("_companion-link._tcp", "_apple-mobdev2._tcp"),
    "nas": ("_adisk._tcp", "_afpovertcp._tcp"),
    "computer": ("_ssh._tcp", "_workstation._tcp", "_smb._tcp", "_rdlink._tcp", "_sftp-ssh._tcp"),
}
_SSDP = [
    (r"InternetGatewayDevice|WANDevice", "router"),
    (r"WLANAccessPoint", "ap"),
    (r"MediaRenderer|MediaServer|dial", "media"),
    (r"Printer", "printer"),
    (r"DigitalSecurityCamera|Camera", "camera"),
]
_VENDOR = [
    (r"brother|canon|epson|lexmark|xerox|kyocera|ricoh|konica|sharp corp|zebra", "printer"),
    (r"polycom|yealink|grandstream|snom|mitel|avaya|cisco spa|poly\b", "phone"),
    (r"hikvision|dahua|axis comm|amcrest|reolink|hanwha|vivotek|uniview|wyze|ring llc|arlo", "camera"),
    (r"espressif|tuya|shelly|itead|sonoff|lifx|philips lighting|signify|ecobee|nest labs", "iot"),
    (r"synology|qnap|western digital|buffalo|asustor|drobo", "nas"),
    (r"ubiquiti|mikrotik|routerboard|ruckus|aruba|meraki|cambium|juniper", "network"),
    (r"roku|sonos|lg electronics|samsung electronics|vizio|amazon technologies|google", "media"),
]


def os_hint(ttl: int | None) -> str:
    if ttl is None:
        return ""
    if ttl > 128:
        return "embedded / network OS"
    if ttl > 64:
        return "Windows"
    return "Linux/macOS/iOS/Android"


def _short_svc(s: str) -> str:
    return s.removeprefix("_").split("._")[0]


def classify(
    h: HostSeen,
    vendor: str,
    snmp: SnmpDevice | None,
    neighbor_caps: list[str],
    is_gateway: bool,
) -> tuple[Category, str]:
    """(category, reason). First strong signal wins; weaker hints only when nothing better exists."""
    if snmp and snmp.ok:
        ent = snmp.sys_object_id.split(".")[6] if snmp.sys_object_id.startswith("1.3.6.1.4.1.") else ""
        if ent in PRINTER_ENTERPRISES or re.search(r"printer|laserjet|officejet", snmp.sys_descr, re.I):
            return "printer", "SNMP sysObjectID/sysDescr"
        svc = snmp.services or 0
        if "wlan-ap" in neighbor_caps:
            return "ap", "LLDP capability wlan-ap"
        bridge, router = bool(svc & 2) or any(i.fdb_macs for i in snmp.interfaces), bool(svc & 4)
        if bridge and (len(snmp.interfaces) > 4 or not is_gateway):  # an L3 switch is still a switch
            return "switch", "SNMP bridge with " + str(len(snmp.interfaces)) + " interfaces"
        if router or is_gateway:
            return "router", "SNMP sysServices routing" if router else "default gateway"
    if is_gateway:
        return "router", "default gateway"
    # bridge before router: an L3 switch advertises both
    for cap, cat in (("wlan-ap", "ap"), ("telephone", "phone"), ("bridge", "switch"), ("router", "router")):
        if cap in neighbor_caps:
            return cat, f"LLDP/CDP capability {cap}"  # type: ignore[return-value]
    svcs = set(h.services)
    for cat in ("printer", "camera", "iot", "media", "phone", "nas"):
        hit = sorted(svcs & set(_SVC[cat]))
        if hit:
            return cat, f"mDNS {_short_svc(hit[0])}"  # type: ignore[return-value]
    dtype = h.ssdp.get("device_type", "") + " " + h.ssdp.get("model", "")
    for pat, cat in _SSDP:
        if re.search(pat, dtype):
            return cat, f"UPnP {h.ssdp.get('device_type', '').split(':')[-2] or 'device'}"  # type: ignore[return-value]
    if re.search(r"\bNAS\b|DiskStation|TurboNAS", dtype + " " + h.ssdp.get("server", "")):
        return "nas", "UPnP description"
    v = vendor.lower()
    for pat, cat in _VENDOR:
        if v and re.search(pat, v):
            return cat, f"vendor {vendor}"  # type: ignore[return-value]
    comp = sorted(svcs & set(_SVC["computer"]))
    if comp:
        return "computer", f"mDNS {_short_svc(comp[0])}"
    if h.nbns:
        return "computer", "NetBIOS name"
    if h.ttl is not None and h.ttl > 128:  # lwIP/RTOS stacks (plugs, cameras) far outnumber bare gear
        return "iot", "ICMP TTL 255 (embedded stack)"
    if h.ttl is not None and 64 < h.ttl <= 128:
        return "computer", "ICMP TTL 128 (Windows)"
    return "unknown", ""


def best_name(h: HostSeen, snmp: SnmpDevice | None) -> str:
    for src in ("mdns", "nbns", "ssdp", "ptr"):
        if h.names.get(src):
            return h.names[src]
    return snmp.sys_name if snmp and snmp.ok else ""


# ---------------------------------------------------------------- merge


def attach_points(devs: list[SnmpDevice]) -> dict[str, tuple[str, str, int | None]]:
    """mac -> (switch, port, vlan): the edge port, i.e. the one with the fewest learned MACs. Ports
    facing another switch/router are never an attachment point: they learn everything behind them, so
    a host seen only there sits on a switch we didn't poll."""
    best: dict[str, tuple[int, str, str, int | None]] = {}
    for d in devs:
        if not d.ok:
            continue
        counts = {i.name: i.fdb_macs for i in d.interfaces}
        uplinks = {n.local_if for n in d.neighbors if {"bridge", "switch", "router"} & set(n.capabilities)}
        for e in d.fdb:
            mac, port = str(e["mac"]), str(e["port"])
            if port in uplinks:
                continue
            n = counts.get(port, 1)
            vlan = int(e["vlan"]) if e.get("vlan") else None
            if mac not in best or n < best[mac][0]:
                best[mac] = (n, d.sys_name or d.target, port, vlan)
    return {m: (sw, p, v) for m, (_, sw, p, v) in best.items()}


def build_inventory(
    hosts: list[HostSeen],
    vendors: dict[str, str],
    devs: list[SnmpDevice],
    neighbors: list[Neighbor],
    lease: Lease | None,
) -> list[InvHost]:
    by_ip: dict[str, HostSeen] = {h.ip: h for h in hosts}
    subnet = ipaddress.IPv4Network(f"{lease.ip}/{lease.prefixlen}", strict=False) if lease else None
    # a device that answered SNMP exists even if it missed the ARP sweep (seen: a switch that
    # rate-limits ARP); added first so router ARP tables below can still fill in its MAC
    for d in devs:
        if d.ok and d.target not in by_ip:
            by_ip[d.target] = HostSeen(ip=d.target, sources=["snmp"])
    # hosts only a router knows about (other VLANs/subnets): listed, never probed
    for d in devs:
        for a in d.arp:
            if a["ip"] not in by_ip and (lease is None or a["ip"] != lease.ip):
                by_ip[a["ip"]] = HostSeen(ip=a["ip"], mac=a["mac"], sources=["snmp-arp"], via_router=True)
            elif a["ip"] in by_ip and not by_ip[a["ip"]].mac:
                by_ip[a["ip"]].mac = a["mac"]
    snmp_by_ip = {d.target: d for d in devs}
    caps: dict[str, list[str]] = {}
    for n in neighbors:
        for ip in n.mgmt_addresses:
            caps.setdefault(ip, []).extend(n.capabilities)
    for d in devs:
        for sn in d.neighbors:
            if sn.remote_mgmt:
                caps.setdefault(sn.remote_mgmt, []).extend(sn.capabilities)
    where = attach_points(devs)
    out = []
    for ip in sorted(by_ip, key=lambda s: ipaddress.ip_address(s)):
        h = by_ip[ip]
        snmp = snmp_by_ip.get(ip)
        vendor = vendors.get(h.mac, "")
        cat, why = classify(h, vendor, snmp, caps.get(ip, []), bool(lease and lease.router == ip))
        sw, port, vlan = where.get(h.mac, ("", "", None))
        model = " ".join(x for x in (h.ssdp.get("manufacturer", ""), h.ssdp.get("model", "")) if x)
        if not model and snmp and snmp.ok:
            model = snmp.sys_descr.split("\n")[0][:60]
        out.append(
            InvHost(
                ip=ip,
                mac=h.mac,
                name=best_name(h, snmp),
                vendor=vendor,
                category=cat,
                reason=why,
                os_hint=os_hint(h.ttl),
                services=", ".join(_short_svc(s) for s in h.services[:8]),
                switch=sw,
                port=port,
                vlan=vlan,
                randomized=bool(h.mac) and is_local(h.mac),
                via_router=h.via_router or bool(subnet and ipaddress.ip_address(ip) not in subnet),
                snmp=bool(snmp and snmp.ok),
                ttl=h.ttl,
                rtt_ms=h.rtt_ms,
                model=model,
                sources=",".join(dict.fromkeys(h.sources + (["snmp"] if snmp and snmp.ok else []))),
            )
        )
    return out


# ---------------------------------------------------------------- topology


def topology(
    devs: list[SnmpDevice], neighbors: list[Neighbor], inv: list[InvHost], our_port: str | None
) -> dict[str, Any]:
    """Nodes (infrastructure), links (LLDP/CDP, deduplicated) and the hosts hanging off each port."""
    nodes: dict[str, dict[str, str]] = {}
    cat_by_ip = {h.ip: h.category for h in inv}
    # Only infrastructure becomes a node; an SNMP-answering printer is a host on a port like any other.
    infra_devs = [d for d in devs if d.ok and cat_by_ip.get(d.target, "switch") in INFRA]
    name_by_ip = {d.target: (d.sys_name or d.target) for d in infra_devs}

    def node(name: str, ip: str = "", kind: str = "switch") -> str:
        key = name or ip
        cur = nodes.setdefault(key, {"id": key, "name": name or ip, "ip": ip, "kind": kind})
        if ip and not cur["ip"]:
            cur["ip"] = ip
        return key

    for d in infra_devs:
        node(d.sys_name or d.target, d.target, cat_by_ip.get(d.target, "switch"))
    links: dict[frozenset[tuple[str, str]], dict[str, str]] = {}

    def link(a: str, ap: str, b: str, bp: str, proto: str) -> None:
        k = frozenset({(a, ap), (b, bp)}) if ap and bp else frozenset({(a, ap or "?"), (b, bp or "?")})
        same = [key for key in links if {x[0] for x in key} == {a, b}]
        if same and not (ap and bp):
            return  # keep the one with both ports
        for key in same:
            if any(p == "?" for _, p in key):
                links.pop(key)
        links.setdefault(k, {"a": a, "a_port": ap, "b": b, "b_port": bp, "proto": proto})

    for d in infra_devs:
        me = d.sys_name or d.target
        for n in d.neighbors:
            kind = (
                "ap"
                if "wlan-ap" in n.capabilities
                else "router"
                if n.capabilities == ["router"]
                else "switch"
            )
            other = node(
                n.remote_name or name_by_ip.get(n.remote_mgmt, "") or n.remote_chassis, n.remote_mgmt, kind
            )
            link(me, n.local_if, other, n.remote_port, n.protocol)
    us = node("netcaliper", "", "us")
    for ln in neighbors[:1]:  # the switch we're plugged into (LLDP first)
        sw = node(ln.system_name or ln.chassis_id or ln.src_mac, (ln.mgmt_addresses or [""])[0], "switch")
        link(us, "", sw, ln.port_id or our_port or "", ln.protocol)
    for nd in nodes.values():  # inventory knows better than LLDP caps (a gateway advertising "bridge")
        cat = cat_by_ip.get(nd["ip"], "")
        if nd["kind"] != "us" and cat in INFRA:
            nd["kind"] = cat
    # No LLDP/CDP between two infrastructure boxes, but one's MAC is learned on the other's port:
    # an inferred link (drawn dashed). Seen: a switch whose LLDP table omits the router uplink.
    node_by_ip = {n["ip"]: k for k, n in nodes.items() if n["ip"]}
    linked = {frozenset((ln["a"], ln["b"])) for ln in links.values()}
    for h in inv:
        nid = node_by_ip.get(h.ip)
        if nid and h.switch in nodes and h.switch != nid and frozenset((h.switch, nid)) not in linked:
            link(h.switch, h.port, nid, "", "fdb")
            linked.add(frozenset((h.switch, nid)))
    ports: dict[str, dict[str, list[str]]] = {}
    infra = set(nodes)
    for h in inv:
        if h.switch and h.port and (h.name or h.ip) not in infra and h.ip not in node_by_ip:
            ports.setdefault(h.switch, {}).setdefault(h.port, []).append(h.ip)
    return {"nodes": list(nodes.values()), "links": list(links.values()), "ports": ports}


# ---------------------------------------------------------------- problems


def problems(
    duplicates: Iterable[dict[str, str]],
    devs: list[SnmpDevice],
    neighbors: list[Neighbor],
    link: LinkStatus | None,
    th: Thresholds,
) -> list[Problem]:
    out: list[Problem] = []
    for dup in duplicates:
        out.append(
            Problem(
                rule="discovery.dup_ip",
                severity="high",
                title="Duplicate IP address",
                subject=f"{dup['ip']} ({dup['macs']})",
            )
        )
    for n in neighbors:
        if (
            n.duplex
            and link
            and link.duplex in ("full", "half")
            and n.duplex.lower().startswith(("half", "full"))
        ):
            theirs = "half" if n.duplex.lower().startswith("half") else "full"
            if theirs != link.duplex:
                out.append(
                    Problem(
                        rule="wired.duplex_mismatch",
                        severity="medium",
                        title="Duplex mismatch",
                        subject=f"our port {link.duplex}, {n.system_name or n.src_mac} "
                        f"{n.port_id or ''} says {theirs} ({n.protocol.upper()})",
                    )
                )
    for d in devs:
        if not d.ok:
            continue
        sw = d.sys_name or d.target
        if d.default_community:
            out.append(
                Problem(
                    rule="snmp.default_community",
                    severity="low",
                    title="SNMP answers a default community",
                    subject=f"{sw} ({d.target})",
                )
            )
        for i in d.interfaces:
            if i.oper_up is False:
                if i.admin_up and i.fdb_macs:
                    out.append(
                        Problem(
                            rule="snmp.port_down",
                            severity="info",
                            title="Port down with learned MACs",
                            subject=f"{sw} {i.name}",
                        )
                    )
                continue
            if i.duplex == "half" and i.oper_up:
                out.append(
                    Problem(
                        rule="snmp.half_duplex",
                        severity="medium",
                        title="Port at half duplex",
                        subject=f"{sw} {i.name}",
                    )
                )
            if i.errors_per_min is not None and th.errors_per_min and i.errors_per_min >= th.errors_per_min:
                out.append(
                    Problem(
                        rule="snmp.if_errors",
                        severity="medium",
                        title="Interface errors",
                        subject=f"{sw} {i.name} ({i.errors_per_min:g}/min)",
                    )
                )
            if (
                i.discards_per_min is not None
                and th.discards_per_min
                and i.discards_per_min >= th.discards_per_min
            ):
                out.append(
                    Problem(
                        rule="snmp.if_discards",
                        severity="low",
                        title="Interface discards",
                        subject=f"{sw} {i.name} ({i.discards_per_min:g}/min)",
                    )
                )
            util = max(i.in_util_pct or 0, i.out_util_pct or 0)
            if util >= th.util_pct:
                out.append(
                    Problem(
                        rule="snmp.if_util",
                        severity="low",
                        title="High interface utilisation",
                        subject=f"{sw} {i.name} ({util:.0f} %)",
                    )
                )
    return out
