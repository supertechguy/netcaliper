# SPDX-License-Identifier: GPL-3.0-only
"""What we read from an SNMP agent, and how: MIB-II system + interfaces (IF-MIB), EtherLike duplex,
BRIDGE/Q-BRIDGE forwarding tables and VLANs, LLDP-MIB and CISCO-CDP-MIB neighbours, the IP-MIB ARP
table. Read-only walks of named columns, each capped; two counter polls give utilisation and error
rates. Everything here is a pure function of a `SnmpClient`, so MockNet runs it against `Responder`.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable

from .base import SnmpDevice, SnmpInterface, SnmpNeighbor, SnmpPollConfig
from .snmp import Credentials, SnmpClient, SnmpError, SnmpTimeout, Transport, Value

SYS = "1.3.6.1.2.1.1"
SYS_OIDS = {
    "descr": f"{SYS}.1.0",
    "object_id": f"{SYS}.2.0",
    "uptime": f"{SYS}.3.0",
    "name": f"{SYS}.5.0",
    "location": f"{SYS}.6.0",
    "services": f"{SYS}.7.0",
}
IF = "1.3.6.1.2.1.2.2.1"
IFX = "1.3.6.1.2.1.31.1.1.1"
IF_COLS = {
    "descr": f"{IF}.2",
    "type": f"{IF}.3",
    "speed": f"{IF}.5",
    "mac": f"{IF}.6",
    "admin": f"{IF}.7",
    "oper": f"{IF}.8",
    "name": f"{IFX}.1",
    "high_speed": f"{IFX}.15",
    "alias": f"{IFX}.18",
}
COUNTERS = {
    "in_octets": (f"{IFX}.6", f"{IF}.10"),  # HC first, 32-bit fallback
    "out_octets": (f"{IFX}.10", f"{IF}.16"),
    "in_discards": (f"{IF}.13",),
    "in_errors": (f"{IF}.14",),
    "out_discards": (f"{IF}.19",),
    "out_errors": (f"{IF}.20",),
}
DUPLEX = "1.3.6.1.2.1.10.7.2.1.19"  # dot3StatsDuplexStatus: 1 unknown, 2 half, 3 full
BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
TP_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
Q_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
Q_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
Q_VLAN_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"
LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"
LLDP_LOC_PORT_DESC = "1.0.8802.1.1.2.1.3.7.1.4"
LLDP_REM = "1.0.8802.1.1.2.1.4.1.1"
LLDP_REM_MAN = "1.0.8802.1.1.2.1.4.2.1.3"  # lldpRemManAddrIfSubtype (any column works for the index)
CDP_CACHE = "1.3.6.1.4.1.9.9.23.1.2.1.1"
ARP = "1.3.6.1.2.1.4.22.1.2"  # ipNetToMediaPhysAddress
LLDP_CAP_BITS = ["other", "repeater", "bridge", "wlan-ap", "router", "telephone", "docsis", "station"]
CDP_CAP_BITS = {0x01: "router", 0x02: "bridge", 0x08: "switch", 0x10: "host", 0x40: "repeater", 0x80: "phone"}
MAX_FDB, MAX_ARP = 1024, 1024


def _s(v: Value) -> str:
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="replace").strip("\x00").strip()
    return "" if v is None else str(v)


def _mac(v: Value) -> str:
    return ":".join(f"{b:02x}" for b in v) if isinstance(v, bytes) and len(v) == 6 else ""


def _i(v: Value) -> int | None:
    return v if isinstance(v, int) else None


def _suffix(oid: str, root: str) -> list[int]:
    return [int(x) for x in oid[len(root) + 1 :].split(".")] if oid.startswith(root + ".") else []


async def _col(c: SnmpClient, root: str, cap: int, truncated: list[str]) -> dict[str, Value]:
    """Walk one column: index suffix ("1", "3.7.2"…) -> value."""
    rows = await c.walk(root, cap)
    if len(rows) >= cap:
        truncated.append(root)
    return {o[len(root) + 1 :]: v for o, _, v in rows}


async def _counters(c: SnmpClient, cap: int, truncated: list[str]) -> dict[str, dict[int, int]]:
    out: dict[str, dict[int, int]] = {}
    for name, roots in COUNTERS.items():
        for root in roots:
            col = await _col(c, root, cap, truncated)
            vals = {int(k): v for k, v in col.items() if isinstance(v, int) and k.isdigit()}
            if vals:
                out[name] = vals
                out[name + "_wrap"] = {0: 2**64 if root.startswith(IFX) else 2**32}
                break
    return out


def _bits(v: Value, names: list[str]) -> list[str]:
    if not isinstance(v, bytes) or not v:
        return []
    return [n for i, n in enumerate(names) if i < 8 and v[0] & (0x80 >> i)]


async def read_device(c: SnmpClient, target: str, cfg: SnmpPollConfig) -> SnmpDevice:
    """Full read of one agent the client already reaches."""
    cap = cfg.max_rows
    trunc: list[str] = []
    sysv = await c.get(list(SYS_OIDS.values()))
    sv = {k: sysv.get(o, (0, None))[1] for k, o in SYS_OIDS.items()}
    dev = SnmpDevice(
        target=target,
        ok=True,
        credential=c.creds.label,
        version=c.creds.version,
        default_community=c.creds.is_default_community,
        sys_name=_s(sv["name"]),
        sys_descr=_s(sv["descr"])[:300],
        sys_object_id=_s(sv["object_id"]),
        sys_location=_s(sv["location"])[:120],
        uptime_s=(sv["uptime"] // 100) if isinstance(sv["uptime"], int) else None,
        services=_i(sv["services"]),
    )

    cols = {k: await _col(c, root, cap, trunc) for k, root in IF_COLS.items()}
    duplex = await _col(c, DUPLEX, cap, trunc)
    ifs: dict[int, SnmpInterface] = {}
    for idx_s in set(cols["descr"]) | set(cols["name"]):
        if not idx_s.isdigit():
            continue
        idx = int(idx_s)
        hs, sp = _i(cols["high_speed"].get(idx_s)), _i(cols["speed"].get(idx_s))
        d = _i(duplex.get(idx_s))
        ifs[idx] = SnmpInterface(
            index=idx,
            name=_s(cols["name"].get(idx_s)) or _s(cols["descr"].get(idx_s)),
            descr=_s(cols["descr"].get(idx_s))[:120],
            alias=_s(cols["alias"].get(idx_s))[:120],
            type=_i(cols["type"].get(idx_s)),
            speed_mbps=float(hs) if hs else (sp / 1e6 if sp else None),
            mac=_mac(cols["mac"].get(idx_s)),
            admin_up=None if (a := _i(cols["admin"].get(idx_s))) is None else a == 1,
            oper_up=None if (o := _i(cols["oper"].get(idx_s))) is None else o == 1,
            duplex={2: "half", 3: "full", 1: "unknown"}.get(d) if d is not None else None,
        )

    # counters (two polls → rates)
    first = await _counters(c, cap, trunc)
    t0 = time.monotonic()
    for name, vals in first.items():
        if not name.endswith("_wrap"):
            for idx, count in vals.items():
                if idx in ifs:
                    setattr(ifs[idx], name, count)
    if cfg.rate_interval_s > 0 and ifs:
        await asyncio.sleep(cfg.rate_interval_s)
        second = await _counters(c, cap, trunc)
        dt = time.monotonic() - t0
        dev.rate_interval_s = round(dt, 1)

        def delta(name: str, idx: int) -> int | None:
            a, b = first.get(name, {}).get(idx), second.get(name, {}).get(idx)
            if a is None or b is None:
                return None
            wrap = first.get(name + "_wrap", {0: 2**32})[0]
            return (b - a) % wrap

        for idx, itf in ifs.items():
            bps = (itf.speed_mbps or 0) * 1e6
            if bps:
                for side in ("in", "out"):
                    dv = delta(f"{side}_octets", idx)
                    if dv is not None:
                        setattr(itf, f"{side}_util_pct", round(min(100.0, dv * 8 / dt / bps * 100), 2))
            errs = [delta("in_errors", idx), delta("out_errors", idx)]
            disc = [delta("in_discards", idx), delta("out_discards", idx)]
            if any(e is not None for e in errs):
                itf.errors_per_min = round(sum(e or 0 for e in errs) / dt * 60, 1)
            if any(e is not None for e in disc):
                itf.discards_per_min = round(sum(e or 0 for e in disc) / dt * 60, 1)

    # bridge: port -> ifIndex, FDB, PVID, VLAN names
    port_if = {
        int(k): v
        for k, v in (await _col(c, BASE_PORT_IFINDEX, cap, trunc)).items()
        if k.isdigit() and isinstance(v, int)
    }

    def if_name(port: int) -> str:
        idx = port_if.get(port, port)
        return ifs[idx].name if idx in ifs else str(port)

    fdb: list[dict[str, str | int]] = []
    qfdb = await _col(c, Q_FDB_PORT, cap, trunc)
    for k, v in qfdb.items():
        qi = [int(x) for x in k.split(".")]
        if len(qi) == 7 and isinstance(v, int) and v:
            fdb.append({"mac": ":".join(f"{b:02x}" for b in qi[1:]), "port": if_name(v), "vlan": qi[0]})
    if not fdb:
        for k, v in (await _col(c, TP_FDB_PORT, cap, trunc)).items():
            ti = [int(x) for x in k.split(".")]
            if len(ti) == 6 and isinstance(v, int) and v:
                fdb.append({"mac": ":".join(f"{b:02x}" for b in ti), "port": if_name(v), "vlan": 0})
    per_port: dict[str, int] = {}
    for e in fdb:
        per_port[str(e["port"])] = per_port.get(str(e["port"]), 0) + 1
    for itf in ifs.values():
        itf.fdb_macs = per_port.get(itf.name, 0)
    if len(fdb) > MAX_FDB:
        trunc.append("fdb")
    dev.fdb = fdb[:MAX_FDB]
    for k, v in (await _col(c, Q_PVID, cap, trunc)).items():
        if k.isdigit() and isinstance(v, int):
            idx = port_if.get(int(k), int(k))
            if idx in ifs:
                ifs[idx].pvid = v
    dev.vlans = {k: _s(v) for k, v in (await _col(c, Q_VLAN_NAME, cap, trunc)).items() if k.isdigit()}

    # neighbours
    loc_desc = await _col(c, LLDP_LOC_PORT_DESC, cap, trunc)
    loc_id = await _col(c, LLDP_LOC_PORT_ID, cap, trunc)
    names_by_if = {i.name for i in ifs.values()}

    def lldp_local(port: int) -> str:
        for cand in (_s(loc_id.get(str(port))), _s(loc_desc.get(str(port)))):
            if cand in names_by_if:
                return cand
        return if_name(port)

    rem: dict[tuple[int, int, int], dict[int, Value]] = {}
    for col in (5, 6, 7, 8, 9, 10, 12):
        for k, v in (await _col(c, f"{LLDP_REM}.{col}", cap, trunc)).items():
            ri = [int(x) for x in k.split(".")]
            if len(ri) == 3:
                rem.setdefault((ri[0], ri[1], ri[2]), {})[col] = v
    mgmt: dict[tuple[int, int], str] = {}
    for k in await _col(c, LLDP_REM_MAN, cap, trunc):
        mi = [int(x) for x in k.split(".")]
        if len(mi) >= 9 and mi[3] == 1 and mi[4] == 4:  # ipv4, 4 octets
            mgmt[(mi[1], mi[2])] = ".".join(map(str, mi[5:9]))
    for (_, lport, ridx), r in sorted(rem.items()):
        chassis = r.get(5)
        dev.neighbors.append(
            SnmpNeighbor(
                protocol="lldp",
                local_if=lldp_local(lport),
                remote_name=_s(r.get(9))[:120],
                # port id subtype 3 = MAC address; everything else is text (ifName, ifAlias, local…)
                remote_port=((_mac(r.get(7)) if r.get(6) == 3 else _s(r.get(7))) or _s(r.get(8)))[:64],
                remote_chassis=_mac(chassis) or _s(chassis)[:64],
                remote_mgmt=mgmt.get((lport, ridx), ""),
                remote_platform=_s(r.get(10))[:200],
                capabilities=_bits(r.get(12), LLDP_CAP_BITS),
            )
        )
    cdp: dict[tuple[int, int], dict[int, Value]] = {}
    for col in (4, 6, 7, 8, 9):
        for k, v in (await _col(c, f"{CDP_CACHE}.{col}", cap, trunc)).items():
            ci = [int(x) for x in k.split(".")]
            if len(ci) == 2:
                cdp.setdefault((ci[0], ci[1]), {})[col] = v
    for (ifidx, _), r in sorted(cdp.items()):
        addr = r.get(4)
        caps_v = r.get(9)
        capmask = int.from_bytes(caps_v[-4:], "big") if isinstance(caps_v, bytes) and caps_v else 0
        dev.neighbors.append(
            SnmpNeighbor(
                protocol="cdp",
                local_if=ifs[ifidx].name if ifidx in ifs else str(ifidx),
                remote_name=_s(r.get(6))[:120],
                remote_port=_s(r.get(7))[:64],
                remote_mgmt=".".join(map(str, addr)) if isinstance(addr, bytes) and len(addr) == 4 else "",
                remote_platform=_s(r.get(8))[:120],
                capabilities=[n for bit, n in CDP_CAP_BITS.items() if capmask & bit],
            )
        )

    # router ARP table (hosts learned here are listed, never probed)
    for k, v in (await _col(c, ARP, cap, trunc)).items():
        ap = k.split(".")
        if len(ap) == 5 and _mac(v):
            aidx = int(ap[0])
            dev.arp.append(
                {"ip": ".".join(ap[1:]), "mac": _mac(v), "if": ifs[aidx].name if aidx in ifs else ap[0]}
            )
    if len(dev.arp) > MAX_ARP:
        trunc.append("arp")
        dev.arp = dev.arp[:MAX_ARP]

    dev.interfaces = [ifs[k] for k in sorted(ifs)]
    dev.truncated = sorted(set(trunc))
    dev.requests = c.requests
    return dev


TransportFactory = Callable[[str], Awaitable[Transport]]


async def poll_target(
    target: str, creds: list[Credentials], make_transport: TransportFactory, cfg: SnmpPollConfig
) -> SnmpDevice:
    """Try each credential in order (first that answers sysObjectID wins), then read the device."""
    errors: list[str] = []
    for cr in creds:
        try:
            tr = await make_transport(target)
        except PermissionError as e:
            return SnmpDevice(target=target, ok=False, error=str(e))
        client = SnmpClient(tr, cr, cfg.timeout_s, cfg.retries, cfg.max_rows)
        try:
            probe = await client.get([SYS_OIDS["object_id"]])
            if not probe:
                errors.append(f"{cr.label or cr.version}: no sysObjectID")
                continue
            return await read_device(client, target, cfg)
        except SnmpTimeout:
            errors.append(f"{cr.label or cr.version}: no response")
        except SnmpError as e:
            errors.append(f"{cr.label or cr.version}: {e}")
        finally:
            client.close()
    return SnmpDevice(target=target, ok=False, error="; ".join(errors) or "no credentials configured")


async def poll_all(
    targets: list[str], creds: list[Credentials], make_transport: TransportFactory, cfg: SnmpPollConfig
) -> list[SnmpDevice]:
    sem = asyncio.Semaphore(max(1, cfg.concurrency))

    async def one(t: str) -> SnmpDevice:
        async with sem:
            return await poll_target(t, creds, make_transport, cfg)

    return list(await asyncio.gather(*(one(t) for t in targets)))
