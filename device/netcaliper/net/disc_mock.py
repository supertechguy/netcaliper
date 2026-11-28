# SPDX-License-Identifier: GPL-3.0-only
"""A simulated LAN for discovery in mock mode: synthetic hosts on 192.168.1.0/24 plus SNMP agents
(router, two switches, an AP, a printer) served by the real SNMP code over `snmp.Responder`, so the
whole poll + MIB parsing path runs on x86. All names are invented; MAC prefixes are only there so
vendor lookup has something to find."""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Iterable

from .base import HostScan, HostScanConfig, HostSeen, Lease, SnmpDevice, SnmpPollConfig
from .snmp import (
    COUNTER32,
    COUNTER64,
    GAUGE32,
    INTEGER,
    OCTET_STRING,
    OID,
    TIMETICKS,
    Credentials,
    Responder,
    Value,
    check_destination,
    responder_transport,
)
from .snmpmib import (
    BASE_PORT_IFINDEX,
    CDP_CACHE,
    DUPLEX,
    IF,
    IFX,
    LLDP_LOC_PORT_ID,
    LLDP_REM,
    LLDP_REM_MAN,
    Q_FDB_PORT,
    Q_PVID,
    Q_VLAN_NAME,
    SYS,
    poll_all,
)

OUR_MAC = "00:05:1b:00:00:01"  # MockNet.link_status mac

# ip, mac, ttl, names, services, ssdp, nbns
HOSTS: list[dict[str, object]] = [
    {"ip": "192.168.1.1", "mac": "74:ac:b9:00:00:01", "ttl": 64, "ptr": "gw.lan"},
    {"ip": "192.168.1.2", "mac": "74:ac:b9:00:10:00", "ttl": 64, "ptr": "idf2-access-sw1.lan"},
    {"ip": "192.168.1.3", "mac": "74:ac:b9:00:20:00", "ttl": 64, "ptr": "core-sw1.lan"},
    {
        "ip": "192.168.1.20",
        "mac": "74:ac:b9:00:30:00",
        "ttl": 64,
        "mdns": "ap-lobby",
        "services": ["_ssh._tcp"],
    },
    {
        "ip": "192.168.1.30",
        "mac": "3c:2a:f4:00:00:30",
        "ttl": 60,
        "mdns": "office-printer",
        "services": ["_ipp._tcp", "_pdl-datastream._tcp", "_printer._tcp", "_http._tcp"],
    },
    {
        "ip": "192.168.1.40",
        "mac": "00:11:32:00:00:40",
        "ttl": 64,
        "mdns": "nas",
        "services": ["_smb._tcp", "_afpovertcp._tcp", "_http._tcp"],
        "nbns": {"name": "NAS", "workgroup": "WORKGROUP"},
        "ssdp": {
            "server": "Linux/4.4 UPnP/1.0 NAS/7.2",
            "device_type": "urn:schemas-upnp-org:device:Basic:1",
            "manufacturer": "Simulated NAS Co",
            "model": "DS-sim",
            "friendly_name": "nas",
        },
    },
    {
        "ip": "192.168.1.50",
        "mac": "a8:23:fe:00:00:50",
        "ttl": 64,
        "ssdp": {
            "server": "WebOS/6 UPnP/1.0",
            "device_type": "urn:schemas-upnp-org:device:MediaRenderer:1",
            "manufacturer": "Simulated TV",
            "model": "TV-sim",
            "friendly_name": "Living room TV",
        },
        "services": ["_airplay._tcp"],
    },
    {"ip": "192.168.1.60", "mac": "00:04:f2:00:00:60", "ttl": 64, "ptr": "desk-phone.lan"},
    {
        "ip": "192.168.1.70",
        "mac": "9c:8e:cd:00:00:70",
        "ttl": 64,
        "services": ["_rtsp._tcp"],
        "mdns": "cam-door",
    },
    {
        "ip": "192.168.1.80",
        "mac": "e4:5f:01:00:00:80",
        "ttl": 128,
        "nbns": {"name": "LAPTOP-SIM1", "workgroup": "WORKGROUP"},
    },
    {
        "ip": "192.168.1.81",
        "mac": "3e:61:9c:00:00:81",
        "ttl": 64,
        "mdns": "Phone",
        "services": ["_companion-link._tcp"],
    },
    {"ip": "192.168.1.90", "mac": "50:02:91:00:00:90", "ttl": 255},
    {
        "ip": "192.168.1.100",
        "mac": "f0:18:98:00:01:00",
        "ttl": 64,
        "mdns": "studio",
        "services": ["_ssh._tcp", "_smb._tcp", "_device-info._tcp"],
    },
]
DUP_MAC = "b8:27:eb:00:00:44"  # answers for .40 too when dup_ip is set


def scan(lease: Lease, cfg: HostScanConfig, dup_ip: bool) -> HostScan:
    net = ipaddress.IPv4Network(f"{lease.ip}/{lease.prefixlen}", strict=False)
    res = HostScan(
        subnet=str(net), sweep_ms=round(len(list(net.hosts())) / max(1, cfg.rate_pps) * 1000 + 2400, 1)
    )
    for i, h in enumerate(HOSTS):
        ip = str(h["ip"])
        if ipaddress.IPv4Address(ip) not in net:
            continue
        host = HostSeen(ip=ip, mac=str(h["mac"]), rtt_ms=round(0.4 + i * 0.07, 2), sources=["arp"])
        if cfg.icmp:
            host.ttl = int(h["ttl"])  # type: ignore[call-overload]
            host.sources.append("icmp")
        if h.get("mdns") and cfg.mdns_s > 0:
            host.names["mdns"] = str(h["mdns"])
            host.sources.append("mdns")
        if h.get("services") and cfg.mdns_s > 0:
            host.services = list(h["services"])  # type: ignore[call-overload]
        if h.get("ssdp") and cfg.ssdp_s > 0:
            host.ssdp = dict(h["ssdp"])  # type: ignore[call-overload]
            if not cfg.ssdp_fetch:
                host.ssdp = {"server": host.ssdp.get("server", "")}
            elif host.ssdp.get("friendly_name"):
                host.names["ssdp"] = host.ssdp["friendly_name"]
            host.sources.append("ssdp")
        if h.get("nbns") and cfg.nbns:
            host.nbns = dict(h["nbns"])  # type: ignore[call-overload]
            host.names["nbns"] = host.nbns["name"]
            host.sources.append("nbns")
        if h.get("ptr") and cfg.ptr:
            host.names["ptr"] = str(h["ptr"])
        if dup_ip and ip == "192.168.1.40":
            host.other_macs = [DUP_MAC]
            res.duplicates.append({"ip": ip, "macs": f"{host.mac}, {DUP_MAC}"})
        res.hosts.append(host)
    return res


# ---------------------------------------------------------------- SNMP agents


def _sys(name: str, descr: str, obj: str, services: int, location: str = "") -> dict[str, tuple[int, Value]]:
    return {
        f"{SYS}.1.0": (OCTET_STRING, descr.encode()),
        f"{SYS}.2.0": (OID, obj),
        f"{SYS}.3.0": (TIMETICKS, 123456789),
        f"{SYS}.5.0": (OCTET_STRING, name.encode()),
        f"{SYS}.6.0": (OCTET_STRING, location.encode()),
        f"{SYS}.7.0": (INTEGER, services),
    }


def _mac_oid(mac: str) -> str:
    return ".".join(str(int(x, 16)) for x in mac.split(":"))


class _LiveResponder(Responder):
    """Counters advance with wall time: octets at `rates[(ifindex, 'in'|'out')]` B/s, errors per s."""

    def __init__(self, mib: dict[str, tuple[int, Value]], rates: dict[str, float], **kw: object) -> None:
        super().__init__(mib, **kw)  # type: ignore[arg-type]
        self.rates = rates  # oid -> per-second increment
        self.t0 = time.monotonic()
        self.base = {o: mib[o][1] for o in rates}

    def handle(self, raw: bytes) -> bytes | None:
        dt = time.monotonic() - self.t0
        for o, rate in self.rates.items():
            tag, _ = self.mib[o]
            base = self.base[o]
            assert isinstance(base, int)
            wrap = 2**64 if tag == COUNTER64 else 2**32
            self.mib[o] = (tag, int(base + rate * dt) % wrap)
        return super().handle(raw)


def _switch(
    name: str,
    ports: list[tuple[str, int, str, bool]],  # (ifName, speed Mb/s, alias, up)
    fdb: dict[str, int],  # mac -> port number
    lldp: list[
        tuple[int, str, str, str, str, str, bytes]
    ],  # (local port, chassis mac, port id, sys name, mgmt ip, descr, caps)
    *,
    obj: str,
    descr: str,
    services: int = 6,
    half_duplex_ports: Iterable[int] = (),
    error_ports: Iterable[int] = (),
    busy_ports: Iterable[int] = (),
    cdp: list[tuple[int, str, str, str, str]] = (),  # type: ignore[assignment]  # (ifindex, dev id, port, platform, ip)
    vlans: dict[int, str] | None = None,
) -> tuple[dict[str, tuple[int, Value]], dict[str, float]]:
    mib = _sys(name, descr, obj, services, "Simulated building, IDF 2")
    rates: dict[str, float] = {}
    half, errs, busy = set(half_duplex_ports), set(error_ports), set(busy_ports)
    for i, (ifname, speed, alias, up) in enumerate(ports, start=1):
        mib |= {
            f"{IF}.2.{i}": (OCTET_STRING, f"{name} port {ifname}".encode()),
            f"{IF}.3.{i}": (INTEGER, 6),
            f"{IF}.5.{i}": (GAUGE32, min(speed * 1_000_000, 2**32 - 1)),
            f"{IF}.6.{i}": (OCTET_STRING, bytes.fromhex(f"74acb9{0x40 + i:02x}0000")),
            f"{IF}.7.{i}": (INTEGER, 1),
            f"{IF}.8.{i}": (INTEGER, 1 if up else 2),
            f"{IF}.10.{i}": (COUNTER32, 1000 * i),
            f"{IF}.13.{i}": (COUNTER32, 0),
            f"{IF}.14.{i}": (COUNTER32, 5 if i in errs else 0),
            f"{IF}.16.{i}": (COUNTER32, 2000 * i),
            f"{IF}.19.{i}": (COUNTER32, 0),
            f"{IF}.20.{i}": (COUNTER32, 0),
            f"{IFX}.1.{i}": (OCTET_STRING, ifname.encode()),
            f"{IFX}.6.{i}": (COUNTER64, 10**9 * i),
            f"{IFX}.10.{i}": (COUNTER64, 2 * 10**9 * i),
            f"{IFX}.15.{i}": (GAUGE32, speed),
            f"{IFX}.18.{i}": (OCTET_STRING, alias.encode()),
            f"{DUPLEX}.{i}": (INTEGER, 2 if i in half else 3),
            f"{BASE_PORT_IFINDEX}.{i}": (INTEGER, i),
            f"{Q_PVID}.{i}": (GAUGE32, 10),
            f"{LLDP_LOC_PORT_ID}.{i}": (OCTET_STRING, ifname.encode()),
        }
        if up:
            bps = speed * 1e6 / 8
            rates[f"{IFX}.6.{i}"] = bps * (0.9 if i in busy else 0.02)
            rates[f"{IFX}.10.{i}"] = bps * (0.85 if i in busy else 0.03)
            if i in errs:
                rates[f"{IF}.14.{i}"] = 4.0  # 240 errors/min
    for mac, port in fdb.items():
        mib[f"{Q_FDB_PORT}.10.{_mac_oid(mac)}"] = (INTEGER, port)
    for vid, vname in (vlans or {10: "data", 20: "voice"}).items():
        mib[f"{Q_VLAN_NAME}.{vid}"] = (OCTET_STRING, vname.encode())
    for k, (lport, chassis, rport, rname, mgmt, rdescr, caps) in enumerate(lldp, start=1):
        idx = f"0.{lport}.{k}"
        mib |= {
            f"{LLDP_REM}.4.{idx}": (INTEGER, 4),
            f"{LLDP_REM}.5.{idx}": (OCTET_STRING, bytes.fromhex(chassis.replace(":", ""))),
            f"{LLDP_REM}.6.{idx}": (INTEGER, 5),
            f"{LLDP_REM}.7.{idx}": (OCTET_STRING, rport.encode()),
            f"{LLDP_REM}.8.{idx}": (OCTET_STRING, rport.encode()),
            f"{LLDP_REM}.9.{idx}": (OCTET_STRING, rname.encode()),
            f"{LLDP_REM}.10.{idx}": (OCTET_STRING, rdescr.encode()),
            f"{LLDP_REM}.12.{idx}": (OCTET_STRING, caps),
        }
        if mgmt:
            mib[f"{LLDP_REM_MAN}.{idx}.1.4.{mgmt}"] = (INTEGER, 2)
    for ifidx, dev_id, rport, platform, ip in cdp:
        mib |= {
            f"{CDP_CACHE}.4.{ifidx}.1": (OCTET_STRING, bytes(int(x) for x in ip.split("."))),
            f"{CDP_CACHE}.6.{ifidx}.1": (OCTET_STRING, dev_id.encode()),
            f"{CDP_CACHE}.7.{ifidx}.1": (OCTET_STRING, rport.encode()),
            f"{CDP_CACHE}.8.{ifidx}.1": (OCTET_STRING, platform.encode()),
            f"{CDP_CACHE}.9.{ifidx}.1": (OCTET_STRING, b"\x00\x00\x00\x01"),  # router
        }
    return mib, rates


BRIDGE, ROUTER, AP_CAP = b"\x20", b"\x28", b"\x10"  # LLDP cap bits: bridge, bridge+router, wlan-ap


class MockSnmp:
    """The simulated SNMP agents. Switches and the router take community "netlab" (and the v3 user
    "ncal" with SHA-256/AES); the printer also answers the default "public"."""

    V3 = Credentials(
        version="3",
        user="ncal",
        auth="sha256",
        auth_password="sim-auth-pass",  # noqa: S106 - simulated agent
        priv="aes",
        priv_password="sim-priv-pass",  # noqa: S106 - simulated agent
    )

    def __init__(
        self, *, port_errors: bool = False, duplex_mismatch: bool = False, v3_only: bool = False
    ) -> None:
        comm = () if v3_only else ("netlab",)
        hosts = {str(h["ip"]): str(h["mac"]) for h in HOSTS}
        access_fdb = {
            OUR_MAC: 7,
            hosts["192.168.1.20"]: 3,
            hosts["192.168.1.30"]: 5,
            hosts["192.168.1.60"]: 8,
            hosts["192.168.1.80"]: 9,
            hosts["192.168.1.81"]: 3,
            hosts["192.168.1.1"]: 1,
            hosts["192.168.1.40"]: 1,
            hosts["192.168.1.100"]: 10,
            hosts["192.168.1.70"]: 4,
        }
        access_ports = [
            ("gi1/0/1", 1000, "uplink core-sw1", True),
            ("gi1/0/2", 1000, "", False),
            ("gi1/0/3", 1000, "AP lobby", True),
            ("gi1/0/4", 100, "door camera", True),
            ("gi1/0/5", 100, "printer", True),
            ("gi1/0/6", 1000, "", False),
            ("gi1/0/7", 1000, "Desk 2-114", True),
            ("gi1/0/8", 100, "phone 2-115", True),
            ("gi1/0/9", 1000, "Desk 2-116", True),
            ("gi1/0/10", 1000, "Desk 2-117", True),
        ]
        a_mib, a_rates = _switch(
            "idf2-access-sw1",
            access_ports,
            access_fdb,
            [
                (
                    1,
                    "74:ac:b9:00:20:00",
                    "te1/1/4",
                    "core-sw1",
                    "192.168.1.3",
                    "Simulated core switch",
                    ROUTER,
                ),
                (3, "74:ac:b9:00:30:00", "uplink", "ap-lobby", "192.168.1.20", "Simulated AP", AP_CAP),
            ],
            obj="1.3.6.1.4.1.41112.1.6",
            descr="Simulated switch 48P PoE+",
            half_duplex_ports=[5] if duplex_mismatch else [],
            error_ports=[5] if port_errors else [],
        )
        core_ports = [
            ("te1/1/1", 10000, "uplink router", True),
            ("te1/1/2", 10000, "", False),
            ("te1/1/3", 10000, "NAS", True),
            ("te1/1/4", 10000, "idf2-access-sw1", True),
        ]
        core_fdb = {hosts["192.168.1.1"]: 1, hosts["192.168.1.40"]: 3, OUR_MAC: 4, hosts["192.168.1.2"]: 4}
        c_mib, c_rates = _switch(
            "core-sw1",
            core_ports,
            core_fdb,
            [
                (
                    4,
                    "74:ac:b9:00:10:00",
                    "gi1/0/1",
                    "idf2-access-sw1",
                    "192.168.1.2",
                    "Simulated switch 48P PoE+",
                    BRIDGE,
                )
            ],
            obj="1.3.6.1.4.1.41112.1.6",
            descr="Simulated core switch",
            services=78,
            busy_ports=[1],
            cdp=[(1, "gw", "lan", "Simulated router", "192.168.1.1")],
        )
        r_mib, r_rates = _switch(
            "gw",
            [("wan", 1000, "WAN", True), ("lan", 1000, "LAN", True)],
            {},
            [],
            obj="1.3.6.1.4.1.41112.1.5",
            descr="Simulated router",
            services=76,
        )
        arp_rows = {
            f"1.3.6.1.2.1.4.22.1.2.2.{ip}": (OCTET_STRING, bytes.fromhex(m.replace(":", "")))
            for ip, m in hosts.items()
            if ip != "192.168.1.1"
        }
        arp_rows["1.3.6.1.2.1.4.22.1.2.2.192.168.20.31"] = (OCTET_STRING, bytes.fromhex("0004f2000131"))
        r_mib |= arp_rows
        ap_mib = _sys("ap-lobby", "Simulated AP", "1.3.6.1.4.1.41112.1.3", 2)
        pr_mib = _sys("office-printer", "Simulated laser printer", "1.3.6.1.4.1.2435.2.3.9.1", 72)
        self.agents: dict[str, Responder] = {
            "192.168.1.1": _LiveResponder(r_mib, r_rates, communities=comm, v3_users=[self.V3]),
            "192.168.1.2": _LiveResponder(a_mib, a_rates, communities=comm, v3_users=[self.V3]),
            "192.168.1.3": _LiveResponder(c_mib, c_rates, communities=comm, v3_users=[self.V3]),
            "192.168.1.20": Responder(ap_mib, communities=comm, v3_users=[self.V3]),
            "192.168.1.30": Responder(pr_mib, communities=("public", "netlab")),
        }

    async def poll(
        self, targets: list[str], creds: list[Credentials], nets: list[str], cfg: SnmpPollConfig
    ) -> list[SnmpDevice]:
        async def make(target: str):  # type: ignore[no-untyped-def]
            check_destination(target, nets)  # same rule as the agent's UDP transport
            agent = self.agents.get(target)
            if agent is None:

                async def silent(data: bytes, timeout_s: float) -> bytes | None:
                    return None

                return silent
            return responder_transport(agent)

        return await poll_all(targets, creds, make, cfg)
