# SPDX-License-Identifier: GPL-3.0-only
"""Test-plane primitives: what wired/net modules may do on a test interface.

`RealNet` implements this inside the agent (test netns) with our own packet code; `MockNet`
simulates it so the whole AutoTest runs on x86 without hardware. Modules only orchestrate these
calls and report metrics — thresholds and pass/fail policy live in profiles.

All durations are milliseconds (float). Interfaces are passed by name *within the test netns*;
callers resolve them from the hardware registry by role/capability, never hard-code them.
"""

from __future__ import annotations

from typing import Literal, Protocol

from pydantic import BaseModel, Field

from .nmap import NmapOptions, NmapScan
from .snmp import Credentials


class LinkStatus(BaseModel):
    ifname: str
    carrier: bool
    speed_mbps: int | None = None
    duplex: Literal["full", "half", "unknown"] = "unknown"
    autoneg: bool | None = None
    advertised: list[str] = Field(default_factory=list)
    partner_advertised: list[str] = Field(default_factory=list)
    supported: list[str] = Field(default_factory=list)
    carrier_changes: int | None = None  # kernel flap counter since the device appeared
    link_up_ms: float | None = None  # time from admin-up to carrier (when we brought it up)
    mtu: int | None = None
    mac: str = ""


class DhcpOffer(BaseModel):
    server_id: str
    server_mac: str = ""
    yiaddr: str
    offer_ms: float


class Lease(BaseModel):
    ip: str
    prefixlen: int
    router: str | None = None
    dns: list[str] = Field(default_factory=list)
    domain: str | None = None
    lease_s: int | None = None
    server_id: str
    server_mac: str = ""
    offers: list[DhcpOffer] = Field(default_factory=list)  # every offer seen (rogue detection)
    discover_to_offer_ms: float
    request_to_ack_ms: float
    total_ms: float
    options: dict[str, str] = Field(default_factory=dict)  # raw-ish extras (ntp, mtu, …) for display


class DnsResult(BaseModel):
    server: str
    name: str
    rtype: str = "A"
    ok: bool
    answers: list[str] = Field(default_factory=list)
    rcode: str = ""
    ms: float | None = None
    error: str | None = None


class PingResult(BaseModel):
    target: str
    sent: int
    received: int
    rtt_min: float | None = None
    rtt_avg: float | None = None
    rtt_max: float | None = None
    jitter: float | None = None  # mean absolute difference of consecutive RTTs

    @property
    def loss_pct(self) -> float:
        return 100.0 * (self.sent - self.received) / self.sent if self.sent else 100.0


class ArpResult(BaseModel):
    ip: str
    mac: str | None
    ms: float | None


class ConnectResult(BaseModel):
    target: str
    ip: str | None = None
    port: int
    ok: bool
    dns_ms: float | None = None
    connect_ms: float | None = None
    tls_ms: float | None = None
    first_byte_ms: float | None = None
    total_ms: float | None = None
    status: int | None = None  # HTTP status / FTP reply code
    detail: str = ""
    error: str | None = None


class Neighbor(BaseModel):
    """A switch/neighbor announced via LLDP, CDP or EDP."""

    protocol: Literal["lldp", "cdp", "edp"]
    src_mac: str
    chassis_id: str | None = None
    system_name: str | None = None
    system_description: str | None = None
    port_id: str | None = None
    port_description: str | None = None
    platform: str | None = None
    mgmt_addresses: list[str] = Field(default_factory=list)
    native_vlan: int | None = None
    voice_vlan: int | None = None
    vlans: list[int] = Field(default_factory=list)
    capabilities: list[str] = Field(default_factory=list)
    poe: dict[str, str] = Field(default_factory=dict)  # LLDP-MED / 802.3at power, CDP power
    duplex: str | None = None
    ttl_s: int | None = None


class RouterAdvert(BaseModel):
    router: str  # link-local source
    router_mac: str = ""
    lifetime_s: int
    managed: bool  # M flag → DHCPv6 for addresses
    other: bool  # O flag → DHCPv6 for other config
    prefixes: list[str] = Field(default_factory=list)
    rdnss: list[str] = Field(default_factory=list)
    mtu: int | None = None
    ms: float | None = None


class Dhcp6Result(BaseModel):
    ok: bool
    server_duid: str | None = None
    addresses: list[str] = Field(default_factory=list)
    dns: list[str] = Field(default_factory=list)
    advertise_ms: float | None = None
    servers: int = 0
    error: str | None = None


class TlsFiles(BaseModel):
    """Cert-store files for EAP (paths resolved by core). ca_cert also validates PEAP/TTLS servers."""

    ca_cert: str | None = None
    client_cert: str | None = None
    private_key: str | None = None
    private_key_password: str | None = Field(None, repr=False)


class Dot1xResult(BaseModel):
    ok: bool
    method: str
    state: str  # final EAP/supplicant state
    auth_ms: float | None = None
    error: str | None = None


class CableResult(BaseModel):
    supported: bool
    pairs: list[dict[str, str | float | None]] = Field(default_factory=list)
    error: str | None = None


# ---------------------------------------------------------------- discovery


class HostSeen(BaseModel):
    """One host on the attached subnet, as discovery saw it (names/services are attacker-controlled text)."""

    ip: str
    mac: str = ""
    other_macs: list[str] = Field(default_factory=list)  # more than one MAC answered for this IP
    rtt_ms: float | None = None
    ttl: int | None = None  # from an ICMP echo reply (OS hint: 64 Linux/macOS, 128 Windows, 255 network gear)
    names: dict[str, str] = Field(default_factory=dict)  # source (mdns, nbns, ptr, ssdp, dhcp) -> name
    services: list[str] = Field(default_factory=list)  # mDNS service types, e.g. "_ipp._tcp"
    ssdp: dict[str, str] = Field(
        default_factory=dict
    )  # server, device_type, manufacturer, model, friendly_name
    nbns: dict[str, str] = Field(default_factory=dict)  # workgroup, user-less flags (no user names kept)
    sources: list[str] = Field(default_factory=list)  # arp, icmp, mdns, ssdp, nbns, snmp-arp, snmp-fdb
    via_router: bool = False  # learned from a router's ARP table over SNMP; never probed


class HostScanConfig(BaseModel):
    max_prefix: int = 22  # refuse to sweep anything larger than this
    rate_pps: int = 200
    arp_wait_s: float = 2.0
    icmp: bool = True
    mdns_s: float = 3.0
    ssdp_s: float = 3.0
    nbns: bool = True
    ptr: bool = True
    ssdp_fetch: bool = True  # read each device's UPnP description (≤ 64 KiB, local subnet only)


class HostScan(BaseModel):
    subnet: str
    hosts: list[HostSeen] = Field(default_factory=list)
    duplicates: list[dict[str, str]] = Field(default_factory=list)  # {ip, macs}
    sweep_ms: float = 0.0
    errors: list[str] = Field(default_factory=list)


class SnmpInterface(BaseModel):
    index: int
    name: str = ""
    descr: str = ""
    alias: str = ""
    type: int | None = None
    speed_mbps: float | None = None
    mac: str = ""
    admin_up: bool | None = None
    oper_up: bool | None = None
    duplex: Literal["full", "half", "unknown"] | None = None
    pvid: int | None = None
    in_octets: int | None = None
    out_octets: int | None = None
    in_errors: int | None = None
    out_errors: int | None = None
    in_discards: int | None = None
    out_discards: int | None = None
    in_util_pct: float | None = None  # from two polls
    out_util_pct: float | None = None
    errors_per_min: float | None = None  # in + out errors
    discards_per_min: float | None = None
    fdb_macs: int = 0  # MAC addresses learned on this port


class SnmpNeighbor(BaseModel):
    protocol: Literal["lldp", "cdp"]
    local_if: str
    remote_name: str = ""
    remote_port: str = ""
    remote_chassis: str = ""
    remote_mgmt: str = ""
    remote_platform: str = ""
    capabilities: list[str] = Field(default_factory=list)


class SnmpDevice(BaseModel):
    target: str
    ok: bool
    error: str | None = None
    credential: str = ""  # label of the credential that worked (never the secret)
    version: str = ""
    default_community: bool = False  # answered to "public"/"private"
    sys_name: str = ""
    sys_descr: str = ""
    sys_object_id: str = ""
    sys_location: str = ""
    uptime_s: int | None = None
    services: int | None = None  # sysServices bit mask (2 = bridge, 4 = router)
    interfaces: list[SnmpInterface] = Field(default_factory=list)
    neighbors: list[SnmpNeighbor] = Field(default_factory=list)
    fdb: list[dict[str, str | int]] = Field(default_factory=list)  # {mac, port, vlan}
    arp: list[dict[str, str]] = Field(default_factory=list)  # {ip, mac, if}
    vlans: dict[str, str] = Field(default_factory=dict)  # vid -> name
    rate_interval_s: float | None = None
    requests: int = 0
    truncated: list[str] = Field(default_factory=list)  # tables cut at the row cap


class SnmpPollConfig(BaseModel):
    rate_interval_s: float = 10.0  # second counter poll for utilisation/error rates (0 = skip)
    timeout_s: float = 1.5
    retries: int = 1
    max_rows: int = 2000
    concurrency: int = 4


class ReachProbe(BaseModel):
    """One segmentation probe: TCP connect to target:port, or ICMP echo when port is None."""

    target: str
    port: int | None = Field(None, ge=1, le=65535)


class ReachResult(BaseModel):
    target: str
    port: int | None = None
    reachable: bool
    ms: float | None = None
    detail: str = ""  # "refused" (reachable: something answered), "timeout", "unreachable", …


class TestNet(Protocol):
    """Implemented by RealNet (agent) and MockNet. See module docstring."""

    async def link_status(self, ifname: str) -> LinkStatus: ...
    async def link_up(self, ifname: str, timeout_s: float = 10.0) -> LinkStatus: ...
    async def link_bounce(self, ifname: str, times: int, period_s: float) -> int: ...
    async def dhcp(self, ifname: str, collect_s: float = 2.0, timeout_s: float = 10.0) -> Lease: ...
    async def apply_lease(self, ifname: str, lease: Lease) -> None: ...
    async def release(self, ifname: str) -> None: ...
    async def dns(self, server: str, name: str, rtype: str = "A", timeout_s: float = 3.0) -> DnsResult: ...
    async def arp(self, ifname: str, ip: str, timeout_s: float = 2.0) -> ArpResult: ...
    async def ping(
        self, ifname: str, target: str, count: int = 5, interval_s: float = 0.2, timeout_s: float = 1.0
    ) -> PingResult: ...
    async def tcp(self, target: str, port: int, dns: list[str], timeout_s: float = 5.0) -> ConnectResult: ...
    async def http(self, url: str, dns: list[str], timeout_s: float = 10.0) -> ConnectResult: ...
    async def ftp(
        self,
        target: str,
        dns: list[str],
        user: str = "anonymous",
        password: str = "",
        timeout_s: float = 10.0,
    ) -> ConnectResult: ...
    async def listen_neighbors(self, ifname: str, duration_s: float) -> list[Neighbor]: ...
    async def router_solicit(self, ifname: str, timeout_s: float = 4.0) -> list[RouterAdvert]: ...
    async def dhcp6(self, ifname: str, timeout_s: float = 5.0) -> Dhcp6Result: ...
    async def vlan_add(self, ifname: str, vid: int) -> str: ...
    async def vlan_del(self, ifname: str) -> None: ...
    async def dot1x(
        self,
        ifname: str,
        method: str,
        identity: str,
        password: str | None,
        timeout_s: float = 30.0,
        tls: TlsFiles | None = None,
    ) -> Dot1xResult: ...
    async def cable_test(self, ifname: str) -> CableResult: ...
    async def discover_hosts(self, ifname: str, lease: Lease, cfg: HostScanConfig) -> HostScan: ...
    async def snmp_poll(
        self, ifname: str, targets: list[str], creds: list[Credentials], nets: list[str], cfg: SnmpPollConfig
    ) -> list[SnmpDevice]: ...
    async def nmap(
        self, ifname: str, targets: list[str], opts: NmapOptions, timeout_s: float
    ) -> tuple[NmapScan, bytes]: ...
    async def source_add(self, ifname: str, lease: Lease, targets: list[str]) -> None: ...
    async def reach(
        self, ifname: str, src_ip: str, probes: list[ReachProbe], timeout_s: float = 3.0
    ) -> list[ReachResult]: ...
