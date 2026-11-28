# SPDX-License-Identifier: GPL-3.0-only
"""Host discovery on the directly attached subnet (runs in the agent, test netns).

* ARP sweep (rate-limited) on an AF_PACKET socket; every ARP frame heard also counts (passive), and
  more than one MAC answering for an IP is recorded as a duplicate.
* ICMP echo, once per responder, for RTT and the reply TTL (an OS hint).
* mDNS: DNS-SD service enumeration (legacy unicast queries, RFC 6762 §6.7) plus a reverse PTR to
  each host; SSDP M-SEARCH + the UPnP description (≤ 64 KiB, the responder's own address only);
  NetBIOS node status (computer name + workgroup; per-user names are dropped); reverse DNS against
  the DHCP-learned servers.

Nothing outside the attached subnet is ever sent to, the sweep is capped (`max_prefix`), and every
name/description string is treated as untrusted text (length-capped here, escaped in the UI).
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import os
import random
import re
import socket
import struct
import time

import dpkt

from .base import HostScan, HostScanConfig, HostSeen, Lease
from .ip4 import arp_request, echo_request
from .packets import ETH_P_ARP, RawSocket, mac_str, now_ms

MDNS = ("224.0.0.251", 5353)
SSDP = ("239.255.255.250", 1900)
MAX_TEXT = 80
MAX_DESC = 64 * 1024


def _clean(s: str, n: int = MAX_TEXT) -> str:
    return "".join(ch for ch in s if ch.isprintable()).strip()[:n]


def scan_subnet(lease: Lease, max_prefix: int) -> tuple[ipaddress.IPv4Network, str | None]:
    """The block to sweep: the lease's subnet, or the /max_prefix around our address if larger."""
    net = ipaddress.IPv4Network(f"{lease.ip}/{lease.prefixlen}", strict=False)
    if net.prefixlen >= max_prefix:
        return net, None
    sub = ipaddress.IPv4Network(f"{lease.ip}/{max_prefix}", strict=False)
    return sub, f"subnet {net} is larger than /{max_prefix}; swept {sub} around our address"


# ---------------------------------------------------------------- UDP helpers


class _Collect(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.got: list[tuple[str, bytes]] = []

    def datagram_received(self, data: bytes, addr: tuple[str | int, int]) -> None:
        if len(self.got) < 5000:
            self.got.append((str(addr[0]), data))


async def udp_batch(
    ifname: str,
    sends: list[tuple[str, int, bytes]],
    collect_s: float,
    rate_pps: int = 200,
    multicast: bool = False,
) -> list[tuple[str, bytes]]:
    """Send datagrams from one ephemeral socket bound to `ifname`; collect replies for `collect_s`."""
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
    if multicast:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    sock.setblocking(False)
    sock.bind(("0.0.0.0", 0))  # noqa: S104 - bound to the test interface above
    tr, proto = await loop.create_datagram_endpoint(_Collect, sock=sock)
    try:
        gap = 1.0 / max(1, rate_pps)
        for ip, port, payload in sends:
            with contextlib.suppress(OSError):
                tr.sendto(payload, (ip, port))
            await asyncio.sleep(gap)
        await asyncio.sleep(collect_s)
        return proto.got
    finally:
        tr.close()


# ---------------------------------------------------------------- ARP + ICMP


async def arp_sweep(
    ifname: str, src_mac: str, src_ip: str, net: ipaddress.IPv4Network, rate_pps: int, wait_s: float
) -> tuple[dict[str, dict[str, float | None]], float]:
    """ip -> {mac: rtt_ms}. Replies and any other ARP traffic heard (gratuitous, requests) count."""
    seen: dict[str, dict[str, float | None]] = {}
    sent_at: dict[str, float] = {}
    t0 = now_ms()
    with RawSocket(ifname, ETH_P_ARP) as sock:

        async def rx() -> None:
            while True:
                frame = await sock.recv(3600)
                if frame is None:
                    continue
                try:
                    a = dpkt.ethernet.Ethernet(frame).data
                except (dpkt.UnpackError, struct.error):
                    continue
                if not isinstance(a, dpkt.arp.ARP) or len(a.spa) != 4:
                    continue
                ip, mac = socket.inet_ntoa(a.spa), mac_str(a.sha)
                if ip == src_ip or ip == "0.0.0.0" or mac == src_mac.lower():  # noqa: S104 - ARP probe source
                    continue
                if ipaddress.IPv4Address(ip) not in net:
                    continue
                rtt = (
                    round(now_ms() - sent_at[ip], 2)
                    if a.op == dpkt.arp.ARP_OP_REPLY and ip in sent_at
                    else None
                )
                prev = seen.setdefault(ip, {}).get(mac)
                seen[ip][mac] = rtt if prev is None else prev

        reader = asyncio.create_task(rx())
        try:
            gap = 1.0 / max(1, rate_pps)
            for host in net.hosts():
                ip = str(host)
                if ip == src_ip:
                    continue
                sent_at[ip] = now_ms()
                with contextlib.suppress(OSError):
                    sock.send(arp_request(src_mac, src_ip, ip))
                await asyncio.sleep(gap)
            await asyncio.sleep(wait_s)
        finally:
            reader.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await reader
    return seen, round(now_ms() - t0, 1)


async def icmp_ttls(
    ifname: str, ips: list[str], timeout_s: float = 1.5, rate_pps: int = 200
) -> dict[str, tuple[float, int]]:
    """One echo per host: ip -> (rtt ms, reply TTL)."""
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
    sock.setblocking(False)
    ident = (os.getpid() ^ random.getrandbits(16)) & 0xFFFF
    seqs = {ip: i + 1 for i, ip in enumerate(ips)}
    by_seq = {v: k for k, v in seqs.items()}
    sent: dict[str, float] = {}
    out: dict[str, tuple[float, int]] = {}

    async def rx() -> None:
        while True:
            data = await loop.sock_recv(sock, 2048)
            ihl = (data[0] & 0x0F) * 4
            if len(data) < ihl + 8:
                continue
            typ, _, _, rid, rseq = struct.unpack("!BBHHH", data[ihl : ihl + 8])
            ip = by_seq.get(rseq)
            if typ == 0 and rid == ident and ip and ip in sent and ip not in out:
                out[ip] = (round(now_ms() - sent[ip], 2), data[8])

    reader = asyncio.create_task(rx())
    try:
        for ip, seq in seqs.items():
            sent[ip] = now_ms()
            with contextlib.suppress(OSError):
                await loop.sock_sendto(sock, echo_request(ident, seq & 0xFFFF, b"netcaliper-disc"), (ip, 0))
            await asyncio.sleep(1.0 / max(1, rate_pps))
        await asyncio.sleep(timeout_s)
    finally:
        reader.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await reader
        sock.close()
    return out


# ---------------------------------------------------------------- mDNS


def _rev(ip: str) -> str:
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def dns_q(name: str, qtype: int, qid: int = 0, rd: bool = False) -> bytes:
    return bytes(
        dpkt.dns.DNS(id=qid, op=dpkt.dns.DNS_RD if rd else 0, qd=[dpkt.dns.DNS.Q(name=name, type=qtype)])
    )


def parse_mdns(src: str, data: bytes, hosts: dict[str, dict[str, set[str] | str]]) -> list[str]:
    """Fold one mDNS answer into hosts[ip] = {"name": str, "services": set}; return service types seen."""
    try:
        r = dpkt.dns.DNS(data)
    except (dpkt.UnpackError, struct.error, IndexError, ValueError):  # ValueError: non-UTF-8 label
        return []
    types: list[str] = []
    h = hosts.setdefault(src, {"services": set()})
    svcs = h["services"]
    assert isinstance(svcs, set)
    for rr in [*r.an, *r.ar]:
        name = rr.name.rstrip(".")
        if rr.type == dpkt.dns.DNS_PTR:
            target = rr.ptrname.rstrip(".")
            if name == "_services._dns-sd._udp.local":
                t = target.removesuffix(".local")
                if re.fullmatch(r"_[A-Za-z0-9-]{1,30}\._(tcp|udp)", t):
                    types.append(t)
                    svcs.add(t)
            elif name.endswith(".in-addr.arpa"):
                h["name"] = _clean(target.removesuffix(".local"))
            else:
                t = name.removesuffix(".local")
                if re.fullmatch(r"_[A-Za-z0-9-]{1,30}\._(tcp|udp)", t):
                    svcs.add(t)
        elif rr.type == dpkt.dns.DNS_SRV:
            h.setdefault("name", _clean(rr.srvname.rstrip(".").removesuffix(".local")))
        elif rr.type == dpkt.dns.DNS_A and name.endswith(".local"):
            with contextlib.suppress(OSError):
                if socket.inet_ntoa(rr.rdata) == src:
                    h.setdefault("name", _clean(name.removesuffix(".local")))
    return types


async def mdns_browse(ifname: str, ips: list[str], duration_s: float) -> dict[str, dict[str, set[str] | str]]:
    hosts: dict[str, dict[str, set[str] | str]] = {}
    half = max(0.5, duration_s / 2)
    got = await udp_batch(
        ifname, [(*MDNS, dns_q("_services._dns-sd._udp.local", dpkt.dns.DNS_PTR))], half, multicast=True
    )
    types: set[str] = set()
    for src, data in got:
        types.update(parse_mdns(src, data, hosts))
    sends = [(*MDNS, dns_q(f"{t}.local", dpkt.dns.DNS_PTR)) for t in sorted(types)[:30]]
    # reverse PTR straight to each host's responder (Apple, Linux/avahi, printers answer these)
    sends += [(ip, 5353, dns_q(_rev(ip), dpkt.dns.DNS_PTR, random.getrandbits(16))) for ip in ips]
    for src, data in await udp_batch(ifname, sends, half, multicast=True):
        parse_mdns(src, data, hosts)
    return {ip: h for ip, h in hosts.items() if h.get("name") or h.get("services")}


# ---------------------------------------------------------------- SSDP / UPnP

M_SEARCH = (
    b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n'
    b"USER-AGENT: netcaliper/1 UPnP/1.1\r\n\r\n"
)
_DESC_TAGS = {
    "device_type": "deviceType",
    "friendly_name": "friendlyName",
    "manufacturer": "manufacturer",
    "model": "modelName",
}


def parse_ssdp(data: bytes) -> dict[str, str]:
    text = data[:4096].decode("latin-1", errors="replace")
    hdr = {}
    for line in text.split("\r\n")[1:]:
        k, sep, v = line.partition(":")
        if sep:
            hdr[k.strip().lower()] = v.strip()
    return {
        "server": _clean(hdr.get("server", "")),
        "location": hdr.get("location", "")[:300],
        "st": _clean(hdr.get("st", "")),
    }


def parse_description(xml: str) -> dict[str, str]:
    """A few fields from a UPnP device description, by regex (no XML parser on untrusted input)."""
    out = {}
    for key, tag in _DESC_TAGS.items():
        m = re.search(rf"<{tag}>([^<]{{1,200}})</{tag}>", xml)
        if m:
            out[key] = _clean(m.group(1).replace("&amp;", "&"))
    return out


async def http_get_small(ip: str, url: str, timeout_s: float = 2.0) -> str | None:
    """GET a UPnP description: plain http, only from the responder's own IP, capped at 64 KiB."""
    m = re.fullmatch(r"http://([0-9.]+)(?::(\d{1,5}))?(/[^\s]*)?", url)
    if not m or m.group(1) != ip:
        return None
    port, path = int(m.group(2) or 80), m.group(3) or "/"

    async def go() -> str | None:
        reader, writer = await asyncio.open_connection(ip, port)
        try:
            writer.write(
                f"GET {path} HTTP/1.0\r\nHost: {ip}:{port}\r\nUser-Agent: netcaliper\r\n\r\n".encode()
            )
            await writer.drain()
            data = await reader.read(MAX_DESC)
            return data.decode("utf-8", errors="replace").partition("\r\n\r\n")[2]
        finally:
            writer.close()

    try:
        return await asyncio.wait_for(go(), timeout_s)
    except (OSError, TimeoutError):
        return None


async def ssdp_search(
    ifname: str, net: ipaddress.IPv4Network, duration_s: float, fetch: bool
) -> dict[str, dict[str, str]]:
    got = await udp_batch(ifname, [(*SSDP, M_SEARCH), (*SSDP, M_SEARCH)], duration_s, multicast=True)
    out: dict[str, dict[str, str]] = {}
    for src, data in got:
        if ipaddress.IPv4Address(src) not in net:
            continue
        p = parse_ssdp(data)
        cur = out.setdefault(src, {"server": p["server"], "location": p["location"]})
        if p["st"].startswith("urn:") and "device" in p["st"] and "device_type" not in cur:
            cur["device_type"] = p["st"]
    if fetch:
        sem = asyncio.Semaphore(8)

        async def desc(ip: str, info: dict[str, str]) -> None:
            async with sem:
                xml = await http_get_small(ip, info.get("location", "")) if info.get("location") else None
            if xml:
                info.update(parse_description(xml))

        await asyncio.gather(*(desc(ip, info) for ip, info in list(out.items())[:64]))
    for info in out.values():
        info.pop("location", None)
    return out


# ---------------------------------------------------------------- NetBIOS + reverse DNS


def nb_encode(name: bytes) -> bytes:
    """NetBIOS first-level encoding of a 16-byte name (RFC 1002 §4.1)."""
    raw = name.ljust(16, b"\x00")[:16]
    return bytes([32]) + bytes(c for b in raw for c in (0x41 + (b >> 4), 0x41 + (b & 0x0F))) + b"\x00"


NBSTAT_Q = struct.pack("!HHHHHH", 0x6E63, 0, 1, 0, 0, 0) + nb_encode(b"*") + struct.pack("!HH", 0x21, 1)


def parse_nbstat(data: bytes) -> dict[str, str]:
    """Computer name (unique <00>) and workgroup (group <00>); other names (users, services) dropped."""
    try:
        i = 12
        while data[i]:
            i += data[i] + 1
        i += 1 + 4 + 4 + 2  # null, type/class, ttl, rdlength
        n = data[i]
        i += 1
        out: dict[str, str] = {}
        for _ in range(min(n, 64)):
            raw, suffix, flags = data[i : i + 15], data[i + 15], struct.unpack("!H", data[i + 16 : i + 18])[0]
            i += 18
            name = _clean(raw.decode("ascii", errors="replace"), 15)
            if suffix == 0x00 and not flags & 0x8000:
                out.setdefault("name", name)
            elif suffix == 0x00 and flags & 0x8000:
                out.setdefault("workgroup", name)
        return out
    except (IndexError, struct.error):
        return {}


def parse_ptr(data: bytes) -> tuple[int, str] | None:
    try:
        r = dpkt.dns.DNS(data)
    except (dpkt.UnpackError, struct.error, IndexError, ValueError):
        return None
    for rr in r.an:
        if rr.type == dpkt.dns.DNS_PTR:
            return r.id, _clean(rr.ptrname.rstrip("."), 120)
    return None


# ---------------------------------------------------------------- orchestration


async def discover(ifname: str, src_mac: str, lease: Lease, cfg: HostScanConfig) -> HostScan:
    net, note = scan_subnet(lease, cfg.max_prefix)
    res = HostScan(subnet=str(net), errors=[note] if note else [])
    t0 = time.monotonic()
    seen, _ = await arp_sweep(ifname, src_mac, lease.ip, net, cfg.rate_pps, cfg.arp_wait_s)
    hosts: dict[str, HostSeen] = {}
    for ip, macs in seen.items():
        ordered = sorted(macs, key=lambda m: (macs[m] is None, macs[m] or 0))
        hosts[ip] = HostSeen(
            ip=ip, mac=ordered[0], other_macs=ordered[1:], rtt_ms=macs[ordered[0]], sources=["arp"]
        )
        if len(ordered) > 1:
            res.duplicates.append({"ip": ip, "macs": ", ".join(ordered)})
    ips = sorted(hosts, key=lambda s: ipaddress.IPv4Address(s))

    async def icmp() -> None:
        if cfg.icmp and ips:
            for ip, (rtt, ttl) in (await icmp_ttls(ifname, ips, rate_pps=cfg.rate_pps)).items():
                hosts[ip].ttl = ttl
                hosts[ip].rtt_ms = hosts[ip].rtt_ms or rtt
                hosts[ip].sources.append("icmp")

    async def mdns() -> None:
        if cfg.mdns_s > 0:
            for ip, h in (await mdns_browse(ifname, ips, cfg.mdns_s)).items():
                if ipaddress.IPv4Address(ip) not in net or ip == lease.ip:
                    continue
                host = hosts.setdefault(ip, HostSeen(ip=ip, sources=[]))
                if isinstance(h.get("name"), str) and h["name"]:
                    host.names["mdns"] = str(h["name"])
                svcs = h.get("services")
                if isinstance(svcs, set):
                    host.services = sorted(svcs)[:20]
                host.sources.append("mdns")

    async def ssdp() -> None:
        if cfg.ssdp_s > 0:
            for ip, info in (await ssdp_search(ifname, net, cfg.ssdp_s, cfg.ssdp_fetch)).items():
                if ip == lease.ip:
                    continue
                host = hosts.setdefault(ip, HostSeen(ip=ip, sources=[]))
                host.ssdp = info
                if info.get("friendly_name"):
                    host.names["ssdp"] = info["friendly_name"]
                host.sources.append("ssdp")

    async def nbns() -> None:
        if cfg.nbns and ips:
            for src, data in await udp_batch(ifname, [(ip, 137, NBSTAT_Q) for ip in ips], 1.5, cfg.rate_pps):
                if src in hosts and (nb := parse_nbstat(data)):
                    hosts[src].nbns = nb
                    if nb.get("name"):
                        hosts[src].names["nbns"] = nb["name"]
                    hosts[src].sources.append("nbns")

    async def ptr() -> None:
        if cfg.ptr and ips and lease.dns:
            ids = {random.getrandbits(16): ip for ip in ips}
            sends = [
                (lease.dns[0], 53, dns_q(_rev(ip), dpkt.dns.DNS_PTR, qid, rd=True)) for qid, ip in ids.items()
            ]
            for _, data in await udp_batch(ifname, sends, 2.0, cfg.rate_pps):
                if (p := parse_ptr(data)) and p[0] in ids and p[1]:
                    hosts[ids[p[0]]].names["ptr"] = p[1]

    for name, step in (("icmp", icmp), ("mdns", mdns), ("ssdp", ssdp), ("nbns", nbns), ("ptr", ptr)):
        try:
            await step()
        except OSError as e:
            res.errors.append(f"{name}: {e}")
    res.hosts = sorted(hosts.values(), key=lambda h: ipaddress.IPv4Address(h.ip))[:1024]
    res.sweep_ms = round((time.monotonic() - t0) * 1000, 1)
    return res
