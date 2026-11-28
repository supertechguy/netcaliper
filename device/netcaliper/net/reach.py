# SPDX-License-Identifier: GPL-3.0-only
"""Segmentation probes (agent, test netns): can this source interface reach target[:port]?

A source is the native test interface, a VLAN sub-interface, or the Wi-Fi radio. Each gets its own
address and /32 routes to just the probe targets via its own router — the namespace's default route
is never touched — and every probe socket is bound to the source interface (SO_BINDTODEVICE), so a
result always describes that source's path. TCP "reachable" means the handshake completed; a RST
("refused") is reported but counts as not reachable (a firewall reject looks the same).
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import socket
import time

from . import ip4, link
from .base import Lease, ReachProbe, ReachResult


async def source_add(ifname: str, lease: Lease, targets: list[str]) -> None:
    await link.must("ip", "addr", "replace", f"{lease.ip}/{lease.prefixlen}", "dev", ifname)
    subnet = ipaddress.ip_network(f"{lease.ip}/{lease.prefixlen}", strict=False)
    if not lease.router:
        return
    for t in dict.fromkeys(targets):
        a = ipaddress.ip_address(t)
        if a.version == 4 and a not in subnet:
            await link.must("ip", "route", "replace", f"{a}/32", "via", lease.router, "dev", ifname)


async def _tcp(ifname: str, src_ip: str, target: str, port: int, timeout_s: float) -> ReachResult:
    loop = asyncio.get_running_loop()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
        s.bind((src_ip, 0))
        s.setblocking(False)
        t0 = time.monotonic()
        try:
            await asyncio.wait_for(loop.sock_connect(s, (target, port)), timeout_s)
        except TimeoutError:
            return ReachResult(target=target, port=port, reachable=False, detail="timeout")
        except OSError as e:
            detail = {
                errno.ECONNREFUSED: "refused",
                errno.EHOSTUNREACH: "host unreachable",
                errno.ENETUNREACH: "network unreachable",
            }.get(e.errno or 0, e.strerror or type(e).__name__)
            return ReachResult(target=target, port=port, reachable=False, detail=detail)
        return ReachResult(
            target=target,
            port=port,
            reachable=True,
            ms=round((time.monotonic() - t0) * 1000, 2),
            detail="open",
        )
    finally:
        s.close()


async def _icmp(ifname: str, target: str, timeout_s: float) -> ReachResult:
    r = await ip4.ping(ifname, target, count=2, interval_s=0.2, timeout_s=min(timeout_s, 2.0))
    ok = r.received > 0
    return ReachResult(
        target=target, port=None, reachable=ok, ms=r.rtt_avg, detail="echo reply" if ok else "no reply"
    )


async def reach(
    ifname: str, src_ip: str, probes: list[ReachProbe], timeout_s: float = 3.0
) -> list[ReachResult]:
    sem = asyncio.Semaphore(8)

    async def one(p: ReachProbe) -> ReachResult:
        async with sem:
            if p.port is None:
                return await _icmp(ifname, p.target, timeout_s)
            return await _tcp(ifname, src_ip, p.target, p.port, timeout_s)

    return list(await asyncio.gather(*(one(p) for p in probes)))
