# SPDX-License-Identifier: GPL-3.0-only
"""Which TLS versions a service accepts: one ordinary handshake per version (agent, test netns).

Replaces nmap's `ssl-enum-ciphers`, which is in the `intrusive` category (hundreds of handshakes).
Four handshakes per port, no data sent, certificates not trusted or stored.
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl

VERSIONS: tuple[tuple[str, ssl.TLSVersion], ...] = (
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)


def _ctx(v: ssl.TLSVersion) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we're measuring what the server accepts, not trusting it
    with contextlib.suppress(ssl.SSLError):
        ctx.set_ciphers("ALL:@SECLEVEL=0")  # let old versions negotiate so we can *report* them
    with contextlib.suppress(ValueError, ssl.SSLError):
        ctx.minimum_version = v
        ctx.maximum_version = v
    return ctx


async def accepts(host: str, port: int, v: ssl.TLSVersion, timeout_s: float = 4.0) -> bool:
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=_ctx(v)), timeout_s)
    except (OSError, ssl.SSLError, TimeoutError, ValueError):
        return False
    w.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(w.wait_closed(), 1.0)
    return True


async def versions(host: str, port: int, timeout_s: float = 4.0) -> list[str]:
    out = []
    for name, v in VERSIONS:
        if await accepts(host, port, v, timeout_s):
            out.append(name)
    return out


async def probe_many(
    endpoints: list[tuple[str, int]], concurrency: int = 8
) -> dict[tuple[str, int], list[str]]:
    sem = asyncio.Semaphore(concurrency)

    async def one(ep: tuple[str, int]) -> tuple[tuple[str, int], list[str]]:
        async with sem:
            return ep, await versions(*ep)

    return dict(await asyncio.gather(*(one(ep) for ep in endpoints[:64])))
