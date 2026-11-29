# SPDX-License-Identifier: GPL-3.0-only
"""AirMapper survey session in the test plane: one passive scan per sample on the scan radios, and in
active mode a connection held on the test radio for the whole survey (link + gateway ping per sample).

Runs in the agent (real hardware) or in-process on MockNet. Samples are compact so a long walk stays
small: `bss` rows are [bssid, ssid, freq, width_mhz, dbm, security]; `noise` maps freq → dBm.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from typing import Any, Literal

from .base import Lease, TestNet
from .wifi_base import ScanResult, TestWifi, WifiCreds

Mode = Literal["passive", "active"]


def compact_scan(res: ScanResult) -> dict[str, Any]:
    bss = [
        [b.bssid, b.ssid, b.freq, b.width_mhz, round(b.signal_dbm, 1), b.security]
        for b in res.bss
        if b.signal_dbm is not None and b.reported_by is None  # only what this spot actually heard
    ]
    noise = {str(c.freq): c.noise_dbm for c in res.survey if c.noise_dbm is not None}
    errors = {k: v for k, v in res.radios.items() if v != "ok"}
    return {"bss": bss, "noise": noise, "ms": res.duration_ms, **({"errors": errors} if errors else {})}


class SurveySession:
    def __init__(
        self,
        net: TestNet,
        mode: Mode,
        scan_ifnames: list[str],
        test_ifname: str | None = None,
        creds: WifiCreds | None = None,
    ) -> None:
        if not isinstance(net, TestWifi):
            raise RuntimeError("no Wi-Fi support in this test plane")
        self.net, self.wifi = net, net
        self.mode = mode
        self.test_ifname = test_ifname if mode == "active" else None
        # active mode keeps the test radio associated: scan only on the others
        self.scan_ifnames = [i for i in scan_ifnames if i != self.test_ifname]
        self.creds = creds
        self.lease: Lease | None = None
        self.started = time.monotonic()
        self.last_bssid: str | None = None
        self._lock = asyncio.Lock()

    async def start(self) -> dict[str, Any]:
        if self.mode == "passive":
            if not self.scan_ifnames:
                raise RuntimeError("no radio with a scan role")
            return {"ok": True, "scan_radios": self.scan_ifnames}
        if self.test_ifname is None or self.creds is None:
            raise RuntimeError("active mode needs a test radio and the saved network")
        res = await self.wifi.wifi_connect(self.test_ifname, self.creds)
        out: dict[str, Any] = {"ok": res.ok, "scan_radios": self.scan_ifnames, "connect": res.model_dump()}
        if not res.ok:
            return out
        try:
            self.lease = await self.net.dhcp(self.test_ifname)
            await self.net.apply_lease(self.test_ifname, self.lease)
        except Exception as e:
            await self.end()
            return {**out, "ok": False, "error": f"DHCP: {type(e).__name__}: {e}"[:200]}
        self.last_bssid = res.bssid
        out["gateway"] = self.lease.router
        return out

    async def sample(self, freqs: list[int] | None = None) -> dict[str, Any]:
        async with self._lock:  # one sample at a time; the UI polls, it never overlaps
            t0 = time.monotonic()
            out: dict[str, Any] = {}
            scan_task = None
            if self.scan_ifnames:
                scan_task = asyncio.create_task(self.wifi.wifi_scan(self.scan_ifnames, 15.0, freqs or None))
            if self.test_ifname:
                out.update(await self._active())
            if scan_task is not None:
                out["scan"] = compact_scan(await scan_task)
            else:
                out["scan"] = None
            out["ms"] = round((time.monotonic() - t0) * 1000, 1)
            return out

    async def _active(self) -> dict[str, Any]:
        assert self.test_ifname is not None
        lk = await self.wifi.wifi_link(self.test_ifname)
        link = lk.model_dump(exclude_none=True)
        if lk.connected and self.last_bssid and lk.bssid != self.last_bssid:
            link["roamed_from"] = self.last_bssid
        if lk.connected:
            self.last_bssid = lk.bssid
        ping: dict[str, Any] | None = None
        gw = self.lease.router if self.lease else None
        if lk.connected and gw:
            p = await self.net.ping(self.test_ifname, gw, count=5, interval_s=0.05, timeout_s=1.0)
            ping = {"sent": p.sent, "received": p.received, "avg_ms": p.rtt_avg, "max_ms": p.rtt_max}
        return {"link": link, "ping": ping}

    async def end(self) -> None:
        if self.test_ifname:
            with contextlib.suppress(Exception):
                await self.wifi.wifi_disconnect(self.test_ifname)
            with contextlib.suppress(Exception):
                await self.net.release(self.test_ifname)
