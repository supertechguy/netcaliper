# SPDX-License-Identifier: GPL-3.0-only
"""Agent RPC surface: identity, namespace snapshot, and execution of test-ns modules.

`module.run` runs PASSIVE test-ns modules freely. An ACTIVE module runs only with the authorization
the runner in core attached after checking the engagement (the socket only accepts core's uid, so
the authorization needs no signature): it must name this module and run, expire within the module's
timeout, list the networks, and cover every target in the config. The module's guard is built from
exactly those networks, and the SNMP transport refuses any destination outside them — the agent can
never become a path around the scope guard.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..core.engagement import MIN_PREFIX, Engagement, ScopeGuard
from ..core.ids import utcnow
from ..core.rpc import Handler, Peer, RpcError, RpcServer
from ..drivers.registry import HardwareRegistry
from ..drivers.snapshot import collect_net, collect_real
from ..net.base import TestNet
from ..net.wifi_base import TestWifi

_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
AUTH_KEYS = {"engagement_id", "module", "run_id", "nets", "expires_at"}


def check_authorization(
    raw: Any, module_id: str, run_id: str, timeout_s: float, targets: list[str]
) -> Engagement:
    """Validate core's authorization for one ACTIVE module run; return a minimal engagement for its guard."""
    if not isinstance(raw, dict) or set(raw) != AUTH_KEYS:
        raise RpcError("forbidden", f"{module_id} is ACTIVE and needs an authorization from core")
    if raw["module"] != module_id or not run_id or raw["run_id"] != run_id:
        raise RpcError("forbidden", "authorization is for a different module or run")
    try:
        expires = datetime.fromisoformat(str(raw["expires_at"]))
    except ValueError as e:
        raise RpcError("forbidden", "authorization: bad expiry") from e
    now = utcnow()
    if expires.tzinfo is None or not now < expires <= now + timedelta(seconds=timeout_s + 120):
        raise RpcError("forbidden", "authorization expired or too long-lived")
    nets_raw = raw["nets"]
    if not isinstance(nets_raw, list) or not 1 <= len(nets_raw) <= 64:
        raise RpcError("forbidden", "authorization: no networks")
    try:
        nets = [ipaddress.ip_network(str(n), strict=False) for n in nets_raw]
    except ValueError as e:
        raise RpcError("forbidden", "authorization: bad network") from e
    if any(n.prefixlen < MIN_PREFIX[n.version] for n in nets):
        raise RpcError("forbidden", "authorization: network too broad")
    for t in targets:
        try:
            tn = ipaddress.ip_network(t, strict=False)
        except ValueError as e:
            raise RpcError("forbidden", f"target {t!r} is not an address") from e
        if not any(tn.version == n.version and tn.subnet_of(n) for n in nets):  # type: ignore[arg-type]
            raise RpcError("forbidden", f"target {t} is outside the authorization")
    if not targets:
        raise RpcError("forbidden", "ACTIVE module without targets")
    return Engagement(
        id=str(raw["engagement_id"] or ""),
        name="authorization",
        authorized_by="core",
        authorized_cidrs=[str(n) for n in nets],
        starts_at=now,
        expires_at=expires,
    )


def make_handlers(netns: str, sysfs: Path = Path("/sys"), net: TestNet | None = None) -> dict[str, Handler]:
    from ..modules.base import Activity, ModuleResult, RunContext
    from ..modules.registry import all_modules

    modules = all_modules()
    if net is None:
        from ..net.real import RealNet

        net = RealNet()
    test_net = net

    async def ping(params: dict[str, Any], peer: Peer) -> Any:
        return {"pid": os.getpid(), "uid": os.getuid(), "netns": netns}

    async def snapshot_net(params: dict[str, Any], peer: Peer) -> Any:
        net, wiphys = await asyncio.to_thread(collect_net, sysfs)
        return {
            "netns": netns,
            "net": [n.model_dump() for n in net],
            "wiphys": [w.model_dump() for w in wiphys],
        }

    def _iface(name: Any, wireless: bool = False) -> str:
        """An interface that exists in this namespace (and is a Wi-Fi radio, if asked)."""
        path = sysfs / "class/net" / name if isinstance(name, str) and name and "/" not in name else None
        if path is None or not path.exists() or (wireless and not (path / "phy80211").exists()):
            raise RpcError(
                "bad_request", f"no such {'radio' if wireless else 'interface'} in {netns}: {name!r}"
            )
        return str(name)

    async def wifi_sample(params: dict[str, Any], peer: Peer) -> Any:
        """Locate: signal samples of one transmitter on one channel (monitor mode, headers only)."""
        ifname = _iface(params.get("ifname"), wireless=True)
        mac, freq = params.get("mac"), params.get("freq")
        if not isinstance(mac, str) or not _MAC.match(mac.lower()):
            raise RpcError("bad_request", "invalid mac")
        if not isinstance(freq, int) or not 2400 <= freq <= 7125:
            raise RpcError("bad_request", "invalid freq")
        dur = float(params.get("duration_s") or 0.5)
        samples = await wifi_net().wifi_sample(ifname, mac, freq, max(0.1, min(dur, 2.0)))
        return [s.model_dump() for s in samples]

    async def wifi_end(params: dict[str, Any], peer: Peer) -> Any:
        """End of a Wi-Fi run: leave the network and drop the address."""
        ifname = _iface(params.get("ifname"), wireless=True)
        net = wifi_net()
        await net.wifi_disconnect(ifname)
        await test_net.release(ifname)
        return {"ok": True}

    survey: dict[str, Any] = {"session": None}

    async def survey_start(params: dict[str, Any], peer: Peer) -> Any:
        """AirMapper: open a survey session (active mode connects the test radio and keeps it)."""
        from ..net.survey import SurveySession
        from ..net.wifi_base import WifiCreds

        wifi_net()
        mode = params.get("mode")
        if mode not in ("passive", "active"):
            raise RpcError("bad_request", "invalid mode")
        raw = params.get("scan_ifnames") or []
        if not isinstance(raw, list) or len(raw) > 4:
            raise RpcError("bad_request", "invalid scan radios")
        scan = [_iface(i, wireless=True) for i in raw]
        test = _iface(params.get("test_ifname"), wireless=True) if mode == "active" else None
        creds = None
        if mode == "active":
            try:
                creds = WifiCreds.model_validate(params.get("creds") or {})
            except ValidationError as e:
                raise RpcError("bad_request", f"invalid network: {e.error_count()} errors") from e
        if survey["session"] is not None:
            await survey["session"].end()
        sess = SurveySession(test_net, mode, scan, test, creds)
        try:
            out = await sess.start()
        except RuntimeError as e:
            raise RpcError("unavailable", str(e)) from e
        survey["session"] = sess if out.get("ok") else None
        return out

    async def survey_sample(params: dict[str, Any], peer: Peer) -> Any:
        sess = survey["session"]
        if sess is None:
            raise RpcError("unavailable", "no survey in progress")
        freqs = params.get("freqs") or []
        if (
            not isinstance(freqs, list)
            or len(freqs) > 64
            or not all(isinstance(f, int) and 2400 <= f <= 7125 for f in freqs)
        ):
            raise RpcError("bad_request", "invalid freqs")
        return await sess.sample(freqs)

    async def survey_end(params: dict[str, Any], peer: Peer) -> Any:
        sess, survey["session"] = survey["session"], None
        if sess is not None:
            await sess.end()
        return {"ok": True}

    def wifi_net() -> TestWifi:
        if not isinstance(test_net, TestWifi):
            raise RpcError("unavailable", "no Wi-Fi support in this test plane")
        return test_net

    async def module_run(params: dict[str, Any], peer: Peer) -> Any:
        mid = params.get("module")
        cls = modules.get(mid) if isinstance(mid, str) else None
        if cls is None or cls.executor != "test-ns":
            raise RpcError("bad_request", f"not a test-ns module: {mid!r}")
        ifname = _iface(params.get("ifname"))
        raw_radios = params.get("radios") or {}
        if not isinstance(raw_radios, dict) or len(raw_radios) > 4:
            raise RpcError("bad_request", "invalid radios")
        radios = {str(role): _iface(v, wireless=True) for role, v in raw_radios.items()}
        try:
            cfg = cls.Config.model_validate(params.get("config") or {})
        except ValidationError as e:
            raise RpcError("bad_request", f"invalid config: {e.error_count()} errors") from e
        run_id = str(params.get("run_id") or "")
        guard = ScopeGuard(None)  # deny-all
        if cls.activity is not Activity.PASSIVE:
            eng = check_authorization(
                params.get("authorization"), cls.id, run_id, cls.timeout_s, cfg.scope_targets()
            )
            guard = ScopeGuard(eng)
        session = params.get("session")
        ctx = RunContext(
            run_id=run_id,
            hardware=HardwareRegistry(collect_real),  # not refreshed; capability checks happen in core
            guard=guard,
            net=test_net,
            ifname=ifname,
            session=dict(session) if isinstance(session, dict) else {},
            radios=radios,
        )
        try:
            result = await asyncio.wait_for(cls().run(ctx, cfg), cls.timeout_s)
        except TimeoutError:
            result = ModuleResult(status="error", message=f"timed out after {cls.timeout_s:.0f} s")
        except Exception as e:  # report, don't kill the connection
            result = ModuleResult(status="error", message=f"{type(e).__name__}: {e}")
        return {"result": result.model_dump(mode="json"), "session": ctx.session}

    return {
        "ping": ping,
        "snapshot.net": snapshot_net,
        "module.run": module_run,
        "wifi.sample": wifi_sample,
        "wifi.end": wifi_end,
        "survey.start": survey_start,
        "survey.sample": survey_sample,
        "survey.end": survey_end,
    }


def build_server(netns: str, socket_path: Path) -> RpcServer:
    # Same uid as core (both run as the service user); root for diagnostics.
    return RpcServer(
        socket_path,
        make_handlers(netns),
        {0, os.getuid()},
        mode=0o660,
        public_methods=frozenset({"ping", "snapshot.net"}),  # read-only: lets `doctor` show the netns
    )
