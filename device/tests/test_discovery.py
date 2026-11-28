# SPDX-License-Identifier: GPL-3.0-only
"""Phase 5: SNMP codec/USM, MIB polling, host inventory, OUI, engagements, the ACTIVE handoff to
the agent and the Discovery UI. Everything runs against MockNet / the in-process SNMP responder."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from netcaliper.agent.server import check_authorization, make_handlers
from netcaliper.core.audit import AuditLog
from netcaliper.core.config import Settings
from netcaliper.core.db import Database
from netcaliper.core.engagement import Engagement, EngagementStore
from netcaliper.core.ids import utcnow
from netcaliper.core.oui import OuiDb, is_local, parse_csv, write_db
from netcaliper.core.repo import Repository
from netcaliper.core.rpc import Peer, RpcError
from netcaliper.drivers.registry import HardwareRegistry
from netcaliper.modules.autotest import AutoTest, load_profiles
from netcaliper.modules.base import RunContext
from netcaliper.modules.discovery import SnmpConfig
from netcaliper.modules.inventory import InvHost, Thresholds, build_inventory, classify, problems, topology
from netcaliper.modules.registry import all_modules
from netcaliper.modules.runner import ModuleRunner, ModuleStep
from netcaliper.net import snmp as S
from netcaliper.net.base import HostScanConfig, HostSeen, SnmpDevice, SnmpPollConfig
from netcaliper.net.disc_mock import HOSTS, MockSnmp
from netcaliper.net.hostscan import (
    nb_encode,
    parse_description,
    parse_mdns,
    parse_nbstat,
    parse_ptr,
    parse_ssdp,
    scan_subnet,
)
from netcaliper.net.mock import MockNet
from netcaliper.web.app import create_app
from netcaliper.web.topology import render

PEER = Peer(pid=1, uid=0, gid=0)
LAB = S.Credentials(community="netlab", label="lab")
FAST = SnmpPollConfig(rate_interval_s=0.25, timeout_s=0.2, retries=0)
VENDORS = {
    "00:04:f2:00:00:60": "Polycom",
    "50:02:91:00:00:90": "Espressif Inc.",
    "3c:2a:f4:00:00:30": "Brother",
}


# ---------------------------------------------------------------- SNMP codec + USM


def test_rfc3414_key_localization_vectors() -> None:
    eid = bytes.fromhex("000000000000000000000002")
    md5 = S.password_to_key("maplesyrup", "md5")
    assert md5.hex() == "9faf3283884e92834ebc9847d8edd963"
    assert S.localize_key(md5, eid, "md5").hex() == "526f5eed9fcce26f8964c2930787d82b"
    sha = S.password_to_key("maplesyrup", "sha")
    assert sha.hex() == "9fb5cc0381497b3793528939ff788d5d79145211"
    assert S.localize_key(sha, eid, "sha").hex() == "6695febc9288e36282235fc7151f128497b38f3f"


@pytest.mark.parametrize("v", [0, 1, 127, 128, 255, 256, -1, -128, -129, 2**31 - 1, -(2**31)])
def test_ber_integer_roundtrip(v: int) -> None:
    t, s, e = S.dec(S.enc_int(v))
    assert t == S.INTEGER and S.dec_value(t, S.enc_int(v)[s:e]) == v


@pytest.mark.parametrize("v", [0, 1, 255, 2**32 - 1, 2**63, 2**64 - 1])
def test_ber_unsigned_roundtrip(v: int) -> None:
    raw = S.enc_int(v, S.COUNTER64)
    t, s, e = S.dec(raw)
    assert S.dec_value(t, raw[s:e]) == v


def test_oid_roundtrip_and_bad_input() -> None:
    for oid in ("1.3.6.1.2.1.1.1.0", "1.0.8802.1.1.2.1.4.1.1.9.0.7.1", "1.3.6.1.4.1.2636.1.1.1.2.123456789"):
        raw = S.enc_oid(oid)
        _, s, e = S.dec(raw)
        assert S.dec_oid(raw[s:e]) == oid
    for bad in (b"\x30", b"\x30\x85\x00\x00\x00\x00\x01", b"\x02\x05\x01"):
        with pytest.raises(S.SnmpError):
            S.dec(bad)


def _responder(**kw: Any) -> S.Responder:
    mib = {
        "1.3.6.1.2.1.1.1.0": (S.OCTET_STRING, b"Test agent"),
        "1.3.6.1.2.1.1.2.0": (S.OID, "1.3.6.1.4.1.8072.3.2.10"),
        **{f"1.3.6.1.2.1.2.2.1.10.{i}": (S.COUNTER32, i * 7) for i in range(1, 80)},
    }
    return S.Responder(mib, **kw)


V3 = S.Credentials(
    version="3",
    user="ncal",
    auth="sha256",
    auth_password="auth-pass-1",
    priv="aes",
    priv_password="priv-pass-1",
)


@pytest.mark.parametrize(
    "creds",
    [
        S.Credentials(version="1", community="public"),
        S.Credentials(version="2c", community="public"),
        V3,
        S.Credentials(version="3", user="md5u", auth="md5", auth_password="auth-pass-2"),
        S.Credentials(version="3", user="shau", auth="sha", auth_password="auth-pass-3"),
    ],
)
async def test_client_versions_get_and_walk(creds: S.Credentials) -> None:
    r = _responder(
        communities=["public"],
        v3_users=[
            V3,
            S.Credentials(version="3", user="md5u", auth="md5", auth_password="auth-pass-2"),
            S.Credentials(version="3", user="shau", auth="sha", auth_password="auth-pass-3"),
        ],
    )
    c = S.SnmpClient(S.responder_transport(r), creds, timeout_s=0.1, retries=0)
    got = await c.get(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.9.0"])  # the second doesn't exist
    assert got == {"1.3.6.1.2.1.1.1.0": (S.OCTET_STRING, b"Test agent")}
    rows = await c.walk("1.3.6.1.2.1.2.2.1.10")
    assert len(rows) == 79 and rows[-1][2] == 79 * 7
    assert len(await c.walk("1.3.6.1.2.1.2.2.1.10", max_rows=10)) == 10


@pytest.mark.parametrize(
    ("creds", "err"),
    [
        (S.Credentials(community="wrong"), "no response"),
        (S.Credentials(version="3", user="nobody"), "unknown user"),
        (
            S.Credentials(
                version="3",
                user="ncal",
                auth="sha256",
                auth_password="WRONG-pass",
                priv="aes",
                priv_password="priv-pass-1",
            ),
            "wrong digest",
        ),
        (
            S.Credentials(
                version="3",
                user="ncal",
                auth="sha256",
                auth_password="auth-pass-1",
                priv="aes",
                priv_password="WRONG-priv",
            ),
            "decryption",
        ),
        (
            S.Credentials(
                version="3",
                user="ncal",
                auth="sha256",
                auth_password="auth-pass-1",
                priv="des",
                priv_password="priv-pass-1",
            ),
            "DES",
        ),
    ],
)
async def test_client_failures_are_explained(creds: S.Credentials, err: str) -> None:
    c = S.SnmpClient(S.responder_transport(_responder(v3_users=[V3])), creds, timeout_s=0.05, retries=0)
    with pytest.raises(S.SnmpError, match=err):
        await c.get(["1.3.6.1.2.1.1.1.0"])


def test_credentials_validation_and_repr_hides_secrets() -> None:
    with pytest.raises(ValueError):
        S.Credentials(version="2c")
    with pytest.raises(ValueError):
        S.Credentials(version="3", user="u", auth="sha", auth_password="short")
    assert "auth-pass-1" not in repr(V3) and "netlab" not in repr(LAB)


def test_destination_check() -> None:
    S.check_destination("192.168.1.2", ["192.168.1.0/24"])
    with pytest.raises(PermissionError):
        S.check_destination("10.0.0.1", ["192.168.1.0/24", "192.168.1.2"])


# ---------------------------------------------------------------- MIB poll (mock agents)


async def test_poll_switch_router_and_scope() -> None:
    m = MockSnmp(port_errors=True, duplex_mismatch=True)
    devs = await m.poll(
        ["192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.30", "192.168.1.99"],
        [S.Credentials(community="public", label="public"), LAB],
        ["192.168.1.0/24"],
        FAST,
    )
    gw, acc, core, printer, silent = devs
    assert (
        acc.ok and acc.sys_name == "idf2-access-sw1" and acc.credential == "lab" and not acc.default_community
    )
    assert len(acc.interfaces) == 10 and acc.vlans == {"10": "data", "20": "voice"}
    p5 = next(i for i in acc.interfaces if i.name == "gi1/0/5")
    assert p5.duplex == "half" and (p5.errors_per_min or 0) > 60 and p5.pvid == 10
    assert {n.remote_name for n in acc.neighbors} == {"core-sw1", "ap-lobby"}
    assert next(n for n in acc.neighbors if n.remote_name == "core-sw1").remote_mgmt == "192.168.1.3"
    assert any(e["mac"] == "00:05:1b:00:00:01" and e["port"] == "gi1/0/7" for e in acc.fdb)
    busy = next(i for i in core.interfaces if i.name == "te1/1/1")
    assert (busy.in_util_pct or 0) > 80
    assert any(n.protocol == "cdp" and n.remote_name == "gw" for n in core.neighbors)
    assert len(gw.arp) == 13 and any(a["ip"] == "192.168.20.31" for a in gw.arp)
    assert printer.ok and printer.default_community and printer.credential == "public"
    assert not silent.ok and "no response" in (silent.error or "")
    out = await m.poll(["10.1.1.1"], [LAB], ["192.168.1.0/24"], FAST)
    assert not out[0].ok and "outside" in (out[0].error or "")


async def test_v3_only_agents() -> None:
    m = MockSnmp(v3_only=True)
    a, b = await m.poll(["192.168.1.2"], [LAB], ["192.168.1.2/32"], FAST) + await m.poll(
        ["192.168.1.2"], [LAB, MockSnmp.V3.model_copy(update={"label": "v3"})], ["192.168.1.2/32"], FAST
    )
    assert not a.ok and b.ok and b.credential == "v3" and b.version == "3"


# ---------------------------------------------------------------- inventory, topology, problems


async def _scan_and_poll(**kw: Any) -> tuple[Any, list[Any], Any]:
    net = MockNet(**kw)
    lease = await net.dhcp("t")
    scan = await net.discover_hosts("t", lease, HostScanConfig())
    devs = await net.snmp_poll(
        "t",
        ["192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.20", "192.168.1.30"],
        [S.Credentials(community="public", label="public"), LAB],
        ["192.168.1.0/24"],
        FAST,
    )
    return net, devs, scan


async def test_inventory_classification_and_attachment() -> None:
    net, devs, scan = await _scan_and_poll()
    lease = await net.dhcp("t")
    neighbors = await net.listen_neighbors("t", 0)
    inv = {h.ip: h for h in build_inventory(scan.hosts, VENDORS, devs, neighbors, lease)}
    cats = {ip: h.category for ip, h in inv.items()}
    assert cats["192.168.1.1"] == "router"
    assert cats["192.168.1.2"] == cats["192.168.1.3"] == "switch"
    assert cats["192.168.1.20"] == "ap"
    assert cats["192.168.1.30"] == "printer" and cats["192.168.1.40"] == "nas"
    assert cats["192.168.1.50"] == "media" and cats["192.168.1.70"] == "camera"
    assert cats["192.168.1.60"] == "phone" and inv["192.168.1.60"].vendor == "Polycom"
    assert cats["192.168.1.80"] == "computer" and inv["192.168.1.80"].os_hint == "Windows"
    assert cats["192.168.1.81"] == "phone" and inv["192.168.1.81"].randomized
    assert cats["192.168.1.90"] == "iot" and cats["192.168.1.100"] == "computer"
    assert inv["192.168.20.31"].via_router and inv["192.168.20.31"].sources == "snmp-arp"
    # attachment: edge port, not the uplink that learned everything
    assert (inv["192.168.1.30"].switch, inv["192.168.1.30"].port) == ("idf2-access-sw1", "gi1/0/5")
    assert (inv["192.168.1.40"].switch, inv["192.168.1.40"].port) == ("core-sw1", "te1/1/3")
    assert inv["192.168.1.40"].name == "nas" and inv["192.168.1.30"].name == "office-printer"


async def test_topology_and_render_escapes() -> None:
    net, devs, scan = await _scan_and_poll()
    lease = await net.dhcp("t")
    neighbors = await net.listen_neighbors("t", 0)
    inv = build_inventory(scan.hosts, {}, devs, neighbors, lease)
    topo = topology(devs, neighbors, inv, "gi1/0/7")
    names = {n["name"] for n in topo["nodes"]}
    assert {"gw", "core-sw1", "idf2-access-sw1", "ap-lobby", "netcaliper"} <= names
    pairs = {frozenset((ln["a"], ln["b"])) for ln in topo["links"]}
    assert frozenset(("idf2-access-sw1", "core-sw1")) in pairs and frozenset(("core-sw1", "gw")) in pairs
    assert len([p for p in pairs if p == frozenset(("idf2-access-sw1", "core-sw1"))]) == 1  # deduplicated
    assert "192.168.1.30" in topo["ports"]["idf2-access-sw1"]["gi1/0/5"]
    topo["nodes"][0]["name"] = "<script>alert(1)</script>"
    svg = str(render(topo))
    assert svg.startswith("<svg") and "<script>" not in svg and "&lt;script&gt;" in svg


async def test_problems() -> None:
    net, devs, scan = await _scan_and_poll(dup_ip=True, port_errors=True, duplex_mismatch=True)
    neighbors = await net.listen_neighbors("t", 0)
    link = await net.link_status("t")
    probs = problems(scan.duplicates, devs, neighbors, link, Thresholds())
    rules = {p.rule for p in probs}
    assert {
        "discovery.dup_ip",
        "snmp.if_errors",
        "snmp.half_duplex",
        "wired.duplex_mismatch",
        "snmp.default_community",
        "snmp.if_util",
    } <= rules
    dup = next(p for p in probs if p.rule == "discovery.dup_ip")
    assert dup.severity == "high" and "b8:27:eb:00:00:44" in dup.subject
    clean = problems([], devs, neighbors, link, Thresholds(util_pct=100, errors_per_min=0))
    assert "snmp.if_util" not in {p.rule for p in clean} and "snmp.if_errors" not in {p.rule for p in clean}


# ---------------------------------------------------------------- host scan parsers


def test_scan_subnet_cap() -> None:
    from netcaliper.net.base import Lease

    lease = Lease(
        ip="10.20.30.40", prefixlen=16, server_id="x", discover_to_offer_ms=1, request_to_ack_ms=1, total_ms=1
    )
    net, note = scan_subnet(lease, 22)
    assert str(net) == "10.20.28.0/22" and note and "/16" in note
    lease.prefixlen = 24
    assert scan_subnet(lease, 22) == (scan_subnet(lease, 22)[0], None)


def test_nbstat_parse_keeps_only_computer_and_workgroup() -> None:
    def entry(name: str, suffix: int, group: bool) -> bytes:
        return name.encode().ljust(15) + bytes([suffix]) + (b"\x80\x00" if group else b"\x04\x00")

    names = [entry("DESKTOP-SIM", 0, False), entry("WORKGROUP", 0, True), entry("ALICE", 3, False)]
    rdata = bytes([len(names)]) + b"".join(names) + bytes(46)
    pkt = bytes(12) + nb_encode(b"*") + b"\x00\x21\x00\x01" + bytes(4) + len(rdata).to_bytes(2, "big") + rdata
    assert parse_nbstat(pkt) == {"name": "DESKTOP-SIM", "workgroup": "WORKGROUP"}
    assert parse_nbstat(b"\x00" * 5) == {}


def test_dns_parsers_survive_non_utf8_names() -> None:
    """Seen on a real LAN: an mDNS responder sent a label with a 0xb6 byte; dpkt raised
    UnicodeDecodeError and took the whole host scan down."""
    label = b"\x05ab\xb6cd\x05local\x00"
    header = b"\x00\x00\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00"  # response, 1 answer
    pkt = header + label + b"\x00\x01\x00\x01" + bytes(4) + b"\x00\x04" + bytes([192, 0, 2, 9])
    hosts: dict[str, Any] = {}
    assert parse_mdns("192.0.2.9", pkt, hosts) == []
    assert parse_ptr(pkt) is None


def test_ssdp_and_description_parsing() -> None:
    resp = (
        b"HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0 Sim/1\r\nLOCATION: http://192.168.1.50:1400/desc.xml\r\n"
        b"ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n"
    )
    p = parse_ssdp(resp)
    assert (
        p["server"].startswith("Linux") and p["location"].endswith("desc.xml") and "MediaRenderer" in p["st"]
    )
    xml = (
        "<root><device><deviceType>urn:x:device:MediaRenderer:1</deviceType><friendlyName>TV &amp; co"
        "</friendlyName><manufacturer>Sim</manufacturer><modelName>M1</modelName></device></root>"
    )
    assert parse_description(xml) == {
        "device_type": "urn:x:device:MediaRenderer:1",
        "friendly_name": "TV & co",
        "manufacturer": "Sim",
        "model": "M1",
    }


# ---------------------------------------------------------------- OUI


def test_oui_db(tmp_path: Path) -> None:
    head = "Registry,Assignment,Organization Name,Organization Address\n"
    csv24 = head + "MA-L,00045A,Sim Networks  Inc,x\nMA-L,3C2AF4,Sim Printers,y\n"
    csv36 = head + "MA-S,00045A123,Sim Sub-block,z\n"
    rows = parse_csv(csv24, 24) + parse_csv(csv36, 36)
    db = OuiDb(tmp_path / "oui.sqlite")
    assert db.lookup_many(["00:04:5a:00:00:01"]) == {}  # no database yet
    assert write_db(db.path, rows) == 3 and db.count() == 3
    got = db.lookup_many(["00:04:5a:00:00:01", "00:04:5a:12:34:56", "3c:2a:f4:00:00:30", "3e:61:9c:00:00:81"])
    assert got == {
        "00:04:5a:00:00:01": "Sim Networks Inc",
        "00:04:5a:12:34:56": "Sim Sub-block",
        "3c:2a:f4:00:00:30": "Sim Printers",
    }
    assert is_local("3e:61:9c:00:00:81") and not is_local("3c:2a:f4:00:00:30")


# ---------------------------------------------------------------- engagements


def _eng(**kw: Any) -> Engagement:
    now = utcnow()
    return Engagement(
        **{
            "name": "lab",
            "authorized_by": "owner",
            "authorized_cidrs": ["192.168.1.0/24"],
            "starts_at": now,
            "expires_at": now + timedelta(hours=2),
            **kw,
        }
    )


async def test_engagement_store_rules(db: Database) -> None:
    store = EngagementStore(db, AuditLog(db))
    assert await store.active() is None and (await store.guard()).engagement is None
    for bad, msg in [
        (_eng(name=" "), "required"),
        (_eng(authorized_cidrs=["10.0.0.0/4"]), "too broad"),
        (_eng(authorized_cidrs=[]), "at least one"),
        (_eng(expires_at=utcnow() + timedelta(days=31)), "30 days"),
    ]:
        with pytest.raises(ValueError, match=msg):
            await store.create(bad, "test")
    e = await store.create(_eng(), "test")
    assert (await store.active()) is not None
    with pytest.raises(ValueError, match="another engagement"):
        await store.create(_eng(name="second"), "test")
    assert (await store.guard()).engagement is not None
    ended = await store.end("test")
    assert ended and ended.id == e.id and await store.active() is None
    assert (await store.recent())[0].ended_at is not None
    rows = await (
        await db.conn.execute("SELECT action, engagement_id FROM audit_log ORDER BY seq")
    ).fetchall()
    assert [(r[0], r[1]) for r in rows] == [("engagement.create", e.id), ("engagement.end", e.id)]


# ---------------------------------------------------------------- runner + agent handoff


def _auth(**kw: Any) -> dict[str, Any]:
    return {
        "engagement_id": "e1",
        "module": "discovery.snmp",
        "run_id": "r1",
        "nets": ["192.168.1.2"],
        "expires_at": (utcnow() + timedelta(seconds=60)).isoformat(),
        **kw,
    }


@pytest.mark.parametrize(
    ("auth", "targets", "msg"),
    [
        (None, ["192.168.1.2"], "needs an authorization"),
        (_auth(module="wired.link"), ["192.168.1.2"], "different module"),
        (_auth(run_id="other"), ["192.168.1.2"], "different module or run"),
        (_auth(expires_at=(utcnow() - timedelta(seconds=1)).isoformat()), ["192.168.1.2"], "expired"),
        (_auth(expires_at=(utcnow() + timedelta(days=1)).isoformat()), ["192.168.1.2"], "too long"),
        (_auth(nets=["0.0.0.0/0"]), ["192.168.1.2"], "too broad"),
        (_auth(), ["192.168.1.3"], "outside"),
        (_auth(), [], "without targets"),
        ({**_auth(), "extra": 1}, ["192.168.1.2"], "needs an authorization"),
    ],
)
def test_agent_authorization_rules(auth: Any, targets: list[str], msg: str) -> None:
    with pytest.raises(RpcError, match=msg):
        check_authorization(auth, "discovery.snmp", "r1", 300, targets)


def test_agent_authorization_ok() -> None:
    e = check_authorization(_auth(nets=["192.168.1.0/24"]), "discovery.snmp", "r1", 300, ["192.168.1.2"])
    assert e.authorized_cidrs == ["192.168.1.0/24"] and e.is_active()


@pytest.fixture
def sysfs(tmp_path: Path) -> Path:
    (tmp_path / "class/net/eth1").mkdir(parents=True)
    return tmp_path


class _Agent:
    def __init__(self, h: dict[str, Any]) -> None:
        self.h, self.calls = h, []

    async def call(
        self, method: str, params: dict[str, Any] | None = None, timeout: float | None = None
    ) -> Any:
        self.calls.append(params or {})
        return await self.h[method](params or {}, PEER)


async def test_snmp_through_runner_and_agent(sysfs: Path, db: Database, registry: HardwareRegistry) -> None:
    store = EngagementStore(db, AuditLog(db))
    agent = _Agent(make_handlers("ncal-test", sysfs, net=MockNet()))
    runner = ModuleRunner(all_modules(), None, AuditLog(db))
    step = ModuleStep(
        module="discovery.snmp",
        config={"rate_interval_s": 0, "timeout_s": 0.2, "retries": 0, "credentials": [LAB.model_dump()]},
    )

    async def ctx() -> RunContext:
        c = RunContext(run_id="r9", hardware=registry, guard=await store.guard(), ifname="eth1", agent=agent)
        c.session = {
            "lease": {"ip": "192.168.1.57", "prefixlen": 24, "router": "192.168.1.1"},
            "neighbors": [{"protocol": "lldp", "src_mac": "x", "mgmt_addresses": ["192.168.1.2"]}],
        }
        return c

    # no engagement: skipped, audited, never sent to the agent
    r = await runner.run_step(await ctx(), step)
    assert r.status == "skipped" and "not authorized" in r.message and agent.calls == []
    # engagement that doesn't cover the switch: still refused
    await store.create(_eng(authorized_cidrs=["192.168.1.1/32"]), "test")
    r = await runner.run_step(await ctx(), step)
    assert r.status == "skipped" and "192.168.1.2" in r.message
    await store.end("test")
    # covering engagement: auto targets = gateway + LLDP management address
    await store.create(_eng(), "test")
    c = await ctx()
    r = await runner.run_step(c, step)
    assert r.status == "pass" and r.metrics["responding"] == 2, r.message
    sent = agent.calls[-1]
    assert sent["authorization"]["nets"] == ["192.168.1.1", "192.168.1.2"]
    assert {d["target"] for d in c.session["snmp"]} == {"192.168.1.1", "192.168.1.2"}
    assert "netlab" not in json.dumps(r.model_dump(mode="json"))  # no secret in the stored result
    rows = await (await db.conn.execute("SELECT action, detail FROM audit_log ORDER BY seq")).fetchall()
    actions = [row[0] for row in rows]
    assert actions.count("active.denied") == 2 and "active.start" in actions and "active.end" in actions
    assert all("netlab" not in row[1] for row in rows)
    # the agent refuses the same call without (or with a widened) authorization
    params = dict(sent)
    params.pop("authorization")
    with pytest.raises(RpcError, match="authorization"):
        await agent.h["module.run"](params, PEER)
    widened = {**sent, "config": {**sent["config"], "targets": ["192.168.1.0/24"]}}
    with pytest.raises(RpcError, match="outside"):
        await agent.h["module.run"](widened, PEER)


async def test_snmp_config_targets() -> None:
    assert SnmpConfig(targets=["192.168.1.2", "192.168.1.2/32", "10.0.0.0/30"]).hosts() == [
        "192.168.1.2",
        "10.0.0.1",
        "10.0.0.2",
    ]
    for bad in (["example.com"], ["10.0.0.0/16"], ["2001:db8::1"]):
        with pytest.raises(ValueError):
            SnmpConfig(targets=bad)


# ---------------------------------------------------------------- full profile + UI


def _fast_profile() -> Any:
    p = load_profiles()["discovery"]
    for s in p.steps:
        if s.module == "discovery.hosts":
            s.config["lldp_s"] = 0.1
        if s.module == "discovery.snmp":
            s.config.update(rate_interval_s=0.2, timeout_s=0.2, retries=0)
    return p


async def test_discovery_profile_on_mock(db: Database, registry: HardwareRegistry, tmp_path: Path) -> None:
    write_db(tmp_path / "oui.sqlite", [("0004f2", 24, "Polycom"), ("509291", 24, "Espressif Inc.")])
    store = EngagementStore(db, AuditLog(db))
    await store.create(_eng(), "test")
    repo = Repository(db)

    def resolve(step: ModuleStep) -> ModuleStep:
        if step.module == "discovery.snmp":
            return step.model_copy(update={"config": {**step.config, "credentials": [LAB.model_dump()]}})
        return step

    at = AutoTest(
        ModuleRunner(all_modules(), repo, AuditLog(db)),
        registry,
        repo,
        net=MockNet(dup_ip=True, port_errors=True),
        guard_factory=store.guard,
        oui=OuiDb(tmp_path / "oui.sqlite"),
        resolve=resolve,
    )
    at.start(_fast_profile())
    run = await at.wait()
    assert run is not None and run.subnet == "192.168.1.0/24"
    steps = {s.module: s for s in run.steps}
    assert steps["discovery.hosts"].status == "warn" and steps["discovery.snmp"].status == "pass", run.steps
    results = {r.module_id: r for r in await repo.results(run.run_id)}
    inv = results["discovery.inventory"]
    hosts = {h["ip"]: h for h in inv.details["hosts"]}
    assert hosts["192.168.1.60"]["vendor"] == "Polycom" and inv.metrics["oui_db"] is True
    assert inv.status == "warn"  # dup IP is high severity
    rules = {f.rule_id for f in await repo.findings(run.run_id)}
    assert {"discovery.dup_ip", "snmp.if_errors"} <= rules
    assert len(json.dumps(inv.model_dump(mode="json"))) < 512 * 1024


@pytest.fixture
async def app(settings: Settings) -> AsyncIterator[Any]:
    a = create_app(settings, test_net=MockNet())
    async with a.router.lifespan_context(a):
        yield a


def _kiosk(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 40000)), base_url="http://t"
    )


async def test_ui_settings_engagement_and_snmp(app: Any) -> None:
    async with _kiosk(app) as k:
        page = await k.get("/s/settings")
        assert "Start engagement" in page.text and "SNMP credentials" in page.text
        r = await k.post(
            "/settings/engagement", data={"name": "lab", "authorized_by": "me", "cidrs": "192.168.1.0/24"}
        )
        assert "Confirm" in r.text
        r = await k.post(
            "/settings/engagement",
            data={
                "name": "lab",
                "authorized_by": "me",
                "cidrs": "192.168.1.0/24",
                "hours": "2",
                "snmp_only": "1",
                "confirm": "yes",
            },
        )
        assert "active until" in r.text
        r = await k.post("/settings/snmp", data={"label": "lab", "version": "2c", "community": "netlab"})
        assert "saved" in r.text
        r = await k.post(
            "/settings/snmp",
            data={"label": "v3", "version": "3", "user": "u", "auth": "sha", "auth_password": "short"},
        )
        assert "at least 8" in r.text
        page = await k.get("/s/settings")
        assert "End engagement" in page.text and "v2c · community" in page.text and "netlab" not in page.text
        stored = json.loads((app.state.settings.data_dir / "secrets.json").read_text())
        assert "netlab" in stored["snmp"]["creds"]
        assert (await k.post("/settings/snmp/lab/delete")).status_code == 200
        assert "snmp" not in json.loads((app.state.settings.data_dir / "secrets.json").read_text())
        assert "ended" in (await k.post("/settings/engagement/end")).text


async def test_ui_discovery_run_and_views(app: Any) -> None:
    async with _kiosk(app) as k:
        page = await k.get("/s/discovery")
        assert page.status_code == 200 and "needs an engagement" in page.text
        bad = await k.post("/discovery/run", data={"snmp_targets": "10.0.0.0/8"})
        assert "SNMP targets" in bad.text
        r = await k.post("/discovery/run")
        assert r.status_code == 200 and "Discovery" in r.text
        run = await app.state.autotest.wait()
        view = await k.get(f"/partials/discovery/view/{run.run_id}")
        assert "192.168.1.30" in view.text and "office-printer" in view.text and "<svg" in view.text
        printers = await k.get(f"/partials/discovery/view/{run.run_id}?cat=printer")
        assert "192.168.1.30" in printers.text and "192.168.1.80" not in printers.text
        host = await k.get(f"/partials/discovery/host/{run.run_id}/192.168.1.80")
        assert "LAPTOP-SIM1" in host.text and "Windows" in host.text
        assert (await k.get(f"/partials/discovery/host/{run.run_id}/not-an-ip")).status_code == 400
        # SNMP skipped without an engagement, and said so
        assert "not authorized" in view.text or "SNMP:" in view.text


def test_mock_hosts_are_synthetic() -> None:
    # The repo is public: mock hosts are invented, on a documentation-style private range.
    assert all(str(h["ip"]).startswith("192.168.1.") for h in HOSTS)


async def test_asyncio_noop() -> None:
    await asyncio.sleep(0)


async def test_hosts_behind_an_unpolled_switch_are_not_attached_to_the_uplink() -> None:
    net = MockNet()
    lease = await net.dhcp("t")
    scan = await net.discover_hosts("t", lease, HostScanConfig())
    devs = await net.snmp_poll("t", ["192.168.1.1", "192.168.1.2"], [LAB], ["192.168.1.0/24"], FAST)
    neighbors = await net.listen_neighbors("t", 0)
    inv = {h.ip: h for h in build_inventory(scan.hosts, {}, devs, neighbors, lease)}
    assert not inv["192.168.1.40"].port  # only seen on idf2's uplink to the (unpolled) core
    assert inv["192.168.1.30"].port == "gi1/0/5"
    ap = next(n for d in devs for n in d.neighbors if n.remote_name == "ap-lobby")
    assert ap.remote_port == "uplink"  # a 6-character port name is not a MAC address
    svg = str(render(topology(devs, neighbors, list(inv.values()), "gi1/0/7")))
    assert "core-sw1" in svg and "6 hosts" in svg


def test_classify_ttl255_is_embedded_not_infrastructure() -> None:
    """Seen on a real LAN: smart plugs and cameras answer ICMP with TTL 255; they are not network gear."""

    def cat(vendor: str, ttl: int | None = 255) -> str:
        return classify(HostSeen(ip="192.0.2.30", ttl=ttl), vendor, None, [], False)[0]

    assert cat("Example Plug Co") == "iot"
    assert cat("Wyze Labs Inc") == "camera"
    assert cat("Ring LLC") == "camera"
    assert cat("Ubiquiti Inc", ttl=64) == "network"
    assert cat("", ttl=None) == "unknown"


def test_snmp_device_listed_even_if_it_missed_the_arp_sweep() -> None:
    """Seen on a real LAN: the core switch skipped one ARP sweep but answered SNMP; it must stay listed."""

    dev = SnmpDevice(target="192.0.2.50", ok=True, sys_name="sim-sw", services=2)
    inv = {h.ip: h for h in build_inventory([], {}, [dev], [], None)}
    assert inv["192.0.2.50"].category == "switch" and inv["192.0.2.50"].snmp
    assert build_inventory([], {}, [SnmpDevice(target="192.0.2.51", ok=False)], [], None) == []


def test_topology_infers_link_from_fdb_when_lldp_is_silent() -> None:
    """Seen on a real LAN: the polled switch's LLDP table lacked the router, leaving it an island,
    although its FDB had the router's MAC on one port."""

    sw = SnmpDevice(target="192.0.2.50", ok=True, sys_name="sim-core", services=2)
    inv = [
        InvHost(ip="192.0.2.1", mac="02:00:00:00:00:01", category="router", switch="sim-core", port="p16"),
        InvHost(ip="192.0.2.50", category="switch"),
        InvHost(ip="192.0.2.60", name="cam", category="camera", switch="sim-core", port="p3"),
    ]
    inv[0] = inv[0].model_copy(update={"name": "sim-gw"})
    gw = SnmpDevice(target="192.0.2.1", ok=True, sys_name="sim-gw", services=4)
    topo = topology([sw, gw], [], inv, None)
    fdb = [ln for ln in topo["links"] if ln["proto"] == "fdb"]
    assert fdb == [{"a": "sim-core", "a_port": "p16", "b": "sim-gw", "b_port": "", "proto": "fdb"}]
    assert topo["ports"] == {"sim-core": {"p3": ["192.0.2.60"]}}  # the router isn't counted as a host
    assert 'class="tl inferred"' in render(topo)
    assert {n["id"]: n["kind"] for n in topo["nodes"]}["sim-gw"] == "router"
