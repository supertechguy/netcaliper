# SPDX-License-Identifier: GPL-3.0-only
"""Phase 6: nmap arguments/parsing, CVE enrichment, policy, rogue, posture, segmentation, UI.
All data is synthetic (RFC 5737 / RFC 1918 documentation-style addresses, made-up CVE ids)."""

from __future__ import annotations

import gzip
import json
import re
import shutil
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from netcaliper.agent.server import make_handlers
from netcaliper.core import cve_mock
from netcaliper.core.audit import AuditLog
from netcaliper.core.cve import CveLookup, parse_nvd, to_cpe23
from netcaliper.core.db import Database
from netcaliper.core.engagement import Engagement, EngagementStore
from netcaliper.core.https import Response
from netcaliper.core.ids import utcnow
from netcaliper.core.policy import (
    BUILTIN_POLICIES,
    Cond,
    Known,
    Rule,
    When,
    evaluate,
    load_policy,
    parse_policy_text,
)
from netcaliper.core.repo import Repository
from netcaliper.core.rpc import Peer, RpcError
from netcaliper.drivers.registry import HardwareRegistry
from netcaliper.modules.autotest import AutoTest, load_profiles
from netcaliper.modules.base import RunContext
from netcaliper.modules.policy import grade_ssid, rogue_checks, sec_class
from netcaliper.modules.registry import all_modules
from netcaliper.modules.runner import ModuleRunner, ModuleStep
from netcaliper.modules.security import NmapConfig
from netcaliper.modules.segmentation import SegConfig, SegMatrix, verdict
from netcaliper.net.mock import MockNet
from netcaliper.net.nmap import NSE_ALLOWLIST, NSE_FORBIDDEN, NmapOptions, as_networks, build_args, parse_xml

PEER = Peer(pid=1, uid=0, gid=0)
SCRIPT_DB = Path("/usr/share/nmap/scripts/script.db")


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


# ---------------------------------------------------------------- nmap arguments


def test_build_args_presets_and_limits() -> None:
    quick = build_args(NmapOptions(), ["192.168.1.0/24"], "eth9")
    assert quick[:4] == ["nmap", "--privileged", "-oX", "-"] and quick[-2:] == ["--", "192.168.1.0/24"]
    assert "--top-ports" in quick and "100" in quick and "-sV" not in quick and "--script" not in quick
    assert quick[quick.index("--max-rate") + 1] == "300" and "-T3" in quick and "-n" in quick
    deep = build_args(NmapOptions(preset="deep"), ["192.168.1.5"], "eth9")
    scripts = deep[deep.index("--script") + 1].split(",")
    assert scripts == list(NSE_ALLOWLIST) and "-O" in deep and "-sV" in deep
    assert build_args(NmapOptions(preset="ping"), ["192.168.1.5"], "eth9")[10:].count("-sn") == 1
    ports = build_args(NmapOptions(ports="22,80,8000-8100"), ["192.168.1.5"], "eth9")
    assert ports[ports.index("-p") + 1] == "22,80,8000-8100" and "--top-ports" not in ports


@pytest.mark.parametrize(
    "bad",
    ["example.com", "192.168.1.1;reboot", "-oN/tmp/x", "10.0.0.0/16", "192.168.1.9-3", "--script=all"],
)
def test_targets_are_addresses_only(bad: str) -> None:
    with pytest.raises(ValueError):
        NmapConfig(targets=[bad])


@pytest.mark.parametrize("bad", ["22;id", "0", "70000", "1-0", "http"])
def test_ports_validated(bad: str) -> None:
    with pytest.raises(ValueError):
        NmapOptions(ports=bad)


def test_ranges_become_networks_for_the_guard() -> None:
    cfg = NmapConfig(targets=["192.168.1.10-13", "192.168.1.20"])
    assert cfg.scope_targets() == ["192.168.1.10/31", "192.168.1.12/31", "192.168.1.20/32"]
    assert as_networks(["2001:db8::/126"]) == ["2001:db8::/126"]


@pytest.mark.skipif(not SCRIPT_DB.exists(), reason="nmap not installed")
def test_nse_allowlist_is_safe_per_installed_nmap() -> None:
    db = SCRIPT_DB.read_text()
    for s in NSE_ALLOWLIST:
        m = re.search(r'filename = "' + re.escape(s) + r'\.nse", categories = \{([^}]*)\}', db)
        assert m, f"{s} missing from nmap's script.db"
        cats = set(re.findall(r'"(\w+)"', m[1]))
        assert not cats & NSE_FORBIDDEN, (s, cats)
        assert cats & {"safe", "version"}, (s, cats)
        assert "auth" not in cats or s == "ftp-anon", (s, cats)  # the one documented login attempt


# ---------------------------------------------------------------- nmap XML

XML = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95">
<host><status state="up"/><address addr="192.168.1.30" addrtype="ipv4"/>
<address addr="3C:2A:F4:00:00:30" addrtype="mac" vendor="Brother"/>
<hostnames><hostname name="printer.lan" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="JetDirect ftpd"/>
<script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
<port protocol="tcp" portid="25"><state state="closed"/><service name="smtp"/></port>
<port protocol="tcp" portid="443"><state state="open"/>
<service name="http" product="nginx" version="1.18.0" tunnel="ssl">
<cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe></service>
<script id="ssl-cert" output="Subject: commonName=printer&#xa;Not valid after: 2020-01-01">
<table key="subject"><elem key="commonName">printer</elem></table>
<table key="issuer"><elem key="commonName">printer</elem></table>
<table key="pubkey"><elem key="bits">1024</elem></table>
<table key="validity"><elem key="notAfter">2020-01-01T00:00:00</elem></table>
</script>
<script id="ssl-heartbleed" output="VULNERABLE:&#xa;  State: VULNERABLE"/>
</port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.4"/>
<script id="ssh2-enum-algos"
 output="kex_algorithms: diffie-hellman-group1-sha1 curve25519-sha256 encryption: aes128-cbc"/>
</port>
</ports>
<hostscript><script id="smb2-security-mode" output="3:1:1: Message signing enabled but not required"/>
<script id="smb-protocols" output="dialects: NT LM 0.12 (SMBv1) [dangerous], 2:1:0"><table key="dialects">
<elem>NT LM 0.12 (SMBv1) [dangerous]</elem><elem>2:1:0</elem></table></script></hostscript>
<os><osmatch name="HP embedded" accuracy="91"/></os>
</host>
<host><status state="down"/><address addr="192.168.1.31" addrtype="ipv4"/></host>
<runstats><finished elapsed="42.10" exit="success"/><hosts up="1" down="1" total="2"/></runstats>
</nmaprun>"""


def test_parse_xml_extracts_ports_cpe_and_facts() -> None:
    s = parse_xml(XML)
    assert (s.hosts_up, s.hosts_total, s.elapsed_s, s.version) == (1, 2, 42.1, "7.95")
    (h,) = s.hosts
    assert (h.ip, h.mac, h.vendor, h.hostnames, h.os) == (
        "192.168.1.30",
        "3c:2a:f4:00:00:30",
        "Brother",
        ["printer.lan"],
        ["HP embedded (91%)"],
    )
    ports = {p.port: p for p in h.ports}
    assert set(ports) == {21, 22, 443}  # closed ports are not kept
    assert ports[21].facts == {"ftp_anonymous": True}
    f443 = ports[443].facts
    assert f443["cert_self_signed"] and f443["cert_not_after"].startswith("2020") and f443["ssl_heartbleed"]
    assert ports[443].tunnel == "ssl" and ports[443].cpe == ["cpe:/a:igor_sysoev:nginx:1.18.0"]
    assert ports[22].facts["ssh_weak_algos"] == ["-cbc", "diffie-hellman-group1-sha1"]
    assert h.facts["smb1"] and h.facts["smb_signing_required"] is False


def test_parse_xml_trims_script_output() -> None:
    big = b"A" * 5000
    x = XML.replace(b"Anonymous FTP login allowed (FTP code 230)", b"Anonymous FTP login allowed " + big)
    out = parse_xml(x).hosts[0].ports[0].scripts["ftp-anon"]
    assert len(out) == 512 and out.endswith("…")


# ---------------------------------------------------------------- nmap through runner + agent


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


LEASE = {"ip": "192.168.1.57", "prefixlen": 24, "router": "192.168.1.1"}


async def test_nmap_through_runner_and_agent(
    sysfs: Path, db: Database, registry: HardwareRegistry, tmp_path: Path
) -> None:
    store = EngagementStore(db, AuditLog(db))
    agent = _Agent(make_handlers("ncal-test", sysfs, net=MockNet()))
    repo = Repository(db, tmp_path / "artifacts")
    runner = ModuleRunner(all_modules(), repo, AuditLog(db))
    step = ModuleStep(module="security.nmap", config={"preset": "deep"})

    async def ctx() -> RunContext:
        c = RunContext(
            run_id=_run_id(), hardware=registry, guard=await store.guard(), ifname="eth1", agent=agent
        )
        c.session = {"lease": dict(LEASE)}
        await _save_run(repo, c.run_id)
        return c

    r = await runner.run_step(await ctx(), step)
    assert r.status == "skipped" and "not authorized" in r.message and agent.calls == []
    await store.create(_eng(excluded_cidrs=["192.168.1.40/32"]), "test")
    r = await runner.run_step(await ctx(), step)  # auto target = the /24, which overlaps the exclusion
    assert r.status == "skipped" and "192.168.1.0/24" in r.message
    good = ModuleStep(
        module="security.nmap", config={"preset": "deep", "targets": ["192.168.1.1-3", "192.168.1.30"]}
    )
    c = await ctx()
    r = await runner.run_step(c, good)
    assert r.status == "pass", r.message
    assert r.metrics["hosts_up"] == 4 and r.metrics["open_ports"] == 11, r.metrics
    assert agent.calls[-1]["authorization"]["nets"] == ["192.168.1.1/32", "192.168.1.2/31", "192.168.1.30/32"]
    assert {h["ip"] for h in c.session["nmap"]["hosts"]} == {
        "192.168.1.1",
        "192.168.1.2",
        "192.168.1.3",
        "192.168.1.30",
    }
    (art,) = r.artifacts  # raw XML: a local file; only name/size/hash in the (synced) result
    assert art.name == "nmap.xml.gz" and art.size > 0
    path = await repo.artifact_path(c.run_id, "nmap.xml.gz")
    assert path and gzip.decompress(path.read_bytes()).startswith(b"<?xml")
    assert "nmaprun" not in json.dumps(r.model_dump(mode="json"))
    # the agent refuses the same call widened beyond its authorization
    sent = agent.calls[-1]
    widened = {**sent, "config": {**sent["config"], "targets": ["192.168.1.0/24"]}}
    with pytest.raises(RpcError, match="outside"):
        await agent.h["module.run"](widened, PEER)


def _run_id() -> str:
    from netcaliper.core.ids import new_id

    return new_id()


async def _save_run(repo: Repository, run_id: str) -> None:
    from netcaliper.core.records import TestRun

    await repo.save(TestRun(id=run_id, profile_id="security"))


# ---------------------------------------------------------------- CVE enrichment


def test_cpe_conversion() -> None:
    assert to_cpe23("cpe:/a:openbsd:openssh:7.4") == "cpe:2.3:a:openbsd:openssh:7.4"
    assert to_cpe23("cpe:/a:openbsd:openssh") is None  # no version: far too broad to look up
    assert to_cpe23("cpe:/o:linux:linux_kernel:5.4") == "cpe:2.3:o:linux:linux_kernel:5.4"
    assert to_cpe23("cpe:/a:x:y:1.0&apiKey=z") is None
    assert to_cpe23("cpe:/a:samba:samba:4") is None  # a bare major matches nearly every CVE
    assert to_cpe23("cpe:/a:matt_johnston:dropbear_ssh_server:2019.78") is not None
    assert to_cpe23("cpe:/a:vendor:fw:7r2") is not None


def test_parse_nvd_picks_best_metric_and_sorts() -> None:
    body = json.dumps(
        {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-1999-0001",
                        "metrics": {
                            "cvssMetricV2": [{"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}]
                        },
                    }
                },
                {
                    "cve": {
                        "id": "CVE-1999-0002",
                        "metrics": {
                            "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]
                        },
                    }
                },
                {"cve": {"id": "not-a-cve"}},
            ]
        }
    ).encode()
    out = parse_nvd(body)
    assert [(c.id, c.cvss, c.severity) for c in out] == [
        ("CVE-1999-0002", 9.8, "CRITICAL"),
        ("CVE-1999-0001", 5.0, "MEDIUM"),
    ]


async def test_cve_lookup_caches_and_reports_offline(db: Database, tmp_path: Path) -> None:
    calls: list[str] = []

    async def fetch(method: str, url: str, **kw: Any) -> Response:
        calls.append(url)
        return await cve_mock.fetch(method, url, **kw)

    look = CveLookup(db, tmp_path, fetch=fetch)
    look.interval = 0.0
    first = await look.lookup("cpe:/a:openbsd:openssh:7.4")
    assert first and first[0].id == "CVE-1999-90001" and first[0].cvss == 9.8
    assert await look.lookup("cpe:/a:openbsd:openssh:7.4") == first and len(calls) == 1  # cached
    assert await look.kev() == {"CVE-1999-90001"} and (tmp_path / "kev.json").exists()

    async def offline(method: str, url: str, **kw: Any) -> Response:
        raise OSError("no route")

    look2 = CveLookup(db, tmp_path, fetch=offline)
    look2.interval = 0.0
    assert await look2.lookup("cpe:/a:samba:samba:4.9.5") is None  # not checked ≠ no CVEs
    assert await look2.kev() == {"CVE-1999-90001"}  # falls back to the stored catalog


async def test_cve_lookup_is_paced(db: Database, tmp_path: Path) -> None:
    import time

    look = CveLookup(db, tmp_path, fetch=cve_mock.fetch)
    look.interval = 0.2
    t0 = time.monotonic()
    for v in ("7.4", "7.5", "7.6"):
        await look.lookup(f"cpe:/a:openbsd:openssh:{v}")
    assert time.monotonic() - t0 >= 0.4 and look.requests == 3
    assert CveLookup(db, tmp_path, api_key="k").interval < 1 < CveLookup(db, tmp_path).interval


async def test_vuln_module_findings(db: Database, registry: HardwareRegistry, tmp_path: Path) -> None:
    from netcaliper.net.sec_mock import scan

    look = CveLookup(db, tmp_path, fetch=cve_mock.fetch)
    look.interval = 0.0
    s, _ = scan(["192.168.1.0/24"], NmapOptions(preset="standard"))
    runner = ModuleRunner(all_modules(), None, AuditLog(db))
    c = RunContext(
        run_id="r1", hardware=registry, guard=await EngagementStore(db, AuditLog(db)).guard(), cve=look
    )
    c.session = {"nmap": s.model_dump(mode="json")}
    r = await runner.run_step(c, ModuleStep(module="security.vuln"))
    assert r.status == "fail" and r.metrics["kev"] == 1 and r.metrics["cves"] == 5, r.message
    top = r.details["cves"][0]
    assert top["cve"] == "CVE-1999-90001" and top["kev"] and top["where"] == "192.168.1.20:22"
    c2 = RunContext(run_id="r2", hardware=registry, guard=c.guard)
    c2.session = c.session
    r2 = await runner.run_step(c2, ModuleStep(module="security.vuln"))
    assert r2.status == "skipped" and "off" in r2.message


def test_nmap_on_path_for_netns_tests() -> None:
    # the netns suite uses the real binary; make the dependency visible when it's missing locally
    if shutil.which("nmap") is None:
        pytest.skip("nmap not installed")


# ---------------------------------------------------------------- policy engine


def _rule(**kw: Any) -> Rule:
    return Rule.model_validate({"id": "t.x", "title": "t", "severity": "low", "entity": "service", **kw})


@pytest.mark.parametrize(
    ("cond", "entity", "hit"),
    [
        ({"field": "port", "op": "eq", "value": 23}, {"port": 23}, True),
        ({"field": "port", "op": "ne", "value": 23}, {"port": 23}, False),
        ({"field": "port", "op": "in", "value": [21, 23]}, {"port": 21}, True),
        ({"field": "port", "op": "not_in", "value": [21, 23]}, {"port": 21}, False),
        (
            {"field": "tls_versions", "op": "contains", "value": "TLSv1.0"},
            {"tls_versions": ["TLSv1.0"]},
            True,
        ),
        (
            {"field": "tls_versions", "op": "not_contains", "value": "TLSv1.3"},
            {"tls_versions": ["TLSv1.2"]},
            True,
        ),
        ({"field": "product", "op": "regex", "value": "^openssh"}, {"product": "OpenSSH"}, True),
        ({"field": "cvss", "op": "gt", "value": 9}, {"cvss": 9.8}, True),
        ({"field": "cvss", "op": "lt", "value": 9}, {"cvss": True}, False),  # bools aren't numbers
        ({"field": "facts.bits", "op": "lt", "value": 2048}, {"facts": {"bits": 1024}}, True),
        ({"field": "x", "op": "exists"}, {"x": []}, False),
        ({"field": "x", "op": "missing"}, {}, True),
        ({"field": "x", "op": "eq", "value": 1}, {}, False),
    ],
)
def test_policy_operators(cond: dict[str, Any], entity: dict[str, Any], hit: bool) -> None:
    r = _rule(when={"all": [cond]})
    assert bool(evaluate([r], {"service": [{**entity, "label": "e"}]})) is hit


@pytest.mark.parametrize(
    "bad",
    [
        {"field": "port", "op": "in", "value": 23},
        {"field": "port", "op": "gt", "value": "9"},
        {"field": "p", "op": "regex", "value": "("},
        {"field": "__class__", "op": "exists"},
        {"field": "a.b.c.d.e", "op": "exists"},
        {"field": "p", "op": "eval", "value": "1"},
    ],
)
def test_policy_rejects_bad_conditions(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        Cond.model_validate(bad)


def test_policy_when_needs_conditions_and_any_semantics() -> None:
    with pytest.raises(ValueError):
        When()
    r = _rule(
        when={
            "all": [{"field": "a", "op": "eq", "value": 1}],
            "any": [{"field": "b", "op": "eq", "value": 1}, {"field": "c", "op": "eq", "value": 1}],
        }
    )
    ents = {"service": [{"a": 1, "c": 1, "label": "yes"}, {"a": 1, "label": "no"}]}
    (h,) = evaluate([r], ents)
    assert h.subjects == ["yes"]


def test_policy_precedence_disable_and_skips(tmp_path: Path) -> None:
    cloud, local = tmp_path / "cloud", tmp_path / "local"
    cloud.mkdir()
    local.mkdir()
    (cloud / "a.yaml").write_text(
        "rules:\n"
        "  - {id: svc.telnet, title: Telnet (cloud), severity: high, entity: service,"
        " when: {all: [{field: port, op: eq, value: 23}]}}\n"
        "  - {id: bad rule, title: x, severity: low, entity: service,"
        " when: {all: [{field: p, op: exists}]}}\n"
        "known: {dhcp_servers: [192.0.2.1], ssids: {LabNet: {bssids: ['02:00:00:00:00:01']}}}\n"
    )
    (cloud / "broken.yaml").write_text("rules: [\n")
    (local / "b.yaml").write_text(
        "disable: [svc.ftp-cleartext]\n"
        "known: {dhcp_servers: [192.0.2.2], ssids: {LabNet: {ouis: ['02:00:01'], min_security: wpa2}}}\n"
    )
    pol = load_policy([(BUILTIN_POLICIES, "builtin"), (cloud, "cloud"), (local, "local")])
    ids = {r.id: r for r in pol.rules}
    assert ids["svc.telnet"].severity == "high" and ids["svc.telnet"].source == "cloud"
    assert "svc.ftp-cleartext" not in ids and "host.smb1" in ids
    assert any("bad rule" in s for s in pol.skipped) and any("broken.yaml" in s for s in pol.skipped)
    assert pol.known.dhcp_servers == ["192.0.2.1", "192.0.2.2"]
    lab = pol.known.ssids["LabNet"]
    assert lab.bssids == ["02:00:00:00:00:01"] and lab.ouis == ["02:00:01"] and lab.min_security == "wpa2"
    assert pol.sources == {"builtin": 1, "cloud": 1, "local": 1}


def test_policy_text_and_known_validation() -> None:
    with pytest.raises(ValueError):
        parse_policy_text("- just a list")
    with pytest.raises(ValueError):
        Known.model_validate({"dhcp_servers": ["not-an-ip"]})
    with pytest.raises(ValueError):
        Known.model_validate({"ssids": {"x": {"bssids": ["zz:zz"]}}})


# ---------------------------------------------------------------- Wi-Fi posture + rogue


def _b(ssid: str, bssid: str, akms: list[str], **kw: Any) -> dict[str, Any]:
    return {
        "ssid": ssid,
        "bssid": bssid,
        "akms": akms,
        "security": kw.pop("security", "WPA2-Personal"),
        "pmf": "no",
        **kw,
    }


def test_security_classes_and_grades() -> None:
    assert sec_class(_b("a", "x", [], security="Open")) == "open"
    assert sec_class(_b("a", "x", [], security="WEP")) == "wep"
    assert sec_class(_b("a", "x", ["psk", "sae"])) == "transition"
    assert sec_class(_b("a", "x", ["sae"])) == "wpa3"
    assert sec_class(_b("a", "x", ["8021x"])) == "wpa2-ent"
    assert sec_class(_b("a", "x", ["owe"])) == "owe"
    assert sec_class(_b("a", "x", ["psk"], pairwise=["tkip"])) == "wpa"
    assert grade_ssid("a", [_b("a", "x", ["sae"], pmf="required")])["grade"] == "A"
    assert grade_ssid("a", [_b("a", "x", ["psk"], pmf="capable")])["grade"] == "B"
    assert grade_ssid("a", [_b("a", "x", ["psk"])])["grade"] == "C"  # no PMF
    g = grade_ssid("a", [_b("a", "x", ["psk"], pairwise=["ccmp", "tkip"], wps=True, pmf="capable")])
    assert g["grade"] == "F" and "TKIP" in g["reasons"] and "WPS" in g["reasons"]
    mixed = grade_ssid("a", [_b("a", "x", ["sae"], pmf="required"), _b("a", "y", ["psk"], pmf="capable")])
    assert mixed["grade"] == "C" and "disagree" in mixed["reasons"]


def test_rogue_checks_against_baseline() -> None:
    known = Known.model_validate(
        {
            "ssids": {
                "LabNet": {"bssids": ["02:00:00:00:00:01"], "ouis": ["02:00:01"], "min_security": "wpa2"}
            },
            "dhcp_servers": ["192.0.2.1"],
            "ipv6_routers": ["fe80::1"],
            "switches": ["lab-core"],
        }
    )
    session = {
        "wifi_scan": [
            _b("LabNet", "02:00:00:00:00:01", ["psk"]),  # listed
            _b("LabNet", "02:00:01:aa:bb:cc", ["psk"]),  # OUI listed
            _b("LabNet", "02:66:66:00:00:01", [], security="Open"),  # evil twin, and open
            _b("Elsewhere", "02:77:00:00:00:01", []),  # not a known SSID: ignored
        ],
        "lease": {
            "offers": [
                {"server_id": "192.0.2.1", "yiaddr": "192.0.2.50"},
                {"server_id": "198.51.100.9", "yiaddr": "198.51.100.20"},
            ]
        },
        "ras": [
            {"router": "fe80::1", "lifetime_s": 1800},
            {"router": "fe80::bad", "lifetime_s": 1800},
            {"router": "fe80::2", "lifetime_s": 0},
        ],
        "neighbors": [
            {"system_name": "lab-core", "chassis_id": "c"},
            {"system_name": "", "chassis_id": "02:99:00:00:00:01"},
        ],
    }
    rows = rogue_checks(session, known)
    got = {(r["rule"], r["subject"].split(" ")[0]) for r in rows}
    assert got == {
        ("rogue.ap", "LabNet"),
        ("rogue.weak-security", "LabNet"),
        ("rogue.dhcp", "198.51.100.9"),
        ("rogue.ipv6-router", "fe80::bad"),
        ("rogue.switch", "02:99:00:00:00:01"),
    }, rows


# ---------------------------------------------------------------- segmentation


def test_segmentation_matrix_validation() -> None:
    with pytest.raises(ValueError):
        SegMatrix.model_validate({"sources": [{"name": "a"}, {"name": "a"}]})
    with pytest.raises(ValueError):
        SegMatrix.model_validate({"sources": [{"name": "g", "kind": "vlan"}]})  # no VLAN id
    with pytest.raises(ValueError):
        SegMatrix.model_validate(
            {"sources": [{"name": "a"}], "probes": [{"target": "192.0.2.1", "expect": {"b": "deny"}}]}
        )
    with pytest.raises(ValueError):
        SegMatrix.model_validate({"probes": [{"target": "example.com"}]})
    assert [verdict(e, r) for e, r in [("deny", True), ("allow", False), ("allow", True), (None, True)]] == [
        "leak",
        "blocked",
        "ok",
        "info",
    ]
    cfg = SegConfig.model_validate(
        {"probes": [{"target": "192.168.1.40", "port": 445}, {"target": "192.168.1.1"}]}
    )
    assert cfg.scope_targets() == ["192.168.1.1", "192.168.1.40"]


MATRIX = {
    "sources": [{"name": "corp", "kind": "native"}, {"name": "guest", "kind": "vlan", "vlan": 30}],
    "probes": [
        {
            "name": "NAS SMB",
            "target": "192.168.1.40",
            "port": 445,
            "expect": {"corp": "allow", "guest": "deny"},
        },
        {
            "name": "printer",
            "target": "192.168.1.30",
            "port": 9100,
            "expect": {"corp": "allow", "guest": "deny"},
        },
        {"name": "gateway", "target": "192.168.1.1", "expect": {"corp": "allow"}},
    ],
}


@pytest.mark.parametrize("leak", [False, True])
async def test_segmentation_through_runner_and_agent(
    sysfs: Path, db: Database, registry: HardwareRegistry, leak: bool
) -> None:
    store = EngagementStore(db, AuditLog(db))
    agent = _Agent(make_handlers("ncal-test", sysfs, net=MockNet(seg_leak=leak)))
    runner = ModuleRunner(all_modules(), None, AuditLog(db))
    c = RunContext(run_id="r5", hardware=registry, guard=await store.guard(), ifname="eth1", agent=agent)
    c.session = {
        "lease": {
            **LEASE,
            "server_id": "192.168.1.1",
            "discover_to_offer_ms": 1,
            "request_to_ack_ms": 1,
            "total_ms": 2,
        }
    }
    step = ModuleStep(module="security.segmentation", config=MATRIX)
    r = await runner.run_step(c, step)
    assert r.status == "skipped" and agent.calls == []
    await store.create(_eng(authorized_cidrs=["192.168.1.0/24"]), "test")
    c.guard = await store.guard()
    r = await runner.run_step(c, step)
    assert agent.calls[-1]["authorization"]["nets"] == [
        "192.168.1.1",
        "192.168.1.30",
        "192.168.1.40",
    ]
    rows = {(s["source"], s["probe"]): s for s in r.details["segments"]}
    assert rows[("corp", "NAS SMB")]["verdict"] == "ok" and rows[("guest", "printer")]["verdict"] == "ok"
    assert rows[("guest", "gateway")]["verdict"] == "info"  # no expectation: reported only
    assert {s["name"]: s["ip"] for s in r.details["sources"]} == {
        "corp": "192.168.1.57",
        "guest": "10.30.0.50/24",
    }
    if leak:
        assert (
            r.status == "fail" and rows[("guest", "NAS SMB")]["verdict"] == "leak" and r.metrics["leaks"] == 1
        )
    else:
        assert r.status == "pass" and r.metrics["leaks"] == 0 and r.metrics["checked"] == 5, r.message


# ---------------------------------------------------------------- full profiles on mock


async def test_security_profile_on_mock(db: Database, registry: HardwareRegistry, tmp_path: Path) -> None:
    store = EngagementStore(db, AuditLog(db))
    await store.create(_eng(), "test")
    repo = Repository(db, tmp_path / "artifacts")
    look = CveLookup(db, tmp_path, fetch=cve_mock.fetch)
    look.interval = 0.0
    pol = load_policy([(BUILTIN_POLICIES, "builtin")])
    pol.known = Known.model_validate({"dhcp_servers": ["192.168.1.1"]})

    async def policy() -> Any:
        return pol

    at = AutoTest(
        ModuleRunner(all_modules(), repo, AuditLog(db)),
        registry,
        repo,
        net=MockNet(rogue_dhcp=True),
        guard_factory=store.guard,
        cve=lambda: look,
        policy=policy,
    )
    p = load_profiles()["security"]
    for s in p.steps:
        if s.module == "discovery.hosts":
            s.config["lldp_s"] = 0.1
        if s.module == "security.nmap":
            s.config["preset"] = "deep"
    at.start(p)
    run = await at.wait()
    assert run is not None
    st = {s.module: s for s in run.steps}
    assert st["security.nmap"].status == "pass", st["security.nmap"].message
    assert st["security.vuln"].status == "fail" and st["security.rogue"].status == "fail"
    rules = {f.rule_id for f in await repo.findings(run.run_id)}
    expect = {
        "svc.telnet",
        "svc.ftp-anonymous",
        "svc.tls-legacy",
        "svc.cert-self-signed",
        "svc.cert-expired",
        "svc.ssh-weak-algos",
        "svc.rdp-no-nla",
        "host.smb1",
        "host.smb-signing",
        "vuln.kev",
        "vuln.cve",
        "rogue.dhcp",
    }
    assert expect <= rules, expect - rules
    results = {r.module_id: r for r in await repo.results(run.run_id)}
    for r in results.values():
        assert len(json.dumps(r.model_dump(mode="json"))) < 512 * 1024
    v = {x["rule"]: x for x in results["security.policy"].details["violations"]}
    assert v["svc.telnet"]["subjects"] == "192.168.1.2:23/telnet, 192.168.1.30:23/telnet"


async def test_wifi_security_profile_on_mock(db: Database, registry: HardwareRegistry) -> None:
    repo = Repository(db)
    pol = load_policy([(BUILTIN_POLICIES, "builtin")])
    pol.known = Known.model_validate({"ssids": {"CorpNet": {"ouis": ["44:d9:e7"], "min_security": "wpa2"}}})

    async def policy() -> Any:
        return pol

    at = AutoTest(
        ModuleRunner(all_modules(), repo, AuditLog(db)), registry, repo, net=MockNet(), policy=policy
    )
    at.start(load_profiles()["wifi-security"])
    run = await at.wait()
    assert run is not None
    results = {r.module_id: r for r in await repo.results(run.run_id)}
    grades = {s["ssid"]: s["grade"] for s in results["security.wifiposture"].details["ssids"]}
    assert grades["CorpNet"] == "B" and grades["CorpGuest"] == "F" and grades["Corp-802.1X"] == "A", grades
    assert grades["NETGEAR-5G"] == "F"
    assert results["security.rogue"].status == "pass", results["security.rogue"].message
