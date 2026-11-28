# SPDX-License-Identifier: GPL-3.0-only
"""Security screen routes: engagement front door, scan → view → host → export, baseline, segmentation
matrix, audit log, Settings → Security. Mock hardware; synthetic data only."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import yaml

from netcaliper.core.config import Settings
from netcaliper.net.mock import MockNet
from netcaliper.web.app import create_app
from netcaliper.web.security import csv_cell

ENG = {
    "name": "lab",
    "authorized_by": "me",
    "cidrs": "192.168.1.0/24",
    "hours": "2",
    "confirm": "yes",
}


@pytest.fixture
async def app(settings: Settings) -> AsyncIterator[Any]:
    net = MockNet()
    a = create_app(settings, test_net=net)
    a.state.mock_net = net
    async with a.router.lifespan_context(a):
        yield a


def _kiosk(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 40000)), base_url="http://t"
    )


def test_csv_cells_cannot_become_formulas() -> None:
    assert csv_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert csv_cell("+1") == "'+1" and csv_cell("-1") == "'-1" and csv_cell("@x") == "'@x"
    assert csv_cell("\tx") == "'\tx"
    assert csv_cell("gw.lan") == "gw.lan" and csv_cell(None) == "" and csv_cell(3) == "3"


async def test_every_tab_renders(app: Any) -> None:
    async with _kiosk(app) as k:
        for tab in ("overview", "scan", "policy", "rogues", "posture", "segmentation", "audit"):
            page = await k.get(f"/s/security?v={tab}")
            assert page.status_code == 200, tab
            assert (await k.get(f"/partials/security/{tab}")).status_code == 200, tab
        assert (await k.get("/partials/security/nope")).status_code == 404
        assert "no engagement" in (await k.get("/s/security")).text


async def test_scan_needs_engagement_then_runs(app: Any) -> None:
    async with _kiosk(app) as k:
        r = await k.post("/security/run/security", data={"preset": "quick", "targets": "192.168.1.0/24"})
        assert "Not started" in r.text and "Start engagement" in r.text and "192.168.1.0/24" in r.text
        assert app.state.autotest.current is None
        bad = await k.post("/security/run/security", data={"targets": "10.0.0.0/8"})
        assert "Scan:" in bad.text  # too many addresses, refused before anything starts
        bad = await k.post("/security/run/security", data={"targets": "192.168.1.1;reboot"})
        assert "Scan:" in bad.text
        assert "active until" in (await k.post("/settings/engagement", data=ENG)).text
        outside = await k.post("/security/run/security", data={"targets": "192.168.2.0/28"})
        assert "Not started" in outside.text and "192.168.2.0/28" in outside.text
        r = await k.post(
            "/security/run/security", data={"preset": "deep", "targets": "192.168.1.0/24", "ports": ""}
        )
        assert r.status_code == 200 and "Security scan" in r.text
        run = await app.state.autotest.wait()
        rid = run.run_id
        assert {s.module: s.status for s in run.steps}["security.nmap"] == "pass"

        view = await k.get(f"/partials/security/view/{rid}")
        assert "192.168.1.40" in view.text and "host.smb1" in view.text and "KEV" in view.text
        host = await k.get(f"/partials/security/host/{rid}/192.168.1.40")
        assert "445/tcp" in host.text and "CVE-1999-" in host.text
        assert (await k.get(f"/partials/security/host/{rid}/x")).status_code == 400

        c = await k.get(f"/export/inventory/{rid}.csv")
        assert c.status_code == 200 and "attachment" in c.headers["content-disposition"]
        rows = list(csv.DictReader(io.StringIO(c.text)))
        nas = next(r for r in rows if r["ip"] == "192.168.1.40")
        assert "445/tcp" in nas["open_ports"] and "host.smb1" in nas["findings"] and int(nas["cves"]) >= 1
        j = (await k.get(f"/export/inventory/{rid}.json")).json()
        assert j["run_id"] == rid and any(h["ip"] == "192.168.1.30" for h in j["hosts"])
        assert (await k.get(f"/export/inventory/{rid}.xml")).status_code == 404

        overview = await k.get("/partials/security/overview")
        assert "End engagement" in overview.text
        audit = await k.get("/partials/security/audit?action=active.")
        assert "security.nmap" in audit.text and "hash chain intact" in audit.text
        policy = await k.get("/partials/security/policy")
        assert "svc.telnet" in policy.text and "builtin" in policy.text


async def test_baseline_trust_and_clear(app: Any) -> None:
    async with _kiosk(app) as k:
        empty = await k.post("/security/baseline/trust")
        assert "Nothing to trust yet" in empty.text
        await k.post("/autotest/start/wifi-security")
        await app.state.autotest.wait()
        await k.post("/autotest/start/security")  # no engagement: nmap refused, but dhcp/ipv6 ran
        await app.state.autotest.wait()
        r = await k.post("/security/baseline/trust", data={"ssid": "CorpNet"})
        assert "Baseline saved" in r.text
        path = app.state.settings.local_policies_dir / "baseline.yaml"
        known = yaml.safe_load(path.read_text())["known"]
        assert list(known["ssids"]) == ["CorpNet"] and known["dhcp_servers"] == ["192.168.1.1"]
        assert "CorpGuest" not in path.read_text()  # only what was ticked
        rogues = await k.get("/partials/security/rogues")
        assert "192.168.1.1" in rogues.text and "Clear" in rogues.text
        assert "deleted" in (await k.post("/security/baseline/clear")).text
        assert not path.exists()
        audit = await k.get("/partials/security/audit?action=baseline.")
        assert "baseline.trust" in audit.text and "baseline.clear" in audit.text


async def test_segmentation_matrix_editor_and_run(app: Any) -> None:
    app.state.mock_net.seg_leak = True
    async with _kiosk(app) as k:
        assert "Add at least one" in (await k.post("/security/run/segmentation")).text
        assert "added" in (await k.post("/security/seg/source", data={"name": "native"})).text
        r = await k.post("/security/seg/source", data={"name": "guest", "kind": "vlan", "vlan": "30"})
        assert "guest" in r.text
        bad = await k.post("/security/seg/source", data={"name": "x", "kind": "vlan"})
        assert "Source:" in bad.text
        dup = await k.post("/security/seg/source", data={"name": "guest", "kind": "vlan", "vlan": "31"})
        assert "unique" in dup.text
        r = await k.post(
            "/security/seg/probe",
            data={
                "name": "nas",
                "target": "192.168.1.40",
                "port": "445",
                "expect_native": "allow",
                "expect_guest": "deny",
            },
        )
        assert "Probe added" in r.text
        assert "Probe:" in (await k.post("/security/seg/probe", data={"target": "not-an-ip"})).text
        saved = json.loads((app.state.settings.data_dir / "segmentation.json").read_text())
        assert saved["probes"][0]["expect"] == {"native": "allow", "guest": "deny"}

        need = await k.post("/security/run/segmentation")
        assert "Not started" in need.text and "192.168.1.40" in need.text
        await k.post("/settings/engagement", data=ENG)
        await k.post("/security/run/segmentation")
        run = await app.state.autotest.wait()
        seg = {s.module: s for s in run.steps}["security.segmentation"]
        assert seg.status == "fail"  # the mock guest VLAN leaks to the NAS
        view = await k.get(f"/partials/security/view/{run.run_id}")
        assert "seg-leak" in view.text and "LEAK" in view.text

        r = await k.post("/security/seg/source/guest/delete")
        assert "removed" in r.text
        saved = json.loads((app.state.settings.data_dir / "segmentation.json").read_text())
        assert saved["probes"][0]["expect"] == {"native": "allow"}
        assert "Probe removed" in (await k.post("/security/seg/probe/0/delete")).text
        assert "No such probe" in (await k.post("/security/seg/probe/5/delete")).text


async def test_settings_security_key_is_write_only(app: Any) -> None:
    async with _kiosk(app) as k:
        page = await k.get("/s/settings")
        assert "Look up CVEs" in page.text and "not downloaded yet" in page.text
        r = await k.post("/settings/security", data={"enabled": "1", "api_key": "0000-test-key-1111"})
        assert "with an API key" in r.text
        page = await k.get("/s/settings")
        assert "NVD API key saved" in page.text and "0000-test-key-1111" not in page.text
        assert "look like an NVD" in (await k.post("/settings/security", data={"api_key": "a b"})).text
        r = await k.post("/settings/security", data={})  # disable, keep the key
        stored = json.loads((app.state.settings.data_dir / "secrets.json").read_text())["nvd"]
        assert stored == {"enabled": "0", "api_key": "0000-test-key-1111"}
        await k.post("/settings/security", data={"enabled": "1", "clear_key": "1"})
        stored = json.loads((app.state.settings.data_dir / "secrets.json").read_text())["nvd"]
        assert stored["api_key"] == ""
        kev = await k.post("/settings/security/kev")
        assert "KEV catalog: 1 known" in kev.text
        assert "updated" in (await k.get("/s/settings")).text


def test_trust_current_covers_every_switch_the_rogue_check_sees() -> None:
    """Seen on a real LAN: the baseline took switches from an old wired.switchinfo result only, while the
    rogue check also hears LLDP during discovery.hosts — so the user's own core switch was flagged."""
    from netcaliper.core.records import TestResult
    from netcaliper.modules.policy import rogue_checks
    from netcaliper.web.security import trust_current

    heard = [{"system_name": "edge-router", "chassis_id": "02:00:00:00:00:01"}, {"system_name": "core-sw"}]
    snmp = [
        {
            "target": "192.168.1.2",
            "sys_name": "core-sw",
            "neighbors": [
                {"remote_name": "idf-sw", "capabilities": ["bridge"]},
                {"remote_name": "a-phone", "capabilities": ["telephone"]},
            ],
        }
    ]

    def res(module: str, details: dict[str, Any]) -> TestResult:
        now = datetime.now(UTC)
        return TestResult(
            run_id="01a00000-0000-7000-8000-000000000000",
            module_id=module,
            module_version="1",
            status="pass",
            started_at=now,
            finished_at=now,
            details=details,
        )

    results = {
        "discovery.hosts": res("discovery.hosts", {"neighbors": heard}),
        "discovery.snmp": res("discovery.snmp", {"devices": snmp}),
        "wired.dhcp": res("wired.dhcp", {"server_id": "192.168.1.1"}),
    }
    known = trust_current(results, [], [])
    assert known.switches == ["core-sw", "edge-router", "idf-sw"]
    session = {"neighbors": heard, "snmp": snmp, "lease": {"server_id": "192.168.1.1"}}
    assert not [r for r in rogue_checks(session, known) if r["rule"] == "rogue.switch"]
