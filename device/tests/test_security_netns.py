# SPDX-License-Identifier: GPL-3.0-only
"""Security modules end to end over real sockets in network namespaces (root + nmap + nft + dnsmasq).
The tester side runs the agent's module.run handler inside its own netns, exactly as on the device.

    ns C (tester)  vethc 192.0.2.57/24 ─── vethr 192.0.2.1/24      ns R (router, nft forward rules)
                   vethc.30 (DHCP)     ─── vethr.30 198.51.100.1/24  dnsmasq on VLAN 30 ("guest")
                                           vetht 203.0.113.1/24 ─── vethT 203.0.113.10  ns T (server)

    T runs our own synthetic listeners: an OpenSSH-like banner (22), HTTP (80), TLS with a throwaway
    self-signed cert (443), and a bare TCP listener (445).
    R forwards, but: drops native → T:80 (so "allow" there is *blocked*), drops guest → T:22 (an
    expected deny that holds), and lets guest → T:445 through (an expected deny that *leaks*).

Every address is a documentation range; every name is invented.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from netcaliper.drivers.snapshot import which

pytestmark = pytest.mark.netns

IP = which("ip") or "ip"
NFT = which("nft")
NMAP = which("nmap")
DNSMASQ = which("dnsmasq")
OPENSSL = which("openssl")

SERVER = r"""
import socket, ssl, sys, threading
cert, key = sys.argv[1], sys.argv[2]

def serve(port, handler):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(16)
    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=handler, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()

def ssh(c):
    try:
        c.sendall(b"SSH-2.0-OpenSSH_7.4\r\n"); c.settimeout(5); c.recv(4096)
    except OSError:
        pass
    c.close()

def http(c):
    try:
        c.settimeout(5); c.recv(4096)
        body = b"<html><head><title>netns test page</title></head></html>"
        c.sendall(b"HTTP/1.0 200 OK\r\nServer: netns-httpd/1.0\r\nContent-Type: text/html\r\nContent-Length: "
                  + str(len(body)).encode() + b"\r\n\r\n" + body)
    except OSError:
        pass
    c.close()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
def tls(c):
    try:
        c.settimeout(5)
        t = ctx.wrap_socket(c, server_side=True)
        t.recv(4096)
        t.sendall(b"HTTP/1.0 200 OK\r\nServer: netns-tls/1.0\r\nContent-Length: 2\r\n\r\nok")
        t.close()
    except (OSError, ssl.SSLError):
        c.close()

def bare(c):
    c.close()

serve(22, ssh); serve(80, http); serve(443, tls); serve(445, bare)
print("ready", flush=True)
threading.Event().wait()
"""

CLIENT = r"""
import asyncio, base64, gzip, json, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from netcaliper.agent.server import make_handlers
from netcaliper.core.rpc import Peer, RpcError

async def main():
    ifname = sys.argv[1]
    h = make_handlers("client", Path("/sys"))
    lease = {"ip": "192.0.2.57", "prefixlen": 24, "router": "192.0.2.1", "server_id": "192.0.2.1",
             "discover_to_offer_ms": 1, "request_to_ack_ms": 1, "total_ms": 2}
    exp = (datetime.now(timezone.utc) + timedelta(seconds=300)).isoformat()
    out = {}
    auth = {"engagement_id": "e1", "module": "security.nmap", "run_id": "n1",
            "nets": ["203.0.113.0/24"], "expires_at": exp}
    cfg = {"preset": "deep", "targets": ["203.0.113.10"], "ports": "22,80,443,445", "host_timeout_s": 120}
    r = await h["module.run"]({"module": "security.nmap", "ifname": ifname, "run_id": "n1", "config": cfg,
                               "authorization": auth, "session": {"lease": lease}}, Peer(0, 0, 0))
    out["nmap"] = r["result"]
    xml = r["result"].get("artifacts", {}).get("nmap.xml.gz")
    out["xml_ok"] = bool(xml) and gzip.decompress(base64.b64decode(xml)).lstrip().startswith(b"<?xml")
    # refusals: a target outside the authorization, and no authorization at all
    for label, a in (("outside", {**auth, "nets": ["203.0.113.99/32"]}), ("none", None)):
        p = {"module": "security.nmap", "ifname": ifname, "run_id": "n1", "config": cfg,
             "session": {"lease": lease}}
        if a:
            p["authorization"] = a
        try:
            await h["module.run"](p, Peer(0, 0, 0))
            out[label] = "ran"
        except RpcError as e:
            out[label] = str(e)

    seg = {"sources": [{"name": "native"}, {"name": "guest", "kind": "vlan", "vlan": 30}],
           "probes": [
               {"name": "smb", "target": "203.0.113.10", "port": 445,
                "expect": {"native": "allow", "guest": "deny"}},
               {"name": "web", "target": "203.0.113.10", "port": 80, "expect": {"native": "allow"}},
               {"name": "ssh", "target": "203.0.113.10", "port": 22, "expect": {"guest": "deny"}},
               {"name": "ping", "target": "203.0.113.10", "expect": {}},
           ],
           "timeout_s": 2}
    sauth = {"engagement_id": "e1", "module": "security.segmentation", "run_id": "n1",
             "nets": ["203.0.113.10"], "expires_at": exp}
    r = await h["module.run"]({"module": "security.segmentation", "ifname": ifname, "run_id": "n1",
                               "config": seg, "authorization": sauth, "session": {"lease": lease}},
                              Peer(0, 0, 0))
    out["seg"] = r["result"]
    print(json.dumps(out))
asyncio.run(main())
"""


def sh(*argv: str) -> str:
    return subprocess.run(list(argv), check=True, capture_output=True, text=True).stdout


def nsx(ns: str, *argv: str) -> str:
    return sh(IP, "netns", "exec", ns, *argv)


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[dict[str, str]]:
    missing = [
        n for n, p in (("nmap", NMAP), ("nft", NFT), ("dnsmasq", DNSMASQ), ("openssl", OPENSSL)) if not p
    ]
    if missing:
        pytest.skip("needs " + ", ".join(missing))
    assert NFT and DNSMASQ and OPENSSL
    n = os.getpid() % 10000
    ns = {k: f"ncal-s{k}{n}" for k in ("c", "r", "t")}
    procs: list[subprocess.Popen[bytes]] = []
    try:
        for x in ns.values():
            sh(IP, "netns", "add", x)
            sh(IP, "-n", x, "link", "set", "lo", "up")
        c, r, t = ns["c"], ns["r"], ns["t"]
        sh(IP, "-n", r, "link", "add", "vethr", "type", "veth", "peer", "name", "vethc", "netns", c)
        sh(IP, "-n", r, "link", "add", "vetht", "type", "veth", "peer", "name", "vethT", "netns", t)
        sh(IP, "-n", r, "addr", "add", "192.0.2.1/24", "dev", "vethr")
        sh(IP, "-n", r, "link", "set", "vethr", "up")
        sh(IP, "-n", r, "link", "add", "link", "vethr", "name", "vethr.30", "type", "vlan", "id", "30")
        sh(IP, "-n", r, "addr", "add", "198.51.100.1/24", "dev", "vethr.30")
        sh(IP, "-n", r, "link", "set", "vethr.30", "up")
        sh(IP, "-n", r, "addr", "add", "203.0.113.1/24", "dev", "vetht")
        sh(IP, "-n", r, "link", "set", "vetht", "up")
        nsx(r, "sysctl", "-qw", "net.ipv4.ip_forward=1")
        sh(IP, "-n", t, "addr", "add", "203.0.113.10/24", "dev", "vethT")
        sh(IP, "-n", t, "link", "set", "vethT", "up")
        sh(IP, "-n", t, "route", "add", "default", "via", "203.0.113.1")
        sh(IP, "-n", c, "addr", "add", "192.0.2.57/24", "dev", "vethc")
        sh(IP, "-n", c, "link", "set", "vethc", "up")
        sh(IP, "-n", c, "route", "add", "default", "via", "192.0.2.1")
        rules = tmp_path / "fw.nft"
        rules.write_text(
            "table inet segtest {\n"
            "  chain forward_filter { type filter hook forward priority 0; policy accept;\n"
            "    ip saddr 192.0.2.0/24 ip daddr 203.0.113.10 tcp dport 80 drop\n"
            "    ip saddr 198.51.100.0/24 ip daddr 203.0.113.10 tcp dport 22 drop\n"
            "  }\n"
            "}\n"
        )
        nsx(r, NFT, "-f", str(rules))

        cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
        sh(
            OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=netns-test.example", "-keyout", str(key), "-out", str(cert),
        )  # fmt: skip
        log = (tmp_path / "dnsmasq.log").open("wb")
        procs.append(
            subprocess.Popen(
                [
                    IP, "netns", "exec", r, DNSMASQ, "--keep-in-foreground", "--conf-file=/dev/null",
                    "--user=root", "--bind-interfaces", "--interface=vethr.30", "--except-interface=lo",
                    "--port=0", "--no-ping", "--dhcp-range=198.51.100.100,198.51.100.150,255.255.255.0,1h",
                    f"--dhcp-leasefile={tmp_path}/l.leases", f"--pid-file={tmp_path}/d.pid",
                ],
                stdout=log,
                stderr=log,
            )
        )  # fmt: skip
        slog = (tmp_path / "server.log").open("wb")
        srv = subprocess.Popen(
            [IP, "netns", "exec", t, sys.executable, "-c", SERVER, str(cert), str(key)],
            stdout=subprocess.PIPE,
            stderr=slog,
        )
        procs.append(srv)
        assert srv.stdout is not None and srv.stdout.readline().strip() == b"ready", (
            tmp_path / "server.log"
        ).read_text()
        time.sleep(0.3)
        yield ns
    finally:
        for p in procs:
            p.kill()
            p.wait()
        for x in ns.values():
            subprocess.run([IP, "netns", "del", x], capture_output=True, check=False)


def test_nmap_and_segmentation_over_real_sockets(lab: dict[str, str]) -> None:
    p = subprocess.run(
        [IP, "netns", "exec", lab["c"], sys.executable, "-c", CLIENT, "vethc"],
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert p.returncode == 0, p.stderr[-3000:]
    out: dict[str, Any] = json.loads(p.stdout.strip().splitlines()[-1])

    nm = out["nmap"]
    assert nm["status"] in ("pass", "warn"), nm
    assert out["xml_ok"]
    svc = {s["port"]: s for s in nm["details"]["services"]}
    assert {22, 443, 445} <= set(svc) and 80 not in svc, svc  # 80 is dropped by the router for native
    assert svc[22]["service"] == "ssh" and "7.4" in (svc[22].get("product") or "") + str(svc[22].get("cpe"))
    assert "openssh:7.4" in str(svc[22].get("cpe")), svc[22]
    tls = svc[443]
    assert "TLSv1.2" in str(tls.get("tls")) or "TLSv1.3" in str(tls.get("tls")), tls
    assert "ssl-cert" in (tls.get("scripts") or {}), tls  # deep preset: allowlisted NSE ran
    assert "authoriz" in out["outside"] or "scope" in out["outside"], out["outside"]
    assert "authorization" in out["none"], out["none"]

    seg = out["seg"]
    cells = {(r["source"], r["probe"]): r for r in seg["details"]["segments"]}
    src = {s["name"]: s for s in seg["details"]["sources"]}
    assert not src["native"]["error"] and not src["guest"]["error"], src
    assert src["guest"]["ip"].startswith("198.51.100."), src
    assert cells[("native", "smb")]["verdict"] == "ok"
    assert cells[("guest", "smb")]["verdict"] == "leak"  # guest reaches the server's 445
    assert cells[("native", "web")]["verdict"] == "blocked"  # dropped by the router
    assert cells[("guest", "ssh")]["verdict"] == "ok" and cells[("guest", "ssh")]["reachable"] is False
    assert cells[("native", "ping")]["reachable"] is True and cells[("guest", "ping")]["reachable"] is True
    assert seg["status"] == "fail" and seg["metrics"]["leaks"] == 1 and seg["metrics"]["blocked"] == 1
    assert {f["rule_id"] for f in seg["findings"]} == {"segmentation.leak", "segmentation.blocked"}
