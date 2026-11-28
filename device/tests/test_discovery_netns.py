# SPDX-License-Identifier: GPL-3.0-only
"""Discovery end to end over real sockets in network namespaces (root). The client side runs the
agent's module.run handler inside its own netns, exactly as on the device.

    ns C (client) vethc 192.0.2.57 ─┐
    ns H (host)   veth  192.0.2.10 ─┼─ br0 (ns S, 192.0.2.1)   H: mDNS, SSDP + HTTP, NBNS, SNMP v2c/v3
    ns D1/D2      veth  192.0.2.20 ─┘                            two MACs on one IP (duplicate)

Every responder is ours and synthetic (documentation addresses, invented names).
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

RESPONDER = r"""
import asyncio, socket, struct, sys
import dpkt
from netcaliper.net import snmp as S
from netcaliper.net.hostscan import nb_encode

ME = sys.argv[1]
HOST = "netns-printer"
XML = (b"<root><device><deviceType>urn:schemas-upnp-org:device:Printer:1</deviceType>"
       b"<friendlyName>Netns Printer</friendlyName><manufacturer>Sim</manufacturer>"
       b"<modelName>NP-1</modelName></device></root>")


def rr(name, type_, **kw):
    r = dpkt.dns.DNS.RR(name=name, type=type_, cls=1, ttl=120)
    for k, v in kw.items():
        setattr(r, k, v)
    return r


class Mdns(asyncio.DatagramProtocol):
    def connection_made(self, t): self.t = t
    def datagram_received(self, data, addr):
        try:
            q = dpkt.dns.DNS(data)
        except Exception:
            return
        if q.qr != dpkt.dns.DNS_Q or not q.qd:
            return
        name = q.qd[0].name.rstrip(".")
        an = []
        if name == "_services._dns-sd._udp.local":
            an = [rr(name, dpkt.dns.DNS_PTR, ptrname="_ipp._tcp.local")]
        elif name == "_ipp._tcp.local":
            inst = f"{HOST}._ipp._tcp.local"
            an = [rr(name, dpkt.dns.DNS_PTR, ptrname=inst),
                  rr(inst, dpkt.dns.DNS_SRV, srvname=f"{HOST}.local", port=631, priority=0, weight=0)]
        elif name == ".".join(reversed(ME.split("."))) + ".in-addr.arpa":
            an = [rr(name, dpkt.dns.DNS_PTR, ptrname=f"{HOST}.local")]
        if an:
            r = dpkt.dns.DNS(id=q.id, qr=dpkt.dns.DNS_R, op=dpkt.dns.DNS_AA, qd=[], an=an)
            self.t.sendto(bytes(r), addr)  # legacy unicast: straight back to the querier


class Ssdp(asyncio.DatagramProtocol):
    def connection_made(self, t): self.t = t
    def datagram_received(self, data, addr):
        if data.startswith(b"M-SEARCH"):
            self.t.sendto(b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nSERVER: Linux UPnP/1.0 Sim/1\r\n"
                          b"LOCATION: http://" + ME.encode() + b":8081/d.xml\r\n\r\n", addr)


class Nbns(asyncio.DatagramProtocol):
    def connection_made(self, t): self.t = t
    def datagram_received(self, data, addr):
        def entry(n, suffix, group):
            return n.ljust(15) + bytes([suffix]) + (b"\x80\x00" if group else b"\x04\x00")
        names = [entry(b"NETNS-PC", 0, False), entry(b"SIMGROUP", 0, True)]
        rdata = bytes([len(names)]) + b"".join(names) + bytes(46)
        hdr = data[:2] + struct.pack("!HHHHH", 0x8400, 0, 1, 0, 0)
        self.t.sendto(hdr + nb_encode(b"*") + b"\x00\x21\x00\x01" + bytes(4)
                      + len(rdata).to_bytes(2, "big") + rdata, addr)


class Snmp(asyncio.DatagramProtocol):
    def __init__(self):
        mib = {"1.3.6.1.2.1.1.1.0": (S.OCTET_STRING, b"Netns SNMP agent"),
               "1.3.6.1.2.1.1.2.0": (S.OID, "1.3.6.1.4.1.8072.3.2.10"),
               "1.3.6.1.2.1.1.3.0": (S.TIMETICKS, 123400),
               "1.3.6.1.2.1.1.5.0": (S.OCTET_STRING, b"netns-agent"),
               "1.3.6.1.2.1.1.7.0": (S.INTEGER, 72)}
        v3 = S.Credentials(version="3", user="nsuser", auth="sha256", auth_password="netns-auth-1",
                           priv="aes", priv_password="netns-priv-1")
        self.r = S.Responder(mib, communities=["netns-ro"], v3_users=[v3])
    def connection_made(self, t): self.t = t
    def datagram_received(self, data, addr):
        out = self.r.handle(data)
        if out:
            self.t.sendto(out, addr)


async def http(reader, writer):
    await reader.readuntil(b"\r\n\r\n")
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %d\r\n\r\n" % len(XML) + XML)
    await writer.drain()
    writer.close()


def mcast_sock(group, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                 socket.inet_aton(group) + socket.inet_aton(ME))
    return s


async def main():
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Mdns, sock=mcast_sock("224.0.0.251", 5353))
    await loop.create_datagram_endpoint(Ssdp, sock=mcast_sock("239.255.255.250", 1900))
    await loop.create_datagram_endpoint(Nbns, local_addr=("0.0.0.0", 137))
    await loop.create_datagram_endpoint(Snmp, local_addr=("0.0.0.0", 161))
    await asyncio.start_server(http, ME, 8081)
    print("ready", flush=True)
    await asyncio.Event().wait()

asyncio.run(main())
"""

CLIENT = r"""
import asyncio, json, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from netcaliper.agent.server import make_handlers
from netcaliper.core.rpc import Peer, RpcError

async def main():
    ifname = sys.argv[1]
    h = make_handlers("client", Path("/sys"))
    lease = {"ip": "192.0.2.57", "prefixlen": 24, "router": "192.0.2.1", "server_id": "192.0.2.1",
             "discover_to_offer_ms": 1, "request_to_ack_ms": 1, "total_ms": 2}
    out = {}
    r = await h["module.run"]({"module": "discovery.hosts", "ifname": ifname, "run_id": "n1",
                               "config": {"lldp_s": 0, "mdns_s": 2, "ssdp_s": 2, "ptr": False},
                               "session": {"lease": lease}}, Peer(0, 0, 0))
    out["hosts"] = r["result"]
    out["scan"] = r["session"]["hosts"]
    exp = (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()
    creds = [{"version": "2c", "community": "wrong-one", "label": "bad"},
             {"version": "2c", "community": "netns-ro", "label": "ro"},
             {"version": "3", "user": "nsuser", "auth": "sha256", "auth_password": "netns-auth-1",
              "priv": "aes", "priv_password": "netns-priv-1", "label": "v3"}]
    for label, cred in (("v2c", creds[:2]), ("v3", creds[2:])):
        auth = {"engagement_id": "e1", "module": "discovery.snmp", "run_id": "n1",
                "nets": ["192.0.2.10"], "expires_at": exp}
        cfg = {"targets": ["192.0.2.10"], "credentials": cred, "rate_interval_s": 0.5,
               "timeout_s": 0.5, "retries": 0}
        r = await h["module.run"]({"module": "discovery.snmp", "ifname": ifname, "run_id": "n1",
                                   "config": cfg, "authorization": auth, "session": {"lease": lease}},
                                  Peer(0, 0, 0))
        out[label] = r["result"]
    # out of scope: a target the authorization doesn't cover, and no authorization at all
    for label, auth in (("outside", {**auth, "nets": ["192.0.2.20"]}), ("none", None)):
        params = {"module": "discovery.snmp", "ifname": ifname, "run_id": "n1", "config": cfg,
                  "session": {"lease": lease}}
        if auth:
            params["authorization"] = auth
        try:
            await h["module.run"](params, Peer(0, 0, 0))
            out[label] = "ran"
        except RpcError as e:
            out[label] = str(e)
    print(json.dumps(out))

asyncio.run(main())
"""


def sh(*argv: str) -> str:
    return subprocess.run(list(argv), check=True, capture_output=True, text=True).stdout


@pytest.fixture
def lan(tmp_path: Path) -> Iterator[dict[str, str]]:
    n = os.getpid() % 10000
    names = {k: f"ncal-d{k}{n}" for k in ("c", "s", "h", "x", "y")}
    procs: list[subprocess.Popen[bytes]] = []
    try:
        for ns in names.values():
            sh(IP, "netns", "add", ns)
        s = names["s"]
        sh(IP, "-n", s, "link", "add", "br0", "type", "bridge", "stp_state", "0", "forward_delay", "0")
        sh(IP, "-n", s, "addr", "add", "192.0.2.1/24", "dev", "br0")
        sh(IP, "-n", s, "link", "set", "br0", "up")
        plan = [
            ("c", "192.0.2.57", "02:00:00:00:d0:57"),
            ("h", "192.0.2.10", "02:00:00:00:d0:10"),
            ("x", "192.0.2.20", "02:00:00:00:d0:20"),
            ("y", "192.0.2.20", "02:00:00:00:d0:21"),
        ]
        for key, addr, mac in plan:
            ns, port, peer = names[key], f"p{key}", f"veth{key}"
            sh(
                IP,
                "-n",
                s,
                "link",
                "add",
                port,
                "type",
                "veth",
                "peer",
                "name",
                peer,
                "address",
                mac,
                "netns",
                ns,
            )
            sh(IP, "-n", s, "link", "set", port, "master", "br0", "up")
            sh(IP, "-n", ns, "addr", "add", f"{addr}/24", "dev", peer)
            sh(IP, "-n", ns, "link", "set", peer, "up")
            sh(IP, "-n", ns, "link", "set", "lo", "up")
            sh(IP, "-n", ns, "route", "add", "224.0.0.0/4", "dev", peer)
        log = (tmp_path / "responder.log").open("wb")
        p = subprocess.Popen(
            [IP, "netns", "exec", names["h"], sys.executable, "-c", RESPONDER, "192.0.2.10"],
            stdout=subprocess.PIPE,
            stderr=log,
        )
        procs.append(p)
        assert p.stdout is not None and p.stdout.readline().strip() == b"ready", (
            tmp_path / "responder.log"
        ).read_text()
        time.sleep(0.3)
        yield names
    finally:
        for p in procs:
            p.kill()
            p.wait()
        for ns in names.values():
            subprocess.run([IP, "netns", "del", ns], capture_output=True, check=False)


def test_discovery_over_real_sockets(lan: dict[str, str]) -> None:
    p = subprocess.run(
        [IP, "netns", "exec", lan["c"], sys.executable, "-c", CLIENT, "vethc"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert p.returncode == 0, p.stderr[-3000:]
    out: dict[str, Any] = json.loads(p.stdout.strip().splitlines()[-1])
    hosts = {h["ip"]: h for h in out["scan"]["hosts"]}
    assert {"192.0.2.1", "192.0.2.10", "192.0.2.20"} <= set(hosts), out["scan"]
    assert out["scan"]["duplicates"] and out["scan"]["duplicates"][0]["ip"] == "192.0.2.20"
    assert out["hosts"]["status"] == "warn"
    h = hosts["192.0.2.10"]
    assert h["mac"] == "02:00:00:00:d0:10" and h["ttl"] == 64
    assert h["names"]["mdns"] == "netns-printer" and "_ipp._tcp" in h["services"]
    assert h["ssdp"]["friendly_name"] == "Netns Printer" and h["ssdp"]["model"] == "NP-1"
    assert h["nbns"] == {"name": "NETNS-PC", "workgroup": "SIMGROUP"}
    for label, cred in (("v2c", "ro"), ("v3", "v3")):
        r = out[label]
        assert r["status"] == "pass", r
        dev = r["details"]["devices"][0]
        assert dev["sys_name"] == "netns-agent" and dev["credential"] == cred and dev["uptime_s"] == 1234
        assert "netns-ro" not in json.dumps(r) and "netns-auth-1" not in json.dumps(r)
    assert "outside" in out["outside"] and "authorization" in out["none"]
