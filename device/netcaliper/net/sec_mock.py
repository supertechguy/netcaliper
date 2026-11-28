# SPDX-License-Identifier: GPL-3.0-only
"""Simulated nmap results and segmentation paths for MockNet (synthetic data only — public repo).

Services on the mock LAN (see disc_mock.HOSTS) are chosen to exercise the built-in policy rules:
telnet and anonymous FTP on the printer, SMBv1 without signing on the NAS, an old OpenSSH on the AP,
weak SSH algorithms on a switch, a self-signed TLS 1.0 web UI on the gateway, RDP without NLA.
"""

from __future__ import annotations

import gzip
import ipaddress
from typing import Any

from .base import Lease, ReachProbe, ReachResult
from .disc_mock import HOSTS
from .nmap import NmapHost, NmapOptions, NmapPort, NmapScan, as_networks

_P = dict[str, Any]


def _port(port: int, service: str, product: str = "", version: str = "", **kw: Any) -> _P:
    return {
        "proto": "tcp",
        "port": port,
        "state": "open",
        "service": service,
        "product": product,
        "version": version,
        **kw,
    }


SERVICES: dict[str, list[_P]] = {
    "192.168.1.1": [
        _port(
            22, "ssh", "Dropbear sshd", "2019.78", cpe=["cpe:/a:matt_johnston:dropbear_ssh_server:2019.78"]
        ),
        _port(53, "domain", "dnsmasq", "2.80", cpe=["cpe:/a:thekelleys:dnsmasq:2.80"]),
        _port(80, "http", "lighttpd", "1.4.55"),
        _port(
            443,
            "https",
            "lighttpd",
            "1.4.55",
            tunnel="ssl",
            facts={
                "tls_versions": ["TLSv1.0", "TLSv1.1", "TLSv1.2"],
                "cert_self_signed": True,
                "cert_not_after": "2024-01-01T00:00:00",
                "cert_key_bits": 2048,
            },
        ),
    ],
    "192.168.1.2": [
        _port(
            22,
            "ssh",
            "Cisco SSH",
            "1.25",
            facts={"ssh_weak_algos": ["diffie-hellman-group1-sha1", "aes128-cbc"]},
        ),
        _port(23, "telnet", "Cisco telnetd"),
    ],
    "192.168.1.3": [_port(22, "ssh", "OpenSSH", "9.6", cpe=["cpe:/a:openbsd:openssh:9.6"])],
    "192.168.1.20": [_port(22, "ssh", "OpenSSH", "7.4", cpe=["cpe:/a:openbsd:openssh:7.4"])],
    "192.168.1.30": [
        _port(21, "ftp", "HP JetDirect ftpd", facts={"ftp_anonymous": True}),
        _port(23, "telnet", "HP JetDirect telnetd"),
        _port(80, "http", "HP HTTP Server"),
        _port(9100, "jetdirect"),
    ],
    "192.168.1.40": [
        _port(139, "netbios-ssn", "Samba smbd", "3.X - 4.X"),
        _port(445, "microsoft-ds", "Samba smbd", "4.9.5", cpe=["cpe:/a:samba:samba:4.9.5"]),
        _port(5000, "http", "nginx"),
    ],
    "192.168.1.80": [
        _port(135, "msrpc", "Microsoft Windows RPC"),
        _port(445, "microsoft-ds"),
        _port(3389, "ms-wbt-server", "Microsoft Terminal Services", facts={"rdp_nla": False}),
    ],
    "192.168.1.100": [_port(22, "ssh", "OpenSSH", "9.6", cpe=["cpe:/a:openbsd:openssh:9.6"])],
}
HOST_FACTS: dict[str, dict[str, Any]] = {
    "192.168.1.40": {
        "smb1": True,
        "smb_signing_required": False,
        "smb_dialects": ["NT LM 0.12 (SMBv1) [dangerous]", "2.1"],
    },
    "192.168.1.80": {"smb1": False, "smb_signing_required": True},
}
OS = {"192.168.1.1": ["Linux 4.14 - 5.4 (95%)"], "192.168.1.80": ["Microsoft Windows 10 1809 - 21H2 (93%)"]}


def scan(targets: list[str], opts: NmapOptions) -> tuple[NmapScan, bytes]:
    nets = [ipaddress.ip_network(n) for n in as_networks(targets)]
    total = sum(n.num_addresses for n in nets)
    hosts: list[NmapHost] = []
    for h in HOSTS:
        ip = str(h["ip"])
        if not any(ipaddress.ip_address(ip) in n for n in nets):
            continue
        host = NmapHost(ip=ip, mac=str(h["mac"]), hostnames=[str(h["ptr"])] if h.get("ptr") else [])
        if opts.preset != "ping":
            for p in SERVICES.get(ip, []):
                port = NmapPort.model_validate(p)
                if opts.preset == "quick":  # no -sV: names only
                    port = NmapPort(proto=port.proto, port=port.port, state=port.state, service=port.service)
                elif opts.preset == "standard":
                    port.facts = {k: v for k, v in port.facts.items() if k == "tls_versions"}  # no NSE
                host.ports.append(port)
            if opts.preset == "deep":
                host.facts = dict(HOST_FACTS.get(ip, {}))
                host.os = OS.get(ip, [])
        hosts.append(host)
    s = NmapScan(
        preset=opts.preset,
        version="7.95-sim",
        hosts=hosts,
        hosts_up=len(hosts),
        hosts_total=total,
        elapsed_s=12.5,
    )
    xml = f'<?xml version="1.0"?><nmaprun scanner="nmap" version="7.95-sim"><!-- {len(hosts)} hosts -->'
    xml += "</nmaprun>"
    return s, gzip.compress(xml.encode())


# ---------------------------------------------------------------- segmentation

GUEST_VLAN = 30  # mock: VLAN 30 is a guest network that should only reach the internet
GUEST_ROUTER = "10.30.0.1"


def vlan_lease(vid: int) -> Lease:
    return Lease(
        ip=f"10.{vid % 250}.0.50",
        prefixlen=24,
        router=f"10.{vid % 250}.0.1",
        dns=["192.0.2.53"],
        server_id=f"10.{vid % 250}.0.1",
        discover_to_offer_ms=4.0,
        request_to_ack_ms=2.0,
        total_ms=6.0,
    )


def reachable(src_ip: str, probe: ReachProbe, leak: bool) -> ReachResult:
    """Native LAN reaches everything with a service on it; the guest VLAN reaches only non-RFC1918
    targets — unless `leak`, when the NAS's SMB port is reachable from guest too."""
    a = ipaddress.ip_address(probe.target)
    on_lan = str(a) in SERVICES
    open_ports = {int(p["port"]) for p in SERVICES.get(str(a), [])}
    guest = src_ip.startswith(f"10.{GUEST_VLAN}.")
    if guest and a.is_private:
        ok = leak and str(a) == "192.168.1.40" and probe.port == 445
    elif probe.port is None:
        ok = on_lan or not a.is_private
    else:
        ok = probe.port in open_ports or (not a.is_private and probe.port in (80, 443))
    return ReachResult(
        target=probe.target,
        port=probe.port,
        reachable=ok,
        ms=1.2 if ok else None,
        detail=("open" if probe.port else "echo reply") if ok else "timeout",
    )
