# SPDX-License-Identifier: GPL-3.0-only
"""nmap as a subprocess (agent, test netns): argument building, execution, XML parsing.

Only arguments built here ever reach nmap — no free-form passthrough. Targets are IP addresses or
networks the engagement authorized (the agent re-checks them). NSE scripts come from an explicit
allowlist of `safe`/`version` scripts; `ftp-anon` is the one script that logs in (anonymously, once)
and nothing ever guesses credentials. Raw XML stays on the device as an artifact; results carry the
parsed summary plus a few structured `facts` the policy engine evaluates.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import ipaddress
import os
import re
import signal
import time
import xml.etree.ElementTree as ET
from collections.abc import Awaitable, Callable
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

Preset = Literal["ping", "quick", "standard", "deep"]

NSE_ALLOWLIST: tuple[str, ...] = (
    "ssl-cert",
    "ssl-heartbleed",
    "ssl-poodle",
    "ssl-dh-params",
    "sslv2",
    "ssh2-enum-algos",
    "ssh-hostkey",
    "http-title",
    "http-server-header",
    "http-security-headers",
    "smb-protocols",
    "smb2-security-mode",
    "smb-security-mode",
    "smb-vuln-ms17-010",
    "rdp-enum-encryption",
    "ftp-anon",  # one anonymous login attempt (documented in SECURITY.md); never guesses credentials
    "sip-methods",
    "upnp-info",
)
# script.db categories a script may carry (checked against the installed nmap by a test)
NSE_FORBIDDEN = frozenset({"brute", "dos", "exploit", "intrusive", "fuzzer", "malware", "external"})

MAX_ADDRESSES = 1024
MAX_XML = 32 * 1024 * 1024
SCRIPT_OUT = 512


def nmap_target(t: str) -> str:
    """IPv4/IPv6 address or network, or a last-octet range (a.b.c.d-e) → canonical string."""
    t = t.strip()
    m = re.fullmatch(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})", t)
    if m:
        a, b = int(m[2]), int(m[3])
        if not 0 <= a <= b <= 255:
            raise ValueError(f"{t}: bad range")
        ipaddress.ip_address(m[1] + str(a))
        return t
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError as e:
        raise ValueError(f"{t!r}: targets must be IP addresses, networks or a.b.c.d-e ranges") from e
    if net.num_addresses > MAX_ADDRESSES:
        raise ValueError(f"{t}: at most {MAX_ADDRESSES} addresses per scan")
    return str(net) if net.num_addresses > 1 else str(net.network_address)


def as_networks(targets: list[str]) -> list[str]:
    """Targets as CIDRs (ranges summarized) — what the guard and the agent's authorization check see."""
    out: list[str] = []
    for t in targets:
        m = re.fullmatch(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})", t)
        if m:
            first = ipaddress.IPv4Address(m[1] + m[2])
            last = ipaddress.IPv4Address(m[1] + m[3])
            out += [str(n) for n in ipaddress.summarize_address_range(first, last)]
        else:
            out.append(str(ipaddress.ip_network(t, strict=False)))
    return list(dict.fromkeys(out))


def count_addresses(targets: list[str]) -> int:
    return sum(ipaddress.ip_network(n).num_addresses for n in as_networks(targets))


class NmapOptions(BaseModel):
    preset: Preset = "quick"
    ports: str = Field("", max_length=200)  # optional explicit TCP port list, e.g. "22,80,443,8000-8100"
    max_rate: int = Field(300, ge=10, le=1000)
    host_timeout_s: int = Field(300, ge=30, le=1800)

    @field_validator("ports")
    @classmethod
    def _ports(cls, v: str) -> str:
        v = v.replace(" ", "")
        if not v:
            return v
        for part in v.split(","):
            lo, _, hi = part.partition("-")
            if not lo.isdigit() or (hi and not hi.isdigit()):
                raise ValueError("ports: numbers and ranges only, e.g. 22,80,8000-8100")
            if not 1 <= int(lo) <= 65535 or (hi and not int(lo) <= int(hi) <= 65535):
                raise ValueError("ports: 1-65535")
        return v


def build_args(opts: NmapOptions, targets: list[str], ifname: str) -> list[str]:
    targets = [nmap_target(t) for t in targets]
    if not targets:
        raise ValueError("no targets")
    if count_addresses(targets) > MAX_ADDRESSES:
        raise ValueError(f"at most {MAX_ADDRESSES} addresses per scan")
    args = ["nmap", "--privileged", "-oX", "-", "--stats-every", "5s", "-e", ifname, "-n", "-T3"]
    args += [
        "--max-rate",
        str(opts.max_rate),
        "--max-retries",
        "2",
        "--host-timeout",
        f"{opts.host_timeout_s}s",
    ]
    if opts.preset == "ping":
        args += ["-sn"]
    else:
        args += ["-sS"] + (
            ["-p", opts.ports] if opts.ports else ["--top-ports", "100" if opts.preset == "quick" else "1000"]
        )
        if opts.preset in ("standard", "deep"):
            args += ["-sV", "--version-intensity", "5"]
        if opts.preset == "deep":
            args += ["-O", "--osscan-limit", "--script", ",".join(NSE_ALLOWLIST)]
    if any(":" in t for t in targets):
        args.append("-6")
    return [*args, "--", *targets]


# ---------------------------------------------------------------- results


class NmapPort(BaseModel):
    proto: str
    port: int
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""  # "ssl" when nmap saw TLS
    cpe: list[str] = Field(default_factory=list)
    scripts: dict[str, str] = Field(default_factory=dict)  # id -> output (trimmed)
    facts: dict[str, Any] = Field(default_factory=dict)  # structured bits the policy engine uses


class NmapHost(BaseModel):
    ip: str
    mac: str = ""
    vendor: str = ""
    hostnames: list[str] = Field(default_factory=list)
    os: list[str] = Field(default_factory=list)  # "Linux 5.4 - 5.15 (96%)"
    ports: list[NmapPort] = Field(default_factory=list)
    facts: dict[str, Any] = Field(default_factory=dict)  # host scripts (SMB, …)


class NmapScan(BaseModel):
    preset: str = ""
    version: str = ""
    hosts: list[NmapHost] = Field(default_factory=list)
    hosts_up: int = 0
    hosts_total: int = 0
    elapsed_s: float = 0.0
    errors: list[str] = Field(default_factory=list)


_WEAK_SSH = re.compile(
    r"diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|ssh-dss|arcfour|3des-cbc|blowfish|-cbc\b|hmac-md5|hmac-sha1-96|umac-64"
)


def _trim(s: str) -> str:
    s = s.strip()
    return s if len(s) <= SCRIPT_OUT else s[: SCRIPT_OUT - 1] + "…"


def _elems(el: ET.Element) -> dict[str, str]:
    return {e.get("key", ""): (e.text or "") for e in el.iter("elem") if e.get("key")}


def script_facts(sid: str, el: ET.Element) -> dict[str, Any]:
    """Structured facts from the scripts the built-in policy rules care about."""
    out = el.get("output", "")
    f: dict[str, Any] = {}
    if sid in ("ssl-heartbleed", "ssl-poodle", "smb-vuln-ms17-010", "ssl-dh-params"):
        if re.search(r"State: VULNERABLE|LIKELY VULNERABLE", out):
            f[sid.replace("-", "_")] = True
    elif sid == "sslv2" and re.search(r"SSLv2 supported", out):
        f["sslv2"] = True
    elif sid == "ssl-cert":
        e = _elems(el)
        if e.get("notAfter"):
            f["cert_not_after"] = e["notAfter"]
        subj = el.find("table[@key='subject']")
        iss = el.find("table[@key='issuer']")
        if subj is not None and iss is not None:
            f["cert_self_signed"] = _elems(subj) == _elems(iss)
        if e.get("bits", "").isdigit():
            f["cert_key_bits"] = int(e["bits"])
        if e.get("sig_algo"):
            f["cert_sig_algo"] = e["sig_algo"]
    elif sid == "ssh2-enum-algos":
        weak = sorted({m.group(0) for m in _WEAK_SSH.finditer(out)})
        if weak:
            f["ssh_weak_algos"] = weak[:12]
    elif sid == "ftp-anon" and "Anonymous FTP login allowed" in out:
        f["ftp_anonymous"] = True
    elif sid == "rdp-enum-encryption":
        f["rdp_nla"] = bool(re.search(r"CredSSP \(NLA\): SUCCESS", out))
    elif sid == "smb-protocols":
        f["smb_dialects"] = [d.text or "" for d in el.iter("elem")][:10]
        f["smb1"] = bool(re.search(r"SMBv1|NT LM 0\.12", out))
    elif sid in ("smb2-security-mode", "smb-security-mode"):
        if re.search(r"not required|message_signing: disabled", out):
            f["smb_signing_required"] = False
        elif re.search(r"enabled and required|message_signing: required", out):
            f["smb_signing_required"] = True
    elif sid == "http-security-headers":
        f["http_hsts"] = "Strict_Transport_Security" in out or "Strict-Transport-Security" in out
    return f


def parse_xml(data: bytes) -> NmapScan:
    root = ET.fromstring(data)  # noqa: S314 - our own nmap's output; expat ≥ 2.4.1 limits entity expansion
    scan = NmapScan(version=root.get("version", ""))
    for h in root.iter("host"):
        st = h.find("status")
        if st is None or st.get("state") != "up":
            continue
        ip = mac = vendor = ""
        for a in h.iter("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr", "")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr", "").lower(), a.get("vendor", "")
        if not ip:
            continue
        host = NmapHost(
            ip=ip,
            mac=mac,
            vendor=vendor,
            hostnames=[n.get("name", "") for n in h.iter("hostname") if n.get("name")][:4],
            os=[f"{m.get('name', '')} ({m.get('accuracy', '?')}%)" for m in h.iter("osmatch")][:3],
        )
        for p in h.iter("port"):
            state = p.find("state")
            if state is None or state.get("state") not in ("open", "open|filtered"):
                continue
            svc = p.find("service")
            port = NmapPort(
                proto=p.get("protocol", "tcp"),
                port=int(p.get("portid", "0")),
                state=state.get("state", ""),
            )
            if svc is not None:
                port.service = svc.get("name", "")
                port.product = svc.get("product", "")
                port.version = svc.get("version", "")
                port.extrainfo = svc.get("extrainfo", "")
                port.tunnel = svc.get("tunnel", "")
                port.cpe = [c.text or "" for c in svc.iter("cpe") if c.text][:4]
            for s in p.iter("script"):
                sid = s.get("id", "")
                port.scripts[sid] = _trim(s.get("output", ""))
                port.facts.update(script_facts(sid, s))
            host.ports.append(port)
        hs = h.find("hostscript")
        if hs is not None:
            for s in hs.iter("script"):
                host.facts.update(script_facts(s.get("id", ""), s))
        scan.hosts.append(host)
    fin = root.find("runstats/finished")
    hosts = root.find("runstats/hosts")
    if fin is not None:
        with contextlib.suppress(ValueError):
            scan.elapsed_s = float(fin.get("elapsed", "0"))
        if fin.get("exit") == "error":
            scan.errors.append(fin.get("errormsg", "nmap error")[:200])
    if hosts is not None:
        scan.hosts_up = int(hosts.get("up", "0"))
        scan.hosts_total = int(hosts.get("total", "0"))
    return scan


# ---------------------------------------------------------------- execution

Progress = Callable[[float, str], Awaitable[None]]
_TASK = re.compile(rb'<taskprogress task="([^"]+)"[^>]*percent="([\d.]+)"')


async def run(
    opts: NmapOptions, targets: list[str], ifname: str, timeout_s: float, progress: Progress | None = None
) -> tuple[NmapScan, bytes]:
    """Run nmap; return the parsed scan and the gzipped raw XML (for the local artifact)."""
    args = build_args(opts, targets, ifname)
    t0 = time.monotonic()
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        stdin=asyncio.subprocess.DEVNULL,
        start_new_session=True,  # so a timeout kills nmap and anything it started
    )
    assert proc.stdout is not None and proc.stderr is not None
    buf = bytearray()

    async def pump() -> None:
        assert proc.stdout is not None
        while chunk := await proc.stdout.read(65536):
            if len(buf) + len(chunk) > MAX_XML:
                raise RuntimeError("nmap output too large")
            buf.extend(chunk)
            if progress:
                for m in _TASK.finditer(chunk):
                    await progress(float(m[2]), m[1].decode(errors="replace"))

    try:
        _, err = await asyncio.wait_for(asyncio.gather(pump(), proc.stderr.read()), timeout_s)
        await proc.wait()
    except BaseException:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        await proc.wait()
        raise
    if proc.returncode != 0 and not buf:
        raise RuntimeError(f"nmap failed: {err.decode(errors='replace').strip()[:200]}")
    try:
        scan = parse_xml(bytes(buf))
    except ET.ParseError as e:
        raise RuntimeError(f"nmap output unreadable: {e}") from e
    scan.preset = opts.preset
    if not scan.elapsed_s:
        scan.elapsed_s = round(time.monotonic() - t0, 1)
    warn = [ln for ln in err.decode(errors="replace").splitlines() if ln.startswith(("WARNING", "Warning"))]
    scan.errors += [w[:200] for w in warn[:5]]
    return scan, gzip.compress(bytes(buf))
