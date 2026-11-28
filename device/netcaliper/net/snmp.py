# SPDX-License-Identifier: GPL-3.0-only
"""Minimal SNMP client (read-only): BER codec, v1/v2c communities, v3 USM (RFC 3414/3826/7860).

Only GET / GETNEXT / GETBULK are implemented — there is deliberately no SET. The transport is a
callable so the same code runs over UDP in the agent (`udp_transport`, which refuses destinations
outside the engagement's networks) and in-process against `Responder` (MockNet, tests).

v3: auth HMAC-MD5-96, HMAC-SHA-96, HMAC-SHA-256-192; privacy AES-128-CFB. DES privacy is not
supported (reported as such). Secrets live only in memory here; nothing in this module logs them.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import os
import random
import socket
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field, model_validator

# ---------------------------------------------------------------- BER

INTEGER, OCTET_STRING, NULL, OID, SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
IPADDRESS, COUNTER32, GAUGE32, TIMETICKS, OPAQUE, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB = 0x80, 0x81, 0x82
GET, GETNEXT, RESPONSE, GETBULK, REPORT = 0xA0, 0xA1, 0xA2, 0xA5, 0xA8
UNSIGNED = (COUNTER32, GAUGE32, TIMETICKS, COUNTER64)
EXCEPTIONS = (NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB)

Value = int | bytes | str | None  # int (INTEGER/counters/ticks), bytes (octets), str (OID / IpAddress)


class SnmpError(Exception):
    pass


class SnmpTimeout(SnmpError):
    pass


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def enc_int(v: int, tag: int = INTEGER) -> bytes:
    if tag in UNSIGNED:
        b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")  # leading 0 keeps it positive
        b = b[1:] if len(b) > 1 and b[0] == 0 and b[1] < 0x80 else b
    else:
        b = v.to_bytes(max(1, (v + (v < 0)).bit_length() // 8 + 1), "big", signed=True)
    return tlv(tag, b)


def enc_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip(".").split(".")]
    if len(parts) < 2:
        raise ValueError(f"bad OID {oid!r}")
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(OID, bytes(out))


def enc_value(tag: int, v: Value) -> bytes:
    if tag == NULL or tag in EXCEPTIONS:
        return tlv(tag, b"")
    if tag == OID:
        assert isinstance(v, str)
        return enc_oid(v)
    if tag == IPADDRESS:
        assert isinstance(v, str)
        return tlv(tag, socket.inet_aton(v))
    if tag in (INTEGER, *UNSIGNED):
        assert isinstance(v, int)
        return enc_int(v, tag)
    assert isinstance(v, bytes)
    return tlv(tag, v)


def dec(buf: bytes, i: int = 0) -> tuple[int, int, int]:
    """(tag, value start, value end) of the TLV at `i`."""
    if i + 2 > len(buf):
        raise SnmpError("truncated")
    tag, n = buf[i], buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or i + k > len(buf):
            raise SnmpError("bad length")
        n = int.from_bytes(buf[i : i + k], "big")
        i += k
    if i + n > len(buf):
        raise SnmpError("truncated")
    return tag, i, i + n


def children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """TLVs inside [start, end): (tag, TLV start, value start, value end)."""
    out = []
    i = start
    while i < end:
        t, s, e = dec(buf, i)
        if e > end:
            raise SnmpError("overrun")
        out.append((t, i, s, e))
        i = e
    return out


def dec_oid(b: bytes) -> str:
    if not b:
        raise SnmpError("empty OID")
    first = b[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def dec_value(tag: int, b: bytes) -> Value:
    if tag == INTEGER:
        return int.from_bytes(b, "big", signed=True) if b else 0
    if tag in UNSIGNED:
        return int.from_bytes(b, "big")
    if tag == OID:
        return dec_oid(b)
    if tag == IPADDRESS:
        return socket.inet_ntoa(b) if len(b) == 4 else b.hex()
    if tag == NULL or tag in EXCEPTIONS:
        return None
    return bytes(b)


def oid_key(oid: str) -> tuple[int, ...]:
    return tuple(int(x) for x in oid.split("."))


def in_subtree(oid: str, root: str) -> bool:
    return oid == root or oid.startswith(root + ".")


# ---------------------------------------------------------------- PDUs


@dataclass
class Pdu:
    tag: int
    request_id: int
    error_status: int = 0  # non-repeaters for GETBULK
    error_index: int = 0  # max-repetitions for GETBULK
    varbinds: list[tuple[str, int, Value]] = field(default_factory=list)  # (oid, tag, value)


def enc_pdu(p: Pdu) -> bytes:
    vbs = b"".join(tlv(SEQUENCE, enc_oid(o) + enc_value(t, v)) for o, t, v in p.varbinds)
    return tlv(
        p.tag,
        enc_int(p.request_id) + enc_int(p.error_status) + enc_int(p.error_index) + tlv(SEQUENCE, vbs),
    )


def dec_pdu(buf: bytes, start: int = 0) -> Pdu:
    tag, s, e = dec(buf, start)
    if tag not in (GET, GETNEXT, RESPONSE, GETBULK, REPORT):
        raise SnmpError(f"unexpected PDU 0x{tag:02x}")
    parts = children(buf, s, e)
    if len(parts) != 4 or parts[3][0] != SEQUENCE:
        raise SnmpError("bad PDU")
    rid, es, ei = (int.from_bytes(buf[a:b], "big", signed=True) for _, _, a, b in parts[:3])
    vbs: list[tuple[str, int, Value]] = []
    for t, _, a, b in children(buf, parts[3][2], parts[3][3]):
        if t != SEQUENCE:
            raise SnmpError("bad varbind")
        kids = children(buf, a, b)
        if len(kids) != 2 or kids[0][0] != OID:
            raise SnmpError("bad varbind")
        (_, _, oa, ob), (vt, _, va, vb) = kids
        vbs.append((dec_oid(buf[oa:ob]), vt, dec_value(vt, buf[va:vb])))
    return Pdu(tag, rid, es, ei, vbs)


# ---------------------------------------------------------------- v3 USM

AuthProto = Literal["md5", "sha", "sha256"]
_HASH = {"md5": hashlib.md5, "sha": hashlib.sha1, "sha256": hashlib.sha256}
_MAC_LEN = {"md5": 12, "sha": 12, "sha256": 24}
USM_UNKNOWN_ENGINE = "1.3.6.1.6.3.15.1.1.4.0"
USM_NOT_IN_TIME = "1.3.6.1.6.3.15.1.1.2.0"
USM_REPORTS = {
    "1.3.6.1.6.3.15.1.1.1.0": "unsupported security level",
    USM_NOT_IN_TIME: "not in time window",
    "1.3.6.1.6.3.15.1.1.3.0": "unknown user name",
    USM_UNKNOWN_ENGINE: "unknown engine id",
    "1.3.6.1.6.3.15.1.1.5.0": "wrong digest (auth password?)",
    "1.3.6.1.6.3.15.1.1.6.0": "decryption error (privacy password?)",
}


def password_to_key(password: str, proto: AuthProto) -> bytes:
    """RFC 3414 A.2: hash of the password repeated to 1 MiB."""
    pw = password.encode()
    if not pw:
        raise ValueError("empty password")
    return _HASH[proto]((pw * (1048576 // len(pw) + 1))[:1048576]).digest()


def localize_key(ku: bytes, engine_id: bytes, proto: AuthProto) -> bytes:
    return _HASH[proto](ku + engine_id + ku).digest()


def _aes_cfb(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    try:  # CFB moved to the "decrepit" namespace in cryptography 47
        from cryptography.hazmat.decrepit.ciphers.modes import CFB
    except ImportError:  # pragma: no cover - older cryptography (Bookworm)
        from cryptography.hazmat.primitives.ciphers.modes import CFB

    c = Cipher(algorithms.AES(key[:16]), CFB(iv))
    op = c.encryptor() if encrypt else c.decryptor()
    return op.update(data) + op.finalize()


class Credentials(BaseModel):
    """One way to talk to an agent. `label` names it in results (never the secret itself).
    Resolved from the local secret store by core; secrets are excluded from repr."""

    version: Literal["1", "2c", "3"] = "2c"
    community: str = Field("", max_length=128, repr=False)
    user: str = Field("", max_length=64)
    auth: AuthProto | None = None
    auth_password: str = Field("", max_length=256, repr=False)
    priv: Literal["aes", "des"] | None = None
    priv_password: str = Field("", max_length=256, repr=False)
    label: str = Field("", max_length=64)

    @model_validator(mode="after")
    def _complete(self) -> Credentials:
        if self.version in ("1", "2c") and not self.community:
            raise ValueError("community required for v1/v2c")
        if self.version == "3":
            if not self.user:
                raise ValueError("user required for v3")
            if self.auth and len(self.auth_password) < 8:
                raise ValueError("v3 auth password must be at least 8 characters")
            if self.priv and (not self.auth or len(self.priv_password) < 8):
                raise ValueError("v3 privacy needs auth and a privacy password of at least 8 characters")
        return self

    @property
    def is_default_community(self) -> bool:
        return self.version in ("1", "2c") and self.community in ("public", "private")


@dataclass
class _Engine:
    engine_id: bytes = b""
    boots: int = 0
    time: int = 0
    at: float = 0.0  # monotonic when (boots, time) were learned

    def now(self) -> int:
        return self.time + int(time.monotonic() - self.at)


def _usm_params(eng: _Engine, user: str, auth_params: bytes, priv_params: bytes, t: int) -> bytes:
    return tlv(
        SEQUENCE,
        tlv(OCTET_STRING, eng.engine_id)
        + enc_int(eng.boots)
        + enc_int(t)
        + tlv(OCTET_STRING, user.encode())
        + tlv(OCTET_STRING, auth_params)
        + tlv(OCTET_STRING, priv_params),
    )


def enc_v3(
    pdu: Pdu,
    msg_id: int,
    eng: _Engine,
    creds: Credentials | None,
    keys: tuple[bytes, bytes] | None,
    reportable: bool = True,
    salt: bytes | None = None,
) -> bytes:
    """A v3 message. `creds`/`keys` None → noAuthNoPriv (engine discovery). keys = (auth, priv) localized."""
    auth = creds.auth if creds else None
    priv = creds.priv if creds and auth else None
    flags = (1 if auth else 0) | (2 if priv else 0) | (4 if reportable else 0)
    header = tlv(SEQUENCE, enc_int(msg_id) + enc_int(65507) + tlv(OCTET_STRING, bytes([flags])) + enc_int(3))
    scoped = tlv(SEQUENCE, tlv(OCTET_STRING, eng.engine_id) + tlv(OCTET_STRING, b"") + enc_pdu(pdu))
    t = eng.now() if auth else 0
    priv_params = b""
    if priv:
        if priv != "aes":
            raise SnmpError("DES privacy is not supported (use AES)")
        assert keys is not None
        salt = salt or os.urandom(8)
        priv_params = salt
        iv = eng.boots.to_bytes(4, "big") + t.to_bytes(4, "big") + salt
        scoped = tlv(OCTET_STRING, _aes_cfb(keys[1], iv, scoped, True))
    user = creds.user if creds else ""

    def build(auth_params: bytes) -> bytes:
        sp = _usm_params(eng, user, auth_params, priv_params, t)
        return tlv(SEQUENCE, enc_int(3) + header + tlv(OCTET_STRING, sp) + scoped)

    if not auth:
        return build(b"")
    assert keys is not None
    blank = build(bytes(_MAC_LEN[auth]))
    mac = hmac.new(keys[0], blank, _HASH[auth]).digest()[: _MAC_LEN[auth]]
    return build(mac)


@dataclass
class V3Message:
    msg_id: int
    flags: int
    engine_id: bytes
    boots: int
    time: int
    user: str
    auth_params: bytes
    auth_span: tuple[int, int]  # where auth_params sits in the raw message
    priv_params: bytes
    data_tag: int
    data: bytes  # scoped PDU (plain) or ciphertext
    raw: bytes


def dec_v3(raw: bytes) -> V3Message:
    t, s, e = dec(raw)
    if t != SEQUENCE:
        raise SnmpError("not an SNMP message")
    parts = children(raw, s, e)
    if len(parts) != 4:
        raise SnmpError("bad v3 message")
    if int.from_bytes(raw[parts[0][2] : parts[0][3]], "big") != 3:
        raise SnmpError("not SNMPv3")
    hdr = children(raw, parts[1][2], parts[1][3])
    if len(hdr) != 4:
        raise SnmpError("bad v3 header")
    msg_id = int.from_bytes(raw[hdr[0][2] : hdr[0][3]], "big", signed=True)
    flags = raw[hdr[2][2]] if hdr[2][3] > hdr[2][2] else 0
    _, sps, spe = dec(raw, parts[2][2])  # UsmSecurityParameters SEQUENCE inside the OCTET STRING
    usm = children(raw, sps, spe)
    if len(usm) != 6:
        raise SnmpError("bad USM parameters")
    g = [raw[a:b] for _, _, a, b in usm]
    return V3Message(
        msg_id=msg_id,
        flags=flags,
        engine_id=g[0],
        boots=int.from_bytes(g[1], "big"),
        time=int.from_bytes(g[2], "big"),
        user=g[3].decode(errors="replace"),
        auth_params=g[4],
        auth_span=(usm[4][2], usm[4][3]),
        priv_params=g[5],
        data_tag=parts[3][0],
        # ciphertext (OCTET STRING value) or the whole plaintext ScopedPDU TLV
        data=raw[parts[3][2] : parts[3][3]]
        if parts[3][0] == OCTET_STRING
        else raw[parts[3][1] : parts[3][3]],
        raw=raw,
    )


def v3_verify(m: V3Message, auth: AuthProto, key: bytes) -> bool:
    a, b = m.auth_span
    blank = m.raw[:a] + bytes(b - a) + m.raw[b:]
    mac = hmac.new(key, blank, _HASH[auth]).digest()[: _MAC_LEN[auth]]
    return hmac.compare_digest(mac, m.auth_params)


def v3_scoped_pdu(m: V3Message, priv_key: bytes | None) -> Pdu:
    if m.flags & 2:
        if m.data_tag != OCTET_STRING or priv_key is None or len(m.priv_params) != 8:
            raise SnmpError("cannot decrypt")
        iv = m.boots.to_bytes(4, "big") + m.time.to_bytes(4, "big") + m.priv_params
        scoped = _aes_cfb(priv_key, iv, m.data, False)
    elif m.data_tag == SEQUENCE:
        scoped = m.data
    else:
        raise SnmpError("encrypted PDU without privacy flag")
    try:
        t, s, e = dec(scoped)
        kids = children(scoped, s, e)
        if t != SEQUENCE or len(kids) != 3:
            raise SnmpError("bad scoped PDU")
        return dec_pdu(scoped, kids[2][1])
    except SnmpError as err:
        raise SnmpError("decryption error (privacy password?)" if m.flags & 2 else str(err)) from None


# ---------------------------------------------------------------- client

Transport = Callable[[bytes, float], Awaitable[bytes | None]]  # send one datagram, await one reply


def check_destination(target: str, nets: Iterable[str]) -> None:
    """Raise unless `target` lies inside one of `nets` (the engagement scope handed to the agent)."""
    ip = ipaddress.ip_address(target)
    if not any(ip in ipaddress.ip_network(n, strict=False) for n in nets):
        raise PermissionError(f"{target} is outside the authorized networks")


async def udp_transport(
    target: str, nets: list[str], ifname: str | None = None, port: int = 161
) -> Transport:
    """A connected UDP socket to `target:161`, only if `target` is inside `nets`."""
    check_destination(target, nets)
    loop = asyncio.get_running_loop()
    q: asyncio.Queue[bytes] = asyncio.Queue()

    class _P(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: tuple[str | int, int]) -> None:
            q.put_nowait(data)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if ifname:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
    sock.setblocking(False)
    sock.connect((target, port))
    tr, _ = await loop.create_datagram_endpoint(_P, sock=sock)

    async def send(data: bytes, timeout_s: float) -> bytes | None:
        while not q.empty():
            q.get_nowait()
        tr.sendto(data)
        try:
            return await asyncio.wait_for(q.get(), timeout_s)
        except TimeoutError:
            return None

    send.close = tr.close  # type: ignore[attr-defined]
    return send


class SnmpClient:
    def __init__(
        self,
        transport: Transport,
        creds: Credentials,
        timeout_s: float = 1.5,
        retries: int = 1,
        max_rows: int = 2000,
    ) -> None:
        self.tr, self.creds = transport, creds
        self.timeout_s, self.retries, self.max_rows = timeout_s, retries, max_rows
        self._rid = random.randint(1, 2**30)  # noqa: S311 - request ids, not secrets
        self._eng: _Engine | None = None
        self._keys: tuple[bytes, bytes] | None = None
        self.requests = 0

    def close(self) -> None:
        close = getattr(self.tr, "close", None)
        if callable(close):
            close()

    def _next_id(self) -> int:
        self._rid = (self._rid + 1) % 2**31 or 1
        return self._rid

    async def _roundtrip(self, data: bytes) -> bytes:
        for _ in range(self.retries + 1):
            self.requests += 1
            r = await self.tr(data, self.timeout_s)
            if r is not None:
                return r
        raise SnmpTimeout("no response")

    # ---- v3 engine discovery + keys

    async def _v3_ready(self) -> tuple[_Engine, tuple[bytes, bytes] | None]:
        if self._eng is not None:
            return self._eng, self._keys
        c = self.creds
        if c.priv and not c.auth:
            raise SnmpError("privacy needs authentication")
        if c.priv == "des":
            raise SnmpError("DES privacy is not supported (use AES)")
        eng = _Engine()
        rid = self._next_id()
        r = dec_v3(await self._roundtrip(enc_v3(Pdu(GET, rid), rid, eng, None, None)))
        if not r.engine_id:
            raise SnmpError("agent did not report its engine id")
        eng = _Engine(r.engine_id, r.boots, r.time, time.monotonic())
        keys = None
        if c.auth:
            ak = localize_key(password_to_key(c.auth_password, c.auth), eng.engine_id, c.auth)
            pk = (
                localize_key(password_to_key(c.priv_password, c.auth), eng.engine_id, c.auth)
                if c.priv
                else b""
            )
            keys = (ak, pk)
        self._eng, self._keys = eng, keys
        return eng, keys

    async def request(self, pdu: Pdu) -> Pdu:
        c = self.creds
        if c.version in ("1", "2c"):
            if c.version == "1" and pdu.tag == GETBULK:
                raise SnmpError("GETBULK needs v2c")
            msg = tlv(
                SEQUENCE,
                enc_int(0 if c.version == "1" else 1)
                + tlv(OCTET_STRING, c.community.encode())
                + enc_pdu(pdu),
            )
            raw = await self._roundtrip(msg)
            t, s, e = dec(raw)
            parts = children(raw, s, e)
            if t != SEQUENCE or len(parts) != 3:
                raise SnmpError("bad response")
            resp = dec_pdu(raw, parts[2][1])
            if resp.request_id != pdu.request_id:
                raise SnmpError("response id mismatch")
            return resp
        for attempt in range(2):
            eng, keys = await self._v3_ready()
            msg_id = self._next_id()
            r = dec_v3(await self._roundtrip(enc_v3(pdu, msg_id, eng, c, keys)))
            if c.auth and keys and r.flags & 1 and not v3_verify(r, c.auth, keys[0]):
                raise SnmpError("response failed authentication")
            resp = v3_scoped_pdu(r, keys[1] if keys and c.priv else None)
            if resp.tag == REPORT:
                oid = resp.varbinds[0][0] if resp.varbinds else ""
                if oid == USM_NOT_IN_TIME and attempt == 0:
                    eng.boots, eng.time, eng.at = r.boots, r.time, time.monotonic()
                    continue
                raise SnmpError(USM_REPORTS.get(oid, f"report {oid}"))
            return resp
        raise SnmpError("not in time window")

    async def get(self, oids: list[str]) -> dict[str, tuple[int, Value]]:
        oids = list(oids)
        while oids:
            resp = await self.request(Pdu(GET, self._next_id(), varbinds=[(o, NULL, None) for o in oids]))
            if resp.error_status == 2 and 1 <= resp.error_index <= len(oids):  # v1 noSuchName: drop, retry
                oids.pop(resp.error_index - 1)
                continue
            if resp.error_status:
                raise SnmpError(f"error-status {resp.error_status}")
            return {o: (t, v) for o, t, v in resp.varbinds if t not in EXCEPTIONS}
        return {}

    async def walk(
        self, root: str, max_rows: int | None = None, bulk: int = 25
    ) -> list[tuple[str, int, Value]]:
        """All varbinds under `root` (GETBULK on v2c/v3, GETNEXT on v1), capped at max_rows."""
        cap = max_rows or self.max_rows
        out: list[tuple[str, int, Value]] = []
        cur = root
        while len(out) < cap:
            if self.creds.version == "1":
                pdu = Pdu(GETNEXT, self._next_id(), varbinds=[(cur, NULL, None)])
            else:
                pdu = Pdu(GETBULK, self._next_id(), 0, bulk, [(cur, NULL, None)])
            resp = await self.request(pdu)
            if resp.error_status:  # v1 noSuchName at the end of the MIB
                break
            done = not resp.varbinds
            for o, t, v in resp.varbinds:
                if t == END_OF_MIB or not in_subtree(o, root) or oid_key(o) <= oid_key(cur):
                    done = True
                    break
                out.append((o, t, v))
                cur = o
                if len(out) >= cap:
                    break
            if done:
                break
        return out


# ---------------------------------------------------------------- responder (MockNet, tests)


class Responder:
    """An in-process read-only SNMP agent over a dict of OID → (tag, value). Stands in for a switch in
    MockNet and the tests; `handle` takes a request datagram and returns the reply (or None)."""

    def __init__(
        self,
        mib: dict[str, tuple[int, Value]],
        communities: Iterable[str] = ("public",),
        v3_users: Iterable[Credentials] = (),
        engine_id: bytes = bytes.fromhex("80001f8880") + b"ncal-mock",
        boots: int = 1,
    ) -> None:
        self.mib = dict(mib)
        self.order = sorted(self.mib, key=oid_key)
        self.communities = set(communities)
        self.users = {u.user: u for u in v3_users}
        self.eng = _Engine(engine_id, boots, 1000, time.monotonic())
        self.requests = 0

    def _next(self, oid: str) -> str | None:
        k = oid_key(oid)
        for o in self.order:  # small MIBs; linear is fine
            if oid_key(o) > k:
                return o
        return None

    def _answer(self, p: Pdu) -> Pdu:
        vbs: list[tuple[str, int, Value]] = []
        if p.tag == GET:
            for o, _, _ in p.varbinds:
                t, v = self.mib.get(o, (NO_SUCH_OBJECT, None))
                vbs.append((o, t, v))
        elif p.tag == GETNEXT:
            for o, _, _ in p.varbinds:
                n = self._next(o)
                vbs.append((n, *self.mib[n]) if n else (o, END_OF_MIB, None))
        elif p.tag == GETBULK:
            for o, _, _ in p.varbinds:
                cur: str | None = o
                for _ in range(max(1, min(p.error_index, 50))):
                    n = self._next(cur) if cur else None
                    if n is None:
                        vbs.append((cur or o, END_OF_MIB, None))
                        break
                    vbs.append((n, *self.mib[n]))
                    cur = n
        return Pdu(RESPONSE, p.request_id, 0, 0, vbs)

    def handle(self, raw: bytes) -> bytes | None:
        self.requests += 1
        try:
            t, s, e = dec(raw)
            parts = children(raw, s, e)
            if t != SEQUENCE or len(parts) < 3:
                return None
            ver = int.from_bytes(raw[parts[0][2] : parts[0][3]], "big")
            if ver in (0, 1):
                community = raw[parts[1][2] : parts[1][3]].decode(errors="replace")
                if community not in self.communities:
                    return None  # wrong community: agents stay silent
                p = dec_pdu(raw, parts[2][1])
                if ver == 0 and p.tag == GETBULK:
                    return None
                r = self._answer(p)
                bad = [i for i, (_, t2, _) in enumerate(r.varbinds) if t2 in EXCEPTIONS]
                if ver == 0 and bad:
                    r = Pdu(RESPONSE, p.request_id, 2, bad[0] + 1, p.varbinds)  # noSuchName
                body = enc_int(ver) + tlv(OCTET_STRING, community.encode()) + enc_pdu(r)
                return tlv(SEQUENCE, body)
            return self._handle_v3(raw)
        except (SnmpError, IndexError, ValueError):
            return None

    def _handle_v3(self, raw: bytes) -> bytes | None:
        m = dec_v3(raw)
        eng = self.eng
        if not m.engine_id or m.engine_id != eng.engine_id:  # discovery
            rep = Pdu(REPORT, 0, 0, 0, [(USM_UNKNOWN_ENGINE, COUNTER32, 1)])
            return enc_v3(rep, m.msg_id, eng, None, None, reportable=False)
        u = self.users.get(m.user)
        if u is None:
            rep = Pdu(REPORT, 0, 0, 0, [("1.3.6.1.6.3.15.1.1.3.0", COUNTER32, 1)])
            return enc_v3(rep, m.msg_id, eng, None, None, reportable=False)
        keys = None
        if u.auth:
            ak = localize_key(password_to_key(u.auth_password, u.auth), eng.engine_id, u.auth)
            pk = (
                localize_key(password_to_key(u.priv_password, u.auth), eng.engine_id, u.auth)
                if u.priv
                else b""
            )
            keys = (ak, pk)
            if not (m.flags & 1) or not v3_verify(m, u.auth, ak):
                rep = Pdu(REPORT, 0, 0, 0, [("1.3.6.1.6.3.15.1.1.5.0", COUNTER32, 1)])
                return enc_v3(rep, m.msg_id, eng, None, None, reportable=False)
            if abs(m.time - eng.now()) > 150 or m.boots != eng.boots:
                rep = Pdu(REPORT, 0, 0, 0, [(USM_NOT_IN_TIME, COUNTER32, 1)])
                return enc_v3(rep, m.msg_id, eng, u, keys, reportable=False)
        try:
            p = v3_scoped_pdu(m, keys[1] if keys and u.priv and m.flags & 2 else None)
        except SnmpError:
            rep = Pdu(REPORT, 0, 0, 0, [("1.3.6.1.6.3.15.1.1.6.0", COUNTER32, 1)])
            return enc_v3(rep, m.msg_id, eng, u, keys, reportable=False)
        return enc_v3(self._answer(p), m.msg_id, eng, u, keys, reportable=False)


def responder_transport(r: Responder, latency_s: float = 0.0) -> Transport:
    async def send(data: bytes, timeout_s: float) -> bytes | None:
        if latency_s:
            await asyncio.sleep(latency_s)
        return r.handle(data)

    return send
