# SPDX-License-Identifier: GPL-3.0-only
"""Canned NVD / KEV responses for mock mode and tests: synthetic CVE ids (CVE-1999-9xxxx) for the
mock LAN's CPEs, so nothing on x86/CI ever contacts NIST or CISA."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .cve import KEV_URL, NVD_URL
from .https import Response

_CVES: dict[str, list[tuple[str, float, str]]] = {
    "cpe:2.3:a:openbsd:openssh:7.4": [
        ("CVE-1999-90001", 9.8, "Simulated: remote code execution in the SSH daemon (race condition)."),
        ("CVE-1999-90002", 5.3, "Simulated: username enumeration through response timing."),
    ],
    "cpe:2.3:a:matt_johnston:dropbear_ssh_server:2019.78": [
        ("CVE-1999-90010", 7.5, "Simulated: denial of service via crafted key exchange."),
    ],
    "cpe:2.3:a:thekelleys:dnsmasq:2.80": [
        ("CVE-1999-90020", 8.1, "Simulated: DNS cache poisoning (weak query id randomisation)."),
    ],
    "cpe:2.3:a:samba:samba:4.9.5": [
        ("CVE-1999-90030", 9.0, "Simulated: authentication bypass in the domain controller service."),
    ],
}
KEV = {"CVE-1999-90001"}


def _nvd(cpe: str) -> dict[str, Any]:
    vulns = [
        {
            "cve": {
                "id": cid,
                "published": "1999-06-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": text}],
                "metrics": {
                    "cvssMetricV31": [{"cvssData": {"baseScore": score, "baseSeverity": _sev(score)}}]
                },
            }
        }
        for cid, score, text in _CVES.get(cpe, [])
    ]
    return {"resultsPerPage": len(vulns), "totalResults": len(vulns), "vulnerabilities": vulns}


def _sev(score: float) -> str:
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"


async def fetch(method: str, url: str, **kw: Any) -> Response:
    if url == KEV_URL:
        body = {"vulnerabilities": [{"cveID": c} for c in sorted(KEV)]}
        return Response(200, {}, json.dumps(body).encode())
    if url.startswith(NVD_URL + "?"):
        cpe = unquote(parse_qs(urlsplit(url).query)["virtualMatchString"][0])
        return Response(200, {}, json.dumps(_nvd(cpe)).encode())
    return Response(404, {}, b"")
