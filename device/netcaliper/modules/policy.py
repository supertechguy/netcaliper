# SPDX-License-Identifier: GPL-3.0-only
"""Policy, rogue detection and Wi-Fi posture (all core, PASSIVE — pure post-processing of the run).

* `security.wifiposture`: per-SSID grade A-F from what the scan heard (security suite, PMF, WPS,
  TKIP, consistency across BSSIDs). Feeds `ssid` entities.
* `security.policy`: evaluates the merged rules (core/policy.py) over host/service/cve/bss/ssid/segment
  entities built from this run's session → one finding per rule with its subjects.
* `security.rogue`: compares what this run saw with the `known:` baseline — access points on known
  SSIDs, DHCP servers, IPv6 default routers, switches.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import Field

from ..core.ids import utcnow
from ..core.policy import BUILTIN_POLICIES, Known, Policy, evaluate, load_policy
from ..core.records import Finding, Severity, Status
from .base import ModuleConfig, ModuleResult, RunContext, TestModule
from .registry import register

_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _policy(ctx: RunContext) -> Policy:
    return ctx.policy if ctx.policy is not None else load_policy([(BUILTIN_POLICIES, "builtin")])


def _authorized_ssids(ctx: RunContext, known: Known) -> set[str]:
    eng = ctx.guard.engagement
    return set(known.ssids) | set(eng.authorized_ssids if eng else [])


# ---------------------------------------------------------------- Wi-Fi security classes

SecClass = Literal["open", "owe", "wep", "wpa", "wpa2", "transition", "wpa3", "wpa2-ent", "wpa3-ent"]
SEC_RANK = {
    "open": 0,
    "wep": 0,
    "owe": 0,
    "wpa": 0,
    "wpa2": 1,
    "wpa2-ent": 1,
    "transition": 1,
    "wpa3": 2,
    "wpa3-ent": 2,
}
MIN_RANK = {"open": 0, "wpa2": 1, "wpa3": 2}


def sec_class(b: dict[str, Any]) -> SecClass:
    label = str(b.get("security", ""))
    akms = set(b.get("akms") or [])
    if label == "WEP":
        return "wep"
    if "owe" in akms:
        return "owe"
    if not akms:
        return "open"
    ent = any("8021x" in a or a.startswith("suite-b") for a in akms)
    if ent:
        return "wpa3-ent" if "WPA3" in label or any(a.startswith("suite-b") for a in akms) else "wpa2-ent"
    sae = any("sae" in a for a in akms)
    psk = any("psk" in a for a in akms)
    if sae and psk:
        return "transition"
    if sae:
        return "wpa3"
    pairwise = set(b.get("pairwise") or [])
    return "wpa" if pairwise and pairwise <= {"tkip"} else "wpa2"


_BASE = {
    "open": "F",
    "wep": "F",
    "wpa": "F",
    "owe": "B",
    "wpa2": "B",
    "transition": "B",
    "wpa2-ent": "A",
    "wpa3": "A",
    "wpa3-ent": "A",
}
GRADES = "ABCDF"


def _down(g: str, steps: int = 1) -> str:
    return GRADES[min(GRADES.index(g) + steps, len(GRADES) - 1)]


def grade_ssid(ssid: str, bss: list[dict[str, Any]]) -> dict[str, Any]:
    classes = sorted({sec_class(b) for b in bss}, key=lambda c: SEC_RANK[c])
    weakest = classes[0]
    g = _BASE[weakest]
    reasons = [f"weakest security: {weakest}"]
    if len(classes) > 1:
        g = _down(g)
        reasons.append("BSSIDs disagree on security (" + ", ".join(classes) + ")")
    if any("tkip" in (b.get("pairwise") or []) for b in bss) and weakest not in ("open", "wep", "wpa"):
        g = max(g, "D")
        reasons.append("TKIP allowed")
    pmf = sorted({str(b.get("pmf", "no")) for b in bss})
    if "no" in pmf and weakest in ("wpa2", "wpa2-ent", "transition"):
        g = _down(g)
        reasons.append("management frames not protected (no PMF)")
    if any(b.get("wps") and not b.get("wps_locked") for b in bss):
        g = _down(g)
        reasons.append("WPS enabled")
    if weakest == "transition":
        reasons.append("WPA2/WPA3 transition mode (WPA2 clients can be downgraded)")
    return {
        "ssid": ssid,
        "grade": g,
        "security": ", ".join(sorted({str(b.get("security", "")) for b in bss})),
        "class": weakest,
        "bssids": len(bss),
        "pmf": ", ".join(pmf),
        "wps": any(bool(b.get("wps")) for b in bss),
        "reasons": "; ".join(reasons),
    }


class PostureConfig(ModuleConfig):
    include_hidden: bool = False


@register
class WifiPosture(TestModule[PostureConfig]):
    id = "security.wifiposture"
    title = "Wi-Fi posture"
    executor = "root"
    needs_link = False
    Config = PostureConfig
    timeout_s = 30.0

    async def run(self, ctx: RunContext, cfg: PostureConfig) -> ModuleResult:
        bss = ctx.session.get("wifi_scan")
        if bss is None:
            return ModuleResult(status="skipped", message="no Wi-Fi scan in this run")
        auth = _authorized_ssids(ctx, _policy(ctx).known)
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for b in bss:
            if b.get("ssid") or cfg.include_hidden:
                groups[str(b.get("ssid") or "<hidden>")].append(b)
        rows = []
        for ssid, members in groups.items():
            row = grade_ssid(ssid, members)
            row["authorized"] = ssid in auth
            row["label"] = ssid
            rows.append(row)
        rows.sort(key=lambda r: (not r["authorized"], GRADES.index(r["grade"]), r["ssid"]))
        ctx.session["ssids"] = rows
        counts = {g: sum(1 for r in rows if r["grade"] == g) for g in GRADES}
        weak_auth = [r["ssid"] for r in rows if r["authorized"] and r["grade"] in "DF"]
        metrics: dict[str, Any] = {"ssids": len(rows), "authorized": sum(1 for r in rows if r["authorized"])}
        metrics.update({f"grade_{g.lower()}": n for g, n in counts.items()})
        msg = f"{len(rows)} networks: " + ", ".join(f"{n} {g}" for g, n in counts.items() if n)
        if weak_auth:
            msg += "; weak: " + ", ".join(weak_auth[:4])
        return ModuleResult(
            status="warn" if weak_auth else "pass",
            message=msg,
            metrics=metrics,
            details={"ssids": [{k: v for k, v in r.items() if k != "label"} for r in rows]},
        )


# ---------------------------------------------------------------- entities


def _cert_expired(not_after: str) -> bool | None:
    try:
        t = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=UTC)
    return t < utcnow()


def entities(ctx: RunContext, known: Known) -> dict[str, list[dict[str, Any]]]:
    s = ctx.session
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    inv = {h["ip"]: h for h in s.get("inventory") or []}
    nm_hosts = {h["ip"]: h for h in (s.get("nmap") or {}).get("hosts", [])}
    for ip in sorted(set(inv) | set(nm_hosts)):
        i, n = inv.get(ip, {}), nm_hosts.get(ip, {})
        name = i.get("name") or (n.get("hostnames") or [""])[0]
        host = {
            "ip": ip,
            "mac": i.get("mac") or n.get("mac", ""),
            "vendor": i.get("vendor") or n.get("vendor", ""),
            "category": i.get("category", ""),
            "name": name,
            "os": (n.get("os") or [""])[0],
            "open_ports": [p["port"] for p in n.get("ports", [])],
            "services": sorted({p.get("service", "") for p in n.get("ports", []) if p.get("service")}),
            "randomized": i.get("randomized", False),
            **(n.get("facts") or {}),
            "label": f"{ip} ({name})" if name else ip,
        }
        out["host"].append(host)
        for p in n.get("ports", []):
            facts = dict(p.get("facts") or {})
            if facts.get("cert_not_after"):
                facts["cert_expired"] = _cert_expired(str(facts["cert_not_after"]))
            out["service"].append(
                {
                    "ip": ip,
                    "host": name,
                    **{
                        k: p.get(k)
                        for k in ("port", "proto", "service", "product", "version", "tunnel", "cpe")
                    },
                    **facts,
                    "label": f"{ip}:{p['port']}/{p.get('service') or '?'}",
                }
            )
    for c in s.get("cves") or []:
        out["cve"].append({**c, "label": f"{c['cve']} ({c.get('where', '')})"})
    auth = _authorized_ssids(ctx, known)
    for b in s.get("wifi_scan") or []:
        out["bss"].append(
            {
                **b,
                "class": sec_class(b),
                "authorized": bool(b.get("ssid")) and b.get("ssid") in auth,
                "label": f"{b.get('ssid') or '<hidden>'} ({b.get('bssid')})",
            }
        )
    out["ssid"] = list(s.get("ssids") or [])
    out["segment"] = [{**g, "label": g.get("label", "")} for g in s.get("segments") or []]
    return out


# ---------------------------------------------------------------- policy


class PolicyConfig(ModuleConfig):
    max_subjects: int = Field(20, ge=1, le=100)


@register
class SecurityPolicy(TestModule[PolicyConfig]):
    id = "security.policy"
    title = "Policy"
    executor = "root"
    needs_link = False
    Config = PolicyConfig
    timeout_s = 60.0

    async def run(self, ctx: RunContext, cfg: PolicyConfig) -> ModuleResult:
        pol = _policy(ctx)
        ents = entities(ctx, pol.known)
        if not any(ents.values()):
            return ModuleResult(status="skipped", message="nothing to evaluate (no scan data in this run)")
        hits = evaluate(pol.rules, ents)
        hits.sort(key=lambda h: (-_RANK[h.rule.severity], h.rule.id))
        findings = [
            Finding(
                severity=h.rule.severity,
                rule_id=h.rule.id,
                title=h.rule.title,
                evidence={
                    "suspects": h.subjects[: cfg.max_subjects],
                    "count": len(h.subjects),
                    "source": h.rule.source,
                },
            )
            for h in hits
        ]
        worst = max((_RANK[h.rule.severity] for h in hits), default=-1)
        status: Status = "fail" if worst >= 3 else "warn" if worst == 2 else "pass"
        counts = {k: len(v) for k, v in ents.items() if v}
        metrics: dict[str, Any] = {
            "rules": len(pol.rules),
            "violations": len(hits),
            "skipped_rules": len(pol.skipped),
        }
        metrics.update({f"{k}s": n for k, n in counts.items()})
        msg = f"{len(hits)} of {len(pol.rules)} rules matched" + (
            ": " + ", ".join(h.rule.id for h in hits[:5]) + ("…" if len(hits) > 5 else "") if hits else ""
        )
        if pol.skipped:
            msg += f"; {len(pol.skipped)} invalid rule(s) skipped"
        return ModuleResult(
            status=status,
            message=msg,
            metrics=metrics,
            findings=findings,
            details={
                "violations": [
                    {
                        "rule": h.rule.id,
                        "severity": h.rule.severity,
                        "title": h.rule.title,
                        "count": len(h.subjects),
                        "subjects": ", ".join(h.subjects[:8]) + ("…" if len(h.subjects) > 8 else ""),
                        "source": h.rule.source,
                    }
                    for h in hits
                ],
                "skipped": pol.skipped[:50],
                "sources": pol.sources,
            },
        )


# ---------------------------------------------------------------- rogue


class RogueConfig(ModuleConfig):
    pass


def seen_switches(neighbors: list[dict[str, Any]], snmp: list[dict[str, Any]]) -> dict[str, str]:
    """Switch/router names → "via …": LLDP/CDP heard on our port, plus neighbours with a bridge/switch/
    router capability in polled SNMP devices' tables. Shared by the rogue check and "Trust current"."""
    seen: dict[str, str] = {}
    for n in neighbors:
        name = n.get("system_name") or n.get("chassis_id")
        if name:
            seen.setdefault(str(name), "")
    for d in snmp:
        for sn in d.get("neighbors") or []:
            name = sn.get("remote_name") or sn.get("remote_chassis")
            if name and {"bridge", "switch", "router"} & set(sn.get("capabilities") or []):
                seen.setdefault(str(name), f"via {d.get('sys_name') or d.get('target')}")
    return seen


def rogue_checks(session: dict[str, Any], known: Known) -> list[dict[str, Any]]:
    """[{rule, severity, title, subject, detail}] — what this run saw that the baseline doesn't list."""
    out: list[dict[str, Any]] = []

    def add(rule: str, sev: Severity, title: str, subject: str, detail: str) -> None:
        out.append({"rule": rule, "severity": sev, "title": title, "subject": subject, "detail": detail})

    for b in session.get("wifi_scan") or []:
        k = known.ssids.get(str(b.get("ssid") or ""))
        if k is None:
            continue
        bssid = str(b.get("bssid", "")).lower()
        listed = bssid in k.bssids or bssid[:8] in k.ouis
        if (k.bssids or k.ouis) and not listed:
            add(
                "rogue.ap",
                "high",
                "Unknown access point broadcasting a known network (possible evil twin)",
                f"{b.get('ssid')} ({bssid})",
                f"{b.get('security', '')}, ch {b.get('channel', '?')}, {b.get('signal_dbm', '?')} dBm",
            )
        cls = sec_class(b)
        if k.min_security and SEC_RANK[cls] < MIN_RANK[k.min_security]:
            add(
                "rogue.weak-security",
                "high",
                "Known network seen with weaker security than expected",
                f"{b.get('ssid')} ({bssid})",
                f"{cls} < {k.min_security}",
            )
    lease = session.get("lease") or {}
    if known.dhcp_servers:
        for o in lease.get("offers") or []:
            if o.get("server_id") not in known.dhcp_servers:
                add(
                    "rogue.dhcp",
                    "high",
                    "Unknown DHCP server",
                    str(o.get("server_id")),
                    f"offered {o.get('yiaddr')} from {o.get('server_mac') or '?'}",
                )
    if known.ipv6_routers:
        for r in session.get("ras") or []:
            if (
                r.get("lifetime_s", 0) > 0
                and r.get("router") not in known.ipv6_routers
                and str(r.get("router_mac", "")).lower() not in known.ipv6_routers
            ):
                add(
                    "rogue.ipv6-router",
                    "high",
                    "Unknown IPv6 default router",
                    str(r.get("router")),
                    str(r.get("router_mac", "")),
                )
    if known.switches:
        seen = seen_switches(session.get("neighbors") or [], session.get("snmp") or [])
        names = {x.lower() for x in known.switches}
        for name, via in seen.items():
            if name and name.lower() not in names:
                add("rogue.switch", "medium", "Unknown switch or router (LLDP/CDP)", name, via)
    return out


@register
class SecurityRogue(TestModule[RogueConfig]):
    id = "security.rogue"
    title = "Rogue detection"
    executor = "root"
    needs_link = False
    Config = RogueConfig
    timeout_s = 30.0

    async def run(self, ctx: RunContext, cfg: RogueConfig) -> ModuleResult:
        known = _policy(ctx).known
        if known.empty:
            return ModuleResult(
                status="skipped", message="no baseline yet (Security → Rogues → Trust current)"
            )
        rows = rogue_checks(ctx.session, known)
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in rows:
            grouped[r["rule"]].append(r)
        findings = [
            Finding(
                severity=rs[0]["severity"],
                rule_id=rule,
                title=rs[0]["title"],
                evidence={"suspects": sorted({f"{r['subject']} — {r['detail']}" for r in rs})[:20]},
            )
            for rule, rs in grouped.items()
        ]
        checked = [
            k
            for k, have in (
                ("wifi", bool(ctx.session.get("wifi_scan")) and bool(known.ssids)),
                ("dhcp", bool(ctx.session.get("lease")) and bool(known.dhcp_servers)),
                ("ipv6", bool(ctx.session.get("ras")) and bool(known.ipv6_routers)),
                (
                    "switches",
                    bool(ctx.session.get("neighbors") or ctx.session.get("snmp")) and bool(known.switches),
                ),
            )
            if have
        ]
        if not checked:
            return ModuleResult(status="skipped", message="nothing in this run to compare with the baseline")
        msg = f"checked {', '.join(checked)}: " + (
            ", ".join(f"{len(v)} {k.split('.')[-1]}" for k, v in grouped.items())
            if rows
            else "nothing unknown"
        )
        return ModuleResult(
            status="fail" if rows else "pass",
            message=msg,
            metrics={
                "unknown": len(rows),
                **{k.replace("rogue.", "").replace("-", "_"): len(v) for k, v in grouped.items()},
            },
            findings=findings,
            details={"rogues": rows[:200], "checked": checked},
        )
