# SPDX-License-Identifier: GPL-3.0-only
"""Policy engine: declarative rules evaluated over entities → findings. See docs/POLICIES.md.

A policy file (YAML or JSON) has `rules`, an optional `known:` baseline (infrastructure we expect,
used by the rogue checks) and `disable:` (rule ids to switch off). Sources, later wins by rule id:
built-in `netcaliper/policies/*.yaml` → cloud (`data_dir/cloud-policies`, from the dashboard) →
local (`data_dir/policies`, e.g. the "Trust current" baseline) → `/etc/netcaliper/policies`.
`known:` sections are merged (union). Invalid files or rules are skipped and reported, never fatal.
Rules are data, not code: a fixed set of operators over dotted field paths, regexes length-capped.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from .records import Severity

log = logging.getLogger(__name__)

BUILTIN_POLICIES = Path(__file__).resolve().parent.parent / "policies"
Entity = Literal["host", "service", "cve", "bss", "ssid", "segment"]
Op = Literal["eq", "ne", "in", "not_in", "contains", "not_contains", "regex", "lt", "gt", "exists", "missing"]
MAX_RULES = 500


class Cond(BaseModel):
    field: str = Field(pattern=r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+){0,3}$")
    op: Op
    value: Any = None

    @model_validator(mode="after")
    def _value(self) -> Cond:
        if self.op in ("in", "not_in") and not isinstance(self.value, list):
            raise ValueError(f"{self.op} needs a list value")
        if self.op in ("lt", "gt") and not isinstance(self.value, int | float):
            raise ValueError(f"{self.op} needs a number")
        if self.op == "regex":
            if not isinstance(self.value, str) or len(self.value) > 200:
                raise ValueError("regex: a string of at most 200 characters")
            try:
                re.compile(self.value)
            except re.error as e:
                raise ValueError(f"regex: {e}") from e
        return self


class When(BaseModel):
    all: list[Cond] = Field(default_factory=list, max_length=12)
    any: list[Cond] = Field(default_factory=list, max_length=12)

    @model_validator(mode="after")
    def _some(self) -> When:
        if not self.all and not self.any:
            raise ValueError("when: needs `all` or `any` conditions")
        return self


class Rule(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{1,63}$")
    title: str = Field(min_length=1, max_length=120)
    severity: Severity
    entity: Entity
    when: When
    description: str = Field("", max_length=1000)
    enabled: bool = True
    source: str = "builtin"  # filled in by the loader


class KnownSsid(BaseModel):
    bssids: list[str] = Field(default_factory=list, max_length=500)  # exact BSSIDs
    ouis: list[str] = Field(default_factory=list, max_length=50)  # aa:bb:cc prefixes (vendor/AP family)
    min_security: Literal["open", "wpa2", "wpa3"] | None = None

    @field_validator("bssids", "ouis")
    @classmethod
    def _macs(cls, v: list[str]) -> list[str]:
        out = []
        for m in v:
            m = m.strip().lower().replace("-", ":")
            if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){2}((:[0-9a-f]{2}){3})?", m):
                raise ValueError(f"not a MAC/OUI: {m!r}")
            out.append(m)
        return out


class Known(BaseModel):
    ssids: dict[str, KnownSsid] = Field(default_factory=dict)
    dhcp_servers: list[str] = Field(default_factory=list, max_length=50)  # server ids (IPs)
    ipv6_routers: list[str] = Field(default_factory=list, max_length=50)  # router MACs or link-local
    switches: list[str] = Field(default_factory=list, max_length=500)  # chassis ids / system names

    @field_validator("dhcp_servers")
    @classmethod
    def _ips(cls, v: list[str]) -> list[str]:
        return [str(ipaddress.ip_address(x.strip())) for x in v]

    def merge(self, other: Known) -> Known:
        ssids = {k: v.model_copy(deep=True) for k, v in self.ssids.items()}
        for name, k in other.ssids.items():
            cur = ssids.setdefault(name, KnownSsid())
            cur.bssids = sorted(set(cur.bssids) | set(k.bssids))
            cur.ouis = sorted(set(cur.ouis) | set(k.ouis))
            cur.min_security = k.min_security or cur.min_security
        return Known(
            ssids=ssids,
            dhcp_servers=sorted(set(self.dhcp_servers) | set(other.dhcp_servers)),
            ipv6_routers=sorted(set(self.ipv6_routers) | set(other.ipv6_routers)),
            switches=sorted(set(self.switches) | set(other.switches)),
        )

    @property
    def empty(self) -> bool:
        return not (self.ssids or self.dhcp_servers or self.ipv6_routers or self.switches)


class PolicyFile(BaseModel):
    rules: list[dict[str, Any]] = Field(default_factory=list, max_length=MAX_RULES)  # validated one by one
    known: Known | None = None
    disable: list[str] = Field(default_factory=list, max_length=MAX_RULES)


class Policy(BaseModel):
    rules: list[Rule] = Field(default_factory=list)
    known: Known = Field(default_factory=Known)
    skipped: list[str] = Field(default_factory=list)  # "file: reason" / "file#rule: reason"
    sources: dict[str, int] = Field(default_factory=dict)  # source -> files loaded


def parse_policy_text(text: str) -> PolicyFile:
    data = yaml.safe_load(text) if text.strip() else {}
    if not isinstance(data, dict):
        raise ValueError("a policy file is a mapping with `rules`, `known` and/or `disable`")
    return PolicyFile.model_validate(data)


def load_policy(dirs: list[tuple[Path, str]]) -> Policy:
    """dirs in increasing precedence, e.g. [(BUILTIN_POLICIES, "builtin"), (cloud, "cloud"), …]."""
    pol = Policy()
    by_id: dict[str, Rule] = {}
    disabled: set[str] = set()
    for d, source in dirs:
        if not d.is_dir():
            continue
        for f in sorted([*d.glob("*.yaml"), *d.glob("*.yml"), *d.glob("*.json")]):
            try:
                text = f.read_text()
                pf = (
                    parse_policy_text(text)
                    if f.suffix != ".json"
                    else PolicyFile.model_validate(json.loads(text))
                )
            except (OSError, ValueError, yaml.YAMLError, ValidationError) as e:
                pol.skipped.append(f"{source}/{f.name}: {_why(e)}")
                continue
            pol.sources[source] = pol.sources.get(source, 0) + 1
            for raw in pf.rules:
                try:
                    r = Rule.model_validate({**raw, "source": source})
                except ValidationError as e:
                    pol.skipped.append(f"{source}/{f.name}#{raw.get('id', '?')}: {_why(e)}")
                    continue
                by_id[r.id] = r
            disabled |= set(pf.disable)
            if pf.known:
                pol.known = pol.known.merge(pf.known)
    pol.rules = [r for r in by_id.values() if r.enabled and r.id not in disabled]
    return pol


def _why(e: Exception) -> str:
    if isinstance(e, ValidationError):
        err = e.errors()[0]
        loc = ".".join(str(x) for x in err["loc"])
        return f"{loc}: {err['msg']}"[:160]
    return str(e)[:160]


# ---------------------------------------------------------------- evaluation

_MISSING = object()


def get_path(obj: dict[str, Any], path: str) -> Any:
    cur: Any = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


def _num(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int | float):
        return float(v)
    return None


def check(c: Cond, e: dict[str, Any]) -> bool:
    v = get_path(e, c.field)
    if c.op == "exists":
        return v is not _MISSING and v not in (None, "", [], False)
    if c.op == "missing":
        return v is _MISSING or v in (None, "", [], False)
    if v is _MISSING:
        return False
    if c.op == "eq":
        return bool(v == c.value)
    if c.op == "ne":
        return bool(v != c.value)
    if c.op == "in":
        return v in c.value
    if c.op == "not_in":
        return v not in c.value
    if c.op in ("contains", "not_contains"):
        has = c.value in v if isinstance(v, list | str) else False
        return has if c.op == "contains" else not has
    if c.op == "regex":
        return isinstance(v, str) and re.search(c.value, v[:4096], re.I) is not None
    n = _num(v)
    if n is None:
        return False
    return bool(n < c.value) if c.op == "lt" else bool(n > c.value)


def matches(w: When, e: dict[str, Any]) -> bool:
    return all(check(c, e) for c in w.all) and (not w.any or any(check(c, e) for c in w.any))


class Hit(BaseModel):
    rule: Rule
    subjects: list[str]


def evaluate(rules: list[Rule], entities: dict[str, list[dict[str, Any]]]) -> list[Hit]:
    hits: list[Hit] = []
    for r in rules:
        subs = [str(e.get("label", "?")) for e in entities.get(r.entity, []) if matches(r.when, e)]
        if subs:
            hits.append(Hit(rule=r, subjects=sorted(dict.fromkeys(subs))))
    return hits
