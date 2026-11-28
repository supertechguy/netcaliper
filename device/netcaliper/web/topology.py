# SPDX-License-Identifier: GPL-3.0-only
"""Topology map as server-side SVG: infrastructure nodes in layers from the gateway (or the busiest
switch) outward, LLDP/CDP links with port labels, and per-switch host counts. Every label comes from
the network (attacker-controlled), so all text is escaped."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from markupsafe import Markup, escape

from .icons import icon_at

W, BOX_W, BOX_H, ROW_H, TOP = 1180, 230, 50, 130, 16
KIND_ICON = {"router": "router", "switch": "switch", "ap": "ap", "us": "discovery", "network": "network"}


def _t(s: str, n: int) -> str:
    s = str(s)
    return str(escape(s if len(s) <= n else s[: n - 1] + "…"))


def layout(topo: dict[str, Any]) -> tuple[dict[str, tuple[float, float]], int]:
    nodes = [n["id"] for n in topo.get("nodes", [])]
    adj: dict[str, list[str]] = defaultdict(list)
    for link in topo.get("links", []):
        adj[link["a"]].append(link["b"])
        adj[link["b"]].append(link["a"])
    kinds = {n["id"]: n.get("kind", "") for n in topo.get("nodes", [])}
    # Root: a linked router (the gateway side), else the best-connected node. Disconnected islands
    # (e.g. a router polled over SNMP without LLDP/CDP) start on the top row beside it.
    linked_routers = [n for n in nodes if kinds[n] == "router" and adj[n]]
    order = linked_routers[:1] + sorted(nodes, key=lambda n: (kinds[n] == "us", -len(adj[n])))
    depth: dict[str, int] = {}
    for root in order:
        if root in depth:
            continue
        depth[root] = 0
        q = deque([root])
        while q:
            cur = q.popleft()
            for nxt in adj[cur]:
                if nxt not in depth:
                    depth[nxt] = depth[cur] + 1
                    q.append(nxt)
    layers: dict[int, list[str]] = defaultdict(list)
    for n in nodes:
        layers[depth[n]].append(n)
    pos = {}
    for d, ids in layers.items():
        ids.sort(key=lambda n: (kinds[n] == "us", n))
        for i, n in enumerate(ids):
            pos[n] = ((i + 0.5) * W / len(ids), TOP + d * ROW_H)
    return pos, (max(layers) + 1 if layers else 0)


def render(topo: dict[str, Any]) -> Markup:
    if not topo or not topo.get("nodes"):
        return Markup("")
    pos, rows = layout(topo)
    nodes = {n["id"]: n for n in topo["nodes"]}
    out: list[str] = []
    for link in topo.get("links", []):
        if link["a"] not in pos or link["b"] not in pos:
            continue
        (x1, y1), (x2, y2) = pos[link["a"]], pos[link["b"]]
        if y1 > y2:
            (x1, y1), (x2, y2) = (x2, y2), (x1, y1)
            ap, bp = link.get("b_port", ""), link.get("a_port", "")
        else:
            ap, bp = link.get("a_port", ""), link.get("b_port", "")
        y1b, y2t = y1 + BOX_H, y2
        cls = "tl inferred" if link.get("proto") == "fdb" else "tl"
        out.append(f'<line class="{cls}" x1="{x1:.1f}" y1="{y1b:.1f}" x2="{x2:.1f}" y2="{y2t:.1f}"/>')
        # port labels sit on their own line (links fanning out of one switch don't overlap)
        for port, f in ((ap, 0.25), (bp, 0.8)):
            if port:
                lx, ly = x1 + (x2 - x1) * f, y1b + (y2t - y1b) * f
                out.append(f'<text class="tp" x="{lx + 4:.1f}" y="{ly + 4:.1f}">{_t(port, 14)}</text>')
    ports = topo.get("ports", {})
    for nid, (x, y) in pos.items():
        n = nodes[nid]
        kind = n.get("kind", "switch")
        cls = "tn us" if kind == "us" else "tn"
        x0 = x - BOX_W / 2
        box = f'x="{x0:.1f}" y="{y:.1f}" width="{BOX_W}" height="{BOX_H}"'
        out.append(f'<g class="{cls}"><rect {box} rx="3"/>')
        out.append(icon_at(KIND_ICON.get(kind, kind if kind else "network"), x0 + 6, y + 9, 30))
        out.append(f'<text class="tn1" x="{x0 + 42:.1f}" y="{y + 21:.1f}">{_t(n.get("name", ""), 18)}</text>')
        sub = n.get("ip", "") or ("this tester" if kind == "us" else kind)
        hp = ports.get(nid) or ports.get(n.get("name", ""))
        if hp:  # hosts attached to this switch's edge ports (details in the host list)
            total = sum(len(v) for v in hp.values())
            sub += f" · {total} host{'s' if total != 1 else ''}"
        out.append(f'<text class="tn2" x="{x0 + 42:.1f}" y="{y + 39:.1f}">{_t(sub, 24)}</text></g>')
    h = TOP + rows * ROW_H
    svg = (
        f'<svg class="topo" viewBox="0 0 {W} {h}" role="img" aria-label="network topology" '
        f'preserveAspectRatio="xMidYMin meet">{"".join(out)}</svg>'
    )
    return Markup(svg)  # noqa: S704 - every dynamic string above is escaped
