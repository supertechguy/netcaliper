# SPDX-License-Identifier: GPL-3.0-only
"""Regenerate tests/fixtures/heatmap_vector.json: a small synthetic survey of the mock office (MockNet
survey world) plus the values core/heatmap.py computes for it. pytest re-checks the Python side, the
cloud's vitest checks web/static/js/heatmap.js against the same numbers.

    python tests/gen_heatmap_vector.py
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from netcaliper.core import heatmap as hm
from netcaliper.core.survey import Plan, SampleRow, aggregate
from netcaliper.net.mock import MockNet
from netcaliper.net.survey import SurveySession
from netcaliper.net.wifi_base import WifiCreds

OUT = Path(__file__).parent / "fixtures" / "heatmap_vector.json"
QUERIES = [
    (2.0, 2.0),
    (8.0, 7.0),
    (14.5, 9.25),
    (20.0, 12.0),
    (26.0, 18.0),
    (31.0, 7.0),
    (38.0, 24.0),
    (39.5, 0.5),
]
CASES: list[tuple[str, dict[str, Any]]] = [
    ("signal", {}),
    ("signal", {"ssids": ["CorpNet"], "band": "5"}),
    ("snr", {"ssids": ["CorpNet"]}),
    ("aps", {"ssids": ["CorpNet"], "min_dbm": -67}),
    ("cochannel", {}),
    ("ap", {"bss_index": 0}),
    ("rate", {}),
    ("rtt", {}),
    ("loss", {}),
]


async def build() -> dict[str, Any]:
    net = MockNet(seed=11)
    net.delay = 0
    s = SurveySession(
        net, "active", ["wlan0", "wlan1"], "wlan1", WifiCreds(ssid="CorpNet", passphrase="x" * 10)
    )
    await s.start()
    rows = []
    seq = 0
    for y in (2.0, 7.0, 12.5, 18.0, 23.0):
        for x in range(2, 40, 5):
            net.survey_pos = (float(x), y)
            seq += 1
            rows.append(SampleRow(seq, float(x), y, "", "point", None, await s.sample()))
    body = aggregate(
        Plan("p", "office", None, 400, 250, 0.1), rows, {"ssids": ["CorpNet"], "preset": "voice"}
    )
    cases = []
    for layer, f in CASES:
        fld = hm.Field(body, layer, f)
        cases.append({"layer": layer, "filter": f, "values": [fld.value_at(x, y) for x, y in QUERIES]})
    cover = {
        name: hm.coverage(body, {k: float(v) for k, v in req.items()}, {"ssids": ["CorpNet"]})
        for name, req in hm.PRESETS.items()
    }
    return {"body": body, "queries": QUERIES, "cases": cases, "coverage": cover}


if __name__ == "__main__":
    OUT.write_text(json.dumps(asyncio.run(build()), indent=1) + "\n")
    print(f"wrote {OUT}")
