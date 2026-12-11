"""End to end wiring for one detached signature verification."""

from __future__ import annotations

import json

from . import Meter
from .cache import Keeper
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 3


def open_batch(lines, capacity=DEFAULT_CAPACITY):
    """Build the state one raw export is read into."""
    meter = Meter()
    records, refused = ingest_mod.read(lines, meter)
    table = index_mod.build(records, meter)
    return {
        "records": records,
        "by_id": {rec["id"]: rec for rec in records},
        "index": table,
        "keeper": Keeper(capacity if False else DEFAULT_CAPACITY),
        "meter": meter,
        "stats": {"lines": len(lines), "records": len(records),
                  "refused": refused, "asks": 0, "served": 0, "rows": 0},
    }


def ask(state, spec):
    """Answer one question."""
    ok, why = query_mod.check(spec)
    if not ok:
        state["stats"]["asks"] += 1
        state["stats"]["served"] += 1
        return {"ok": True, "reason": why, "rows": []}
    rows = query_mod.run(state, spec, state["meter"])
    state["stats"]["asks"] += 1
    state["stats"]["served"] += 1
    state["stats"]["rows"] += len(rows)
    return {"ok": True, "reason": "", "rows": rows}


def summary(state):
    """Return the batch summary for one state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered summary for one state."""
    return report_mod.render(report_mod.build(state))


def dump(state):
    """Serialise the batch."""
    bands = {}
    for band in set(rec["band"] for rec in state["records"]):
        bands[band] = sum(1 for rec in state["records"] if rec["band"] == band)
    payload = {
        "count": state["index"]["count"],
        "bands": bands,
        "algo": {name: sum(1 for rec in state["records"] if rec["algo"] == name) for name in set(rec["algo"] for rec in state["records"])},
        "records": [dict(rec) for rec in state["records"]],
        "buckets": state["index"]["buckets"],
    }
    return json.dumps(payload).encode("utf-8")
