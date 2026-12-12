"""Turning one batch state into the published summary."""

from __future__ import annotations

from . import BANDS


def _top(counts):
    """Most frequent facet value; ties break to the lexicographically smallest."""
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def build(state):
    """Return the published summary for one batch state (exactly nine keys)."""
    table = state["index"]
    stats = state["stats"]
    records = state["records"]

    algos = {}
    bands = {name: 0 for name in BANDS}
    for rec in records:
        algos[rec["algo"]] = algos.get(rec["algo"], 0) + 1
        if rec["band"] in bands:
            bands[rec["band"]] += 1

    return {
        "records": table["count"],
        "signers": len(table["buckets"]),
        "refused": sum(stats["refused"].values()),
        "asks": stats["asks"],
        "rows": stats["rows"],
        "bands": bands,
        "algos": algos,
        "top_algo": _top(algos),
        "cache": state["keeper"].stats(),
    }


def render(summary):
    """Render the summary as stable text lines (same batch -> same text)."""
    lines = [
        "records=%d" % summary["records"],
        "signers=%d" % summary["signers"],
        "refused=%d" % summary["refused"],
        "asks=%d" % summary["asks"],
        "rows=%d" % summary["rows"],
    ]
    for band in BANDS:
        if band in summary["bands"]:
            lines.append("band:%s=%d" % (band, summary["bands"][band]))
    for name in sorted(summary["algos"]):
        lines.append("facet:%s=%d" % (name, summary["algos"][name]))
    lines.append("top_algo=%s" % summary["top_algo"])
    cache = summary["cache"]
    lines.append("cache=%d/%d/%d/%d" % (
        cache["hits"], cache["misses"], cache["evictions"], cache["held"]))
    return "\n".join(lines)
