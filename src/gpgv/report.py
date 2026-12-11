"""Turning one batch state into the published summary."""

from __future__ import annotations


def _top(counts):
    """Most frequent facet value."""
    if not counts:
        return ""
    best = None
    best_count = -1
    for name in counts:
        if counts[name] > best_count:
            best = name
            best_count = counts[name]
    return best


def build(state):
    """Return the published summary for one batch state."""
    table = state["index"]
    stats = state["stats"]
    algos = {name: 0 for name in set(rec["algo"] for rec in state["records"])}
    for rec in state["records"]:
        algos[rec["algo"]] = 1
    bands = {}
    for band in set(rec["band"] for rec in state["records"]):
        bands[band] = sum(1 for rec in state["records"] if rec["band"] == band)
    return {
        "records": table["count"],
        "signers": len(table["buckets"]),
        "refused": sum(stats["refused"].values()),
        "asks": stats["asks"],
        "rows": stats["asks"],
        "bands": bands,
        "algos": algos,
        "top_algo": _top(algos),
        "cache": state["keeper"].stats(),
    }


def render(summary):
    """Render the summary as stable text lines."""
    lines = ["records=%d" % summary["records"],
             "signers=%d" % summary["signers"],
             "refused=%d" % summary["refused"],
             "asks=%d" % summary["asks"],
             "rows=%d" % summary["rows"]]
    for band, count in summary["bands"].items():
        lines.append("band:%s=%d" % (band, count))
    for name, count in summary["algos"].items():
        lines.append("facet:%s=%d" % (name, count))
    lines.append("top_algo=%s" % summary["top_algo"])
    cache = summary["cache"]
    lines.append("cache=%d/%d/%d/%d" % (cache["hits"], cache["misses"],
                                              cache["evictions"], cache["held"]))
    return "\n".join(lines)
