"""Validating and answering one question.

A question names one signer (or ``"*"`` for every signer), one band, one
algorithm facet, an inclusive minimum weight floor and a row cap.  The
answer groups the surviving records by ``(signer, band)`` and reports the
hit count together with the worst (largest) weight in the cell.  Rows are
ordered exactly like the independent reference and the cap is a pure
prefix slice, so a ``limit=2`` answer is always the head two of a
``limit=7`` answer with the same other fields.
"""

from __future__ import annotations

from . import BAND_AT, BANDS, GROUPS, Meter

KEYS = ("signer", "band", "facet", "floor", "limit")


def check(spec):
    """Return ``(ok, reason)``; a refused question touches nothing."""
    if not isinstance(spec, dict) or set(spec) != set(KEYS):
        return False, "shape"
    group = spec["signer"]
    band = spec["band"]
    facet = spec["facet"]
    floor = spec["floor"]
    limit = spec["limit"]
    if not isinstance(group, str) or (group != "*" and group not in GROUPS):
        return False, "group"
    if not isinstance(band, str) or (band != "*" and band not in BANDS):
        return False, "band"
    if not isinstance(facet, str) or not facet or len(facet) > 32:
        return False, "facet"
    if isinstance(floor, bool) or not isinstance(floor, int) or not 0 <= floor <= 130:
        return False, "floor"
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 40:
        return False, "limit"
    return True, ""


def signature(spec):
    """Order-independent full question signature (dict key order does not matter)."""
    return tuple(spec[key] for key in KEYS)


def _row_key(row):
    return (BAND_AT[row["band"]], row["signer"], -row["worst"])


def assemble(state, spec):
    """Group the ledger for an already screened spec, without caching."""
    names = GROUPS if spec["signer"] == "*" else (spec["signer"],)
    cells = {}
    scanned = 0
    for name in names:
        record_ids = state["index"]["buckets"].get(name, ())
        scanned += len(record_ids)
        for record_id in record_ids:
            rec = state["by_id"][record_id]
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec["algo"] != spec["facet"]:
                continue
            # The floor is inclusive: records exactly on it survive.
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {
                    "signer": name,
                    "band": rec["band"],
                    "hits": 1,
                    "worst": rec["weight"],
                }
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    rows = list(cells.values())
    rows.sort(key=_row_key)
    return rows[: spec["limit"]], scanned


def run(state, spec, meter):
    """Return the rows one question asks for, memoised by full signature."""
    meter = Meter() if meter is None else meter
    key = signature(spec)
    kept = state["keeper"].get(key)
    if kept is not None:
        # A warm shelf serves an already assembled answer; it bills no
        # further scan work, which keeps repeated questions cheap.
        return kept
    rows, scanned = assemble(state, spec)
    meter.spend(scanned)
    state["keeper"].put(key, rows)
    # Hand back an isolated copy; the shelf keeps its own copy.
    return [dict(row) for row in rows]
