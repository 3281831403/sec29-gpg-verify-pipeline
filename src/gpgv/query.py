"""Validating and answering one question."""

from __future__ import annotations

from . import BAND_AT, BANDS, GROUPS, Meter

KEYS = ("signer", "band", "facet", "floor", "limit")


def check(spec):
    """Return (ok, reason); a refused question touches nothing."""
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
    if not isinstance(floor, int) or isinstance(floor, bool) or not 0 <= floor <= 130:
        return False, "floor"
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 40:
        return False, "limit"
    return True, ""


def run(state, spec, meter):
    """Return the rows one question asks for."""
    key = spec["signer"]
    kept = state["keeper"].get(key)
    if kept is not None:
        meter.spend(1)
        return list(kept)
    meter.spend(len(state["records"]))
    names = GROUPS if spec["signer"] == "*" else (spec["signer"],)
    cells = {}
    for name in names:
        for record_id in state["index"]["buckets"].get(name, ()):
            rec = state["by_id"][record_id]
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec["algo"] != spec["facet"]:
                continue
            if rec["weight"] <= spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {"signer": name, "band": rec["band"], "hits": 1, "worst": rec["weight"]}
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    rows = list(cells.values())
    rows.sort(key=lambda row: (-row["hits"], row["signer"]))
    rows = rows[: spec["limit"]]
    state["keeper"].put(key, rows)
    return rows
