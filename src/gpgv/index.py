"""Grouping one ledger by its object and its facet.

The lookup table keeps, for every signer, the ids of *every* admitted
record of that signer (a bucket is never overwritten), together with the
band and algorithm tallies the published summary reads.
"""

from __future__ import annotations

from . import BANDS, Meter


def build(records, meter=None):
    """Return the lookup table the later stages read."""
    meter = Meter() if meter is None else meter
    buckets = {}
    bands = {name: 0 for name in BANDS}
    facets = {}
    for rec in records:
        meter.spend(1)
        buckets.setdefault(rec["signer"], []).append(rec["id"])
        if rec["band"] in bands:
            bands[rec["band"]] += 1
        facets[rec["algo"]] = facets.get(rec["algo"], 0) + 1
    return {
        "buckets": buckets,
        "bands": bands,
        "facets": facets,
        "count": len(records),
    }
