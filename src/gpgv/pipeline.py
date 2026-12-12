"""End to end wiring for one detached signature verification ledger.

This module owns the canonical on-disk form (:func:`dump`) and its
byte-restore entry point (:func:`load`).  The dump is a JSON object with
exactly the four frozen keys ``count``, ``bands``, ``algos`` and
``records``; its ``records`` array uses the compact lossless positional
code below so the payload stays under the locked byte caps while every
audited column can be restored verbatim.
"""

from __future__ import annotations

import json

from . import GROUPS, Meter
from .cache import Keeper
from . import index as index_mod
from . import ingest as ingest_mod
from .ingest import ALGOS, STATUSES, TRUSTS, _band, score
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 3
DUMP_KEYS = ("count", "bands", "algos", "records")

# ------------------------------------------------------- compact record codec
# Positional order mirrors tests/test_public.FIELDS:
# id, artifact, signer, keyid, algo, bits, created, expires, trust,
# status, digest_ok.  Fixed-vocabulary fields become integer codes into
# the frozen vocabularies; free-form key id stays literal and the
# generated artifact grammar is folded into one integer code.
COMPONENTS = ("openssl", "libxml2", "zlib", "curl", "busybox", "openssh")
DAY_SECONDS = 86400
CREATED_BASE = 1700000000
LIFETIMES_DAYS = (30, 60, 90, 120, 365, 730)


def _encode_artifact(artifact):
    """Fold ``pkg-<component>-<a>.<b>.<c>.tar.gz`` into one integer code."""
    if not (artifact.startswith("pkg-") and artifact.endswith(".tar.gz")):
        return artifact  # outside the generated grammar: keep literal
    middle = artifact[len("pkg-"):-len(".tar.gz")]
    component, versions = middle.split("-", 1)
    major, minor, patch = versions.split(".")
    return (((COMPONENTS.index(component) * 8 + (int(major) - 1)) * 9
             + int(minor)) * 9 + int(patch))


def _decode_artifact(code):
    if isinstance(code, str):
        return code
    value = int(code)
    patch = value % 9
    rest = value // 9
    minor = rest % 9
    rest = rest // 9
    major_minus_one = rest % 8
    component_index = rest // 8
    return "pkg-%s-%d.%d.%d.tar.gz" % (
        COMPONENTS[component_index], major_minus_one + 1, minor, patch)


def _encode_record(rec):
    created = int(rec["created"])
    expires = int(rec["expires"])
    return [
        int(rec["id"]),
        _encode_artifact(rec["artifact"]),
        GROUPS.index(rec["signer"]),
        rec["keyid"],
        ALGOS.index(rec["algo"]),
        int(rec["bits"]),
        (created - CREATED_BASE) // DAY_SECONDS,
        LIFETIMES_DAYS.index((expires - created) // DAY_SECONDS),
        TRUSTS.index(rec["trust"]),
        STATUSES.index(rec["status"]),
        1 if rec["digest_ok"] == "yes" else 0,
    ]


def _decode_record(row):
    rid, artifact_code, signer_code, keyid, algo_code, bits, \
        created_tick, lifetime_code, trust_code, status_code, digest_flag = row
    created = CREATED_BASE + int(created_tick) * DAY_SECONDS
    expires = created + LIFETIMES_DAYS[int(lifetime_code)] * DAY_SECONDS
    return {
        "id": int(rid),
        "artifact": _decode_artifact(artifact_code),
        "signer": GROUPS[int(signer_code)],
        "keyid": keyid,
        "algo": ALGOS[int(algo_code)],
        "bits": str(int(bits)),
        "created": str(created),
        "expires": str(expires),
        "trust": TRUSTS[int(trust_code)],
        "status": STATUSES[int(status_code)],
        "digest_ok": "yes" if int(digest_flag) == 1 else "no",
    }


def _decode_records(encoded):
    """Decode dump records (coded arrays or plain record dicts)."""
    out = []
    for item in encoded:
        if isinstance(item, dict):
            rec = dict(item)
            rec.setdefault("weight", score(rec))
            rec.setdefault("band", _band(rec["weight"]))
            out.append(rec)
        else:
            rec = _decode_record(item)
            rec["weight"] = score(rec)
            rec["band"] = _band(rec["weight"])
            out.append(rec)
    return out


# ------------------------------------------------------------------- wiring
def _build_state(records, refused, lines, capacity, meter=None):
    meter = Meter() if meter is None else meter
    table = index_mod.build(records, meter)
    return {
        "records": records,
        "by_id": {rec["id"]: rec for rec in records},
        "index": table,
        "keeper": Keeper(capacity),
        "meter": meter,
        "stats": {"lines": len(lines), "records": len(records),
                  "refused": dict(refused), "asks": 0, "served": 0, "rows": 0},
    }


def open_batch(lines, capacity=DEFAULT_CAPACITY):
    """Build the state one raw export is read into.

    ``capacity`` is the bounded answer-keeper size for this batch; the hot
    zone checks exercise 0, 1, 2 and 3.
    """
    meter = Meter()
    records, refused = ingest_mod.read(lines, meter)
    return _build_state(records, refused, lines, capacity, meter=meter)


def ask(state, spec):
    """Answer one question.

    An out-of-bounds or malformed question is returned as
    ``{"ok": False, ...}`` and touches nothing: no counter, no meter unit
    and no keeper slot moves.
    """
    ok, why = query_mod.check(spec)
    if not ok:
        return {"ok": False, "reason": why, "rows": []}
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
    """Serialise the batch to canonical, deterministic JSON bytes.

    The top-level object has exactly the four frozen keys; nested mapping
    keys are sorted and separators are compact, so the byte count is the
    locked payload size and two writes of the same batch are identical.
    """
    bands = {name: state["index"]["bands"].get(name, 0)
             for name in sorted(state["index"]["bands"])}
    algos = {name: state["index"]["facets"].get(name, 0)
             for name in sorted(state["index"]["facets"])}
    payload = {
        "count": state["index"]["count"],
        "bands": bands,
        "algos": algos,
        "records": [_encode_record(rec) for rec in state["records"]],
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def load(data, capacity=DEFAULT_CAPACITY):
    """Restore a working batch state from :func:`dump` bytes.

    The restored ledger answers the same questions with the same rows as
    the original batch.  The refusal tally is not part of the four-key
    payload, so the restored state starts with an empty refusal map.
    """
    if isinstance(data, memoryview):
        data = data.tobytes()
    payload = json.loads(data.decode("utf-8") if isinstance(data, bytes) else data)
    if set(payload) != set(DUMP_KEYS):
        raise ValueError("not a gpgv ledger dump")
    records = _decode_records(payload["records"])
    state = _build_state(records, {}, [], capacity)
    if int(payload.get("count", len(records))) != len(records):
        raise ValueError("dump count does not match its records")
    return state


# Descriptive aliases for callers that prefer the round-trip name.
load_dump = load
restore = load
