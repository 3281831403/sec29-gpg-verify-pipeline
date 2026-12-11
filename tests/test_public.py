"""Public checks for the detached signature verification ledger.

The export is generated from a fixed seed, so a red case is reproducible.  These
checks pin the contract the counted targets rest on: what a batch reports about
itself, what a bucket holds, how two questions about the same object stay
distinct, that the floor is inclusive, and that the published counters match the
rows actually handed back.
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gpgv import BAND_AT, BANDS, GROUPS, Meter, index, pipeline  # noqa: E402

PACKAGE = "gpgv"
GROUP = "signer"
FACET = "algo"
GROUPS_KEY = "signers"
FACETS_KEY = "algos"
TOP_KEY = "top_algo"
SEED = 5
COUNT = 60
BAD = 22
CAPACITY = 3
EXPECTED_KEYS = {
    "records",
    "signers",
    "refused",
    "asks",
    "rows",
    "bands",
    "algos",
    "top_algo",
    "cache",
}


SEP = "|"
FIELDS = ("id", "artifact", "signer", "keyid", "algo", "bits", "created", "expires", "trust", "status", "digest_ok")
REASONS = ("shape", "id", "artifact", "signer", "keyid", "algo", "bits", "dates", "trust", "status", "digest")
FACET_VALUES = ("RSA", "EdDSA", "ECDSA", "DSA")

SEP = "|"
CUTS = (62, 38, 18)
ALGOS = ("RSA", "EdDSA", "ECDSA", "DSA")
TRUSTS = ("ultimate", "full", "marginal", "unknown", "never")
STATUSES = ("GOODSIG", "BADSIG", "ERRSIG", "EXPKEYSIG")
SIGNER_RE = re.compile(r"^[a-z][a-z0-9-]{2,20}$")
ARTIFACT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{4,60}$")
KEYID_RE = re.compile(r"^[0-9A-F]{16}$")

def _short_lived(rec):
    """Keys that expire inside a quarter do not survive a release window."""
    return int(rec["expires"]) - int(rec["created"]) < 90 * 86400

ALGO_VALUES = ("RSA", "EdDSA", "ECDSA", "DSA")
TRUST_VALUES = ("ultimate", "full", "marginal", "unknown", "never")
STATUS_VALUES = ("GOODSIG", "BADSIG", "ERRSIG", "EXPKEYSIG", "GOODSIG")
COMPONENTS = ("openssl", "libxml2", "zlib", "curl", "busybox", "openssh")

def sample(rng, pos):
    algo = rng.choice(ALGO_VALUES)
    if algo == "RSA":
        bits = rng.choice(("1024", "2048", "3072", "4096"))
    elif algo == "DSA":
        bits = "1024"
    else:
        bits = rng.choice(("256", "384"))
    created = 1700000000 + rng.randrange(0, 400) * 86400
    expires = created + rng.choice((30, 60, 90, 120, 365, 730)) * 86400
    return {
        "artifact": "pkg-%s-%d.%d.%d.tar.gz" % (
            rng.choice(COMPONENTS), rng.randrange(1, 9),
            rng.randrange(0, 9), rng.randrange(0, 9)),
        "signer": GROUPS[pos % len(GROUPS)],
        "keyid": "".join(rng.choice("0123456789ABCDEF") for _ in range(16)),
        "algo": algo,
        "bits": bits,
        "created": str(created),
        "expires": str(expires),
        "trust": rng.choice(TRUST_VALUES),
        "status": rng.choice(STATUS_VALUES),
        "digest_ok": rng.choice(("yes", "no")),
    }

def mangle(reason, fields):
    if reason == "shape":
        fields = dict(fields)
        del fields["trust"]
        return fields
    if reason == "id":
        return dict(fields, id="0")
    if reason == "artifact":
        return dict(fields, artifact="BAD Artifact")
    if reason == "signer":
        return dict(fields, signer="Rel Stable")
    if reason == "keyid":
        return dict(fields, keyid="ABCD")
    if reason == "algo":
        return dict(fields, algo="GOST")
    if reason == "bits":
        return dict(fields, bits="16384")
    if reason == "dates":
        return dict(fields, expires=str(int(fields["created"]) - 86400))
    if reason == "trust":
        return dict(fields, trust="sometimes")
    if reason == "status":
        return dict(fields, status="MAYBE")
    if reason == "digest":
        return dict(fields, digest_ok="maybe")
    raise KeyError(reason)


def render(fields):
    return SEP.join(str(fields[name]) for name in FIELDS if name in fields)


def make_lines(seed, count, bad_count):
    rng = random.Random(seed)
    lines = []
    good = count - bad_count
    for pos in range(good):
        fields = sample(rng, pos)
        fields["id"] = str(pos + 1)
        lines.append(render(fields))
    for pos in range(bad_count):
        fields = sample(rng, good + pos)
        fields["id"] = str(good + pos + 1)
        reason = REASONS[pos % len(REASONS)]
        lines.append(render(mangle(reason, fields)))
    return lines


def spec_for(name, band, facet, floor, limit):
    return {GROUP: name, "band": band, "facet": facet,
            "floor": floor, "limit": limit}


def specs_for(seed, count):
    rng = random.Random(seed)
    out = []
    for pos in range(count):
        out.append(spec_for(
            GROUPS[pos % len(GROUPS)],
            rng.choice(BANDS + ("*",)),
            rng.choice(FACET_VALUES + ("*",)),
            rng.choice((0, 1, 2, 3, 5)),
            rng.choice((1, 2, 4, 7)),
        ))
    return out


CUTS = (62, 38, 18)

def ref_band(weight):
    if weight >= CUTS[0]:
        return "critical"
    if weight >= CUTS[1]:
        return "high"
    if weight >= CUTS[2]:
        return "medium"
    return "low"


def ref_score(rec):
    total = 0
    if rec["status"] in ("BADSIG", "ERRSIG", "EXPKEYSIG"):
        total += 45
    if rec["trust"] in ("unknown", "never"):
        total += 25
    if rec["algo"] == "DSA" or (rec["algo"] == "RSA" and int(rec["bits"]) < 2048):
        total += 20
    if rec["digest_ok"] != "yes":
        total += 12
    if _short_lived(rec):
        total += 10
    return total


def ref_parse(lines):
    records = []
    refused = {}
    for raw in lines:
        parts = raw.split(SEP)
        reason = ""
        if len(parts) != 11:
            reason = "shape"
        elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
            reason = "id"
        elif not ARTIFACT_RE.match(parts[1]):
            reason = "artifact"
        elif not SIGNER_RE.match(parts[2]):
            reason = "signer"
        elif not KEYID_RE.match(parts[3]):
            reason = "keyid"
        elif parts[4] not in ALGOS:
            reason = "algo"
        elif not parts[5].isdigit() or not 256 <= int(parts[5]) <= 8192:
            reason = "bits"
        elif not parts[6].isdigit() or not parts[7].isdigit() or int(parts[7]) < int(parts[6]):
            reason = "dates"
        elif parts[8] not in TRUSTS:
            reason = "trust"
        elif parts[9] not in STATUSES:
            reason = "status"
        elif parts[10] not in ('yes', 'no'):
            reason = "digest"
        if reason:
            refused[reason] = refused.get(reason, 0) + 1
            continue
        rec = {"id": int(parts[0])}
        rec["artifact"] = parts[1]
        rec["signer"] = parts[2]
        rec["keyid"] = parts[3]
        rec["algo"] = parts[4]
        rec["bits"] = parts[5]
        rec["created"] = parts[6]
        rec["expires"] = parts[7]
        rec["trust"] = parts[8]
        rec["status"] = parts[9]
        rec["digest_ok"] = parts[10]
        rec["weight"] = ref_score(rec)
        rec["band"] = ref_band(rec["weight"])
        records.append(rec)
    return records, refused


def ref_bands(records):
    counts = {name: 0 for name in BANDS}
    for rec in records:
        counts[rec["band"]] += 1
    return counts


def ref_facets(records):
    counts = {}
    for rec in records:
        counts[rec[FACET]] = counts.get(rec[FACET], 0) + 1
    return counts


def ref_top(records):
    counts = ref_facets(records)
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def row_key(row):
    return (BAND_AT[row['band']], row['signer'], -row['worst'])


def ref_rows(records, spec):
    names = GROUPS if spec[GROUP] == "*" else (spec[GROUP],)
    cells = {}
    for name in names:
        for rec in records:
            if rec[GROUP] != name:
                continue
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec[FACET] != spec["facet"]:
                continue
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {GROUP: name, "band": rec["band"],
                                              "hits": 1, "worst": rec["weight"]}
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    rows = list(cells.values())
    rows.sort(key=row_key)
    return rows[: spec["limit"]]



def rows_of(state, spec):
    answer = pipeline.ask(state, spec)
    assert answer.get("ok") is True, answer
    return answer["rows"]


def test_batch_publishes_its_counters():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    summary = pipeline.summary(state)
    assert set(summary) == EXPECTED_KEYS
    assert summary["records"] == COUNT - BAD
    assert summary["refused"] == BAD
    assert sum(summary[FACETS_KEY].values()) == summary["records"]


def test_bucket_holds_every_id_of_its_object():
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    table = index.build(records, Meter())
    for name in GROUPS[:4]:
        wanted = sorted(rec["id"] for rec in records if rec[GROUP] == name)
        assert sorted(table["buckets"].get(name, [])) == wanted


def test_two_bands_of_one_object_are_not_merged():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), 2)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    name = GROUPS[4]
    first = spec_for(name, BANDS[0], "*", 0, 8)
    second = spec_for(name, BANDS[1], "*", 0, 8)
    assert rows_of(state, first) == ref_rows(records, first)
    assert rows_of(state, second) == ref_rows(records, second)
    assert rows_of(state, first) == ref_rows(records, first)


def test_floor_includes_records_on_the_boundary():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    for name in GROUPS[:2]:
        floor = min(rec["weight"] for rec in records if rec[GROUP] == name)
        spec = spec_for(name, "*", "*", floor, 40)
        rows = rows_of(state, spec)
        assert rows == ref_rows(records, spec)
        assert sum(row["hits"] for row in rows) == sum(
            1 for rec in records if rec[GROUP] == name)


def test_published_rows_match_the_answers():
    state = pipeline.open_batch(make_lines(SEED, COUNT, BAD), CAPACITY)
    records, _refused = ref_parse(make_lines(SEED, COUNT, BAD))
    total = 0
    specs = specs_for(SEED, 4)
    for spec in specs:
        rows = rows_of(state, spec)
        assert rows == ref_rows(records, spec)
        total += len(rows)
    summary = pipeline.summary(state)
    assert summary["asks"] == 4
    assert summary["rows"] == total
    assert json.loads(pipeline.dump(state))["count"] == summary["records"]

