"""Bench for sec29-gpg-verify-pipeline: every target next to its threshold.

Run from the repo root:  python tools/bench.py
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "src"))

from gpgv import BAND_AT, BANDS, GROUPS, pipeline  # noqa: E402

PACKAGE = "gpgv"
GROUP = "signer"
FACET = "algo"
GROUPS_KEY = "signers"
FACETS_KEY = "algos"
TOP_KEY = "top_algo"
SEED = 7
LARGE_SEED = 17
ASK_SEED = 31
CORPUS = 242
BAD = 22
ASKS = 22
CAPACITY = 3
LARGE_CORPUS = 2420
LARGE_BAD = 220
LARGE_ASKS = 200
BUDGET_INTAKE = 751
BUDGET_ASKS = 267
BUDGET_NARROW = 13
BUDGET_INTAKE_LARGE = 7503
BUDGET_ASKS_LARGE = 25653
CAP_BYTES = 18091
CAP_BYTES_LARGE = 181853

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



def mark(value, limit):
    return "ok" if value <= limit else "over"


def main():
    lines = make_lines(SEED, CORPUS, BAD)
    state = pipeline.open_batch(lines, CAPACITY)
    records, refused = ref_parse(lines)
    intake = state["meter"].units
    specs = specs_for(ASK_SEED, ASKS)
    wrong = 0
    for spec in specs:
        answer = pipeline.ask(state, spec)
        if answer["rows"] != ref_rows(records, spec):
            wrong += 1
    ask_units = state["meter"].units - intake
    narrow = pipeline.open_batch(list(lines), CAPACITY)
    floor = narrow["meter"].units
    pipeline.ask(narrow, spec_for(GROUPS[3], "*", "*", 0, 1))
    narrow_units = narrow["meter"].units - floor
    data = pipeline.dump(state)
    summary = pipeline.summary(state)
    seen = []
    for capacity in (0, 1, 3):
        probe = pipeline.open_batch(list(lines), capacity)
        seen.append([pipeline.ask(probe, spec)["rows"] for spec in specs[:4]])
    expected = [ref_rows(records, spec) for spec in specs[:4]]
    stable = seen[0] == seen[1] == seen[2] == expected
    again = pipeline.open_batch(list(lines), CAPACITY)
    plain = pipeline.dump(again)
    for spec in specs[:6]:
        pipeline.ask(again, spec)
    payload = json.loads(data)
    canonical = set(payload) == {"count", "bands", FACETS_KEY, "records"}
    ordered = (list(payload.get("bands", {})) == sorted(payload.get("bands", {}))
               and list(payload.get(FACETS_KEY, {})) == sorted(payload.get(FACETS_KEY, {})))
    settled = pipeline.dump(again) == plain and canonical and ordered
    large_lines = make_lines(LARGE_SEED, LARGE_CORPUS, LARGE_BAD)
    large = pipeline.open_batch(large_lines, CAPACITY)
    large_intake = large["meter"].units
    for spec in specs_for(ASK_SEED, LARGE_ASKS):
        pipeline.ask(large, spec)
    large_ask_units = large["meter"].units - large_intake
    large_bytes = len(pipeline.dump(large))
    print("sec29-gpg-verify-pipeline bench")
    print("lines=%d bad=%d accepted=%d refused=%d"
          % (len(lines), BAD, len(records), sum(refused.values())))
    print("intake=%d  cap=%d  %s" % (intake, BUDGET_INTAKE, mark(intake, BUDGET_INTAKE)))
    print("asks=%d  cap=%d  %s" % (ask_units, BUDGET_ASKS, mark(ask_units, BUDGET_ASKS)))
    print("narrow=%d  cap=%d  %s"
          % (narrow_units, BUDGET_NARROW, mark(narrow_units, BUDGET_NARROW)))
    print("dump=%d  cap=%d  %s" % (len(data), CAP_BYTES, mark(len(data), CAP_BYTES)))
    print("accuracy=%d/%d questions" % (ASKS - wrong, ASKS))
    print("consistency=%s" % ("ok" if stable else "bad"))
    print("determinism=%s" % ("ok" if settled else "bad"))
    print("summary_keys=%d/%d" % (len(summary), 9))
    print("large_intake=%d  cap=%d  %s"
          % (large_intake, BUDGET_INTAKE_LARGE, mark(large_intake, BUDGET_INTAKE_LARGE)))
    print("large_asks=%d  cap=%d  %s"
          % (large_ask_units, BUDGET_ASKS_LARGE, mark(large_ask_units, BUDGET_ASKS_LARGE)))
    print("large_dump=%d  cap=%d  %s"
          % (large_bytes, CAP_BYTES_LARGE, mark(large_bytes, CAP_BYTES_LARGE)))
    print("dump_keys=%s" % sorted(json.loads(data)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
