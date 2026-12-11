"""Reading one raw detached signature verification export line by line.

A line that fails any check is refused with one reason code and never
reaches the ledger; the remaining fields are copied as they arrived and
the risk weight is summed from the attribute rules.
"""

from __future__ import annotations

import re

from . import Meter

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

def _refuse(parts):
    if len(parts) != 11:
        return "shape"
    elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
        return "id"
    elif not ARTIFACT_RE.match(parts[1]):
        return "artifact"
    elif not SIGNER_RE.match(parts[2]):
        return "signer"
    elif not KEYID_RE.match(parts[3]):
        return "keyid"
    elif parts[4] not in ALGOS:
        return "algo"
    elif not parts[5].isdigit() or not 256 <= int(parts[5]) <= 8192:
        return "bits"
    elif not parts[6].isdigit() or not parts[7].isdigit() or int(parts[7]) < int(parts[6]):
        return "dates"
    elif parts[9] not in STATUSES:
        return "status"
    elif parts[10] not in ('yes', 'no'):
        return "digest"
    return ""


def _band(weight):
    critical, high, medium = CUTS
    if weight >= critical:
        return "critical"
    if weight >= high:
        return "high"
    if weight >= medium:
        return "medium"
    return "low"

SCORING = (
    (45, lambda rec: rec["status"] in ("BADSIG", "ERRSIG", "EXPKEYSIG")),
    (25, lambda rec: rec["trust"] in ("unknown", "never")),
    (20, lambda rec: rec["algo"] == "DSA" or (rec["algo"] == "RSA" and int(rec["bits"]) < 2048)),
    (10, lambda rec: _short_lived(rec)),
)


def _score(rec):
    total = 0
    for points, hit in SCORING:
        if hit(rec):
            total += points
    return total


def _shape(parts):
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
    return rec


def read(lines, meter=None):
    """Parse one export into records plus a refusal tally."""
    meter = Meter() if meter is None else meter
    records = []
    refused = {}
    for raw in lines:
        meter.spend(len(raw))
        parts = raw.split(SEP)
        why = _refuse(parts)
        if why:
            refused[why] = refused.get(why, 0) + 1
            continue
        rec = _shape(parts)
        rec["weight"] = _score(rec)
        rec["band"] = _band(rec["weight"])
        records.append(rec)
        meter.spend(5)
    return records, refused
