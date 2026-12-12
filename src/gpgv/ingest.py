"""Reading one raw detached signature verification export line by line.

A line that fails any check is refused with one reason code and never
reaches the ledger; the remaining fields are copied as they arrived and
the risk weight is summed from the attribute rules.

The validation order and the scoring rules are the frozen reference
contract used by ``tools/bench.py`` and the public checks: every one of
the eleven columns is screened (including the trust level next to the
signature status), and every risk rule -- digest mismatch and the short
key window included -- contributes its points.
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

# Risk points, in the same order as the independent reference scorer.
STATUS_POINTS = 45
TRUST_POINTS = 25
LEGACY_CRYPTO_POINTS = 20
DIGEST_POINTS = 12
SHORT_LIVED_POINTS = 10
QUARTER_SECONDS = 90 * 86400


def _short_lived(rec):
    """Keys that expire inside a quarter do not survive a release window."""
    return int(rec["expires"]) - int(rec["created"]) < QUARTER_SECONDS


def _refuse(parts):
    """Return the first reason a raw column tuple breaks, or ``""``."""
    if len(parts) != 11:
        return "shape"
    if not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
        return "id"
    if not ARTIFACT_RE.match(parts[1]):
        return "artifact"
    if not SIGNER_RE.match(parts[2]):
        return "signer"
    if not KEYID_RE.match(parts[3]):
        return "keyid"
    if parts[4] not in ALGOS:
        return "algo"
    if not parts[5].isdigit() or not 256 <= int(parts[5]) <= 8192:
        return "bits"
    if (not parts[6].isdigit() or not parts[7].isdigit()
            or int(parts[7]) < int(parts[6])):
        return "dates"
    # The trust level is booked together with the signature status.
    if parts[8] not in TRUSTS:
        return "trust"
    if parts[9] not in STATUSES:
        return "status"
    if parts[10] not in ("yes", "no"):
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


def score(rec):
    """Sum the risk points a record earns from its attributes."""
    total = 0
    if rec["status"] in ("BADSIG", "ERRSIG", "EXPKEYSIG"):
        total += STATUS_POINTS
    if rec["trust"] in ("unknown", "never"):
        total += TRUST_POINTS
    if rec["algo"] == "DSA" or (rec["algo"] == "RSA" and int(rec["bits"]) < 2048):
        total += LEGACY_CRYPTO_POINTS
    if rec["digest_ok"] != "yes":
        total += DIGEST_POINTS
    if _short_lived(rec):
        total += SHORT_LIVED_POINTS
    return total


# Backwards-compatible private aliases used by earlier stages.
SCORING = (
    (STATUS_POINTS, lambda rec: rec["status"] in ("BADSIG", "ERRSIG", "EXPKEYSIG")),
    (TRUST_POINTS, lambda rec: rec["trust"] in ("unknown", "never")),
    (LEGACY_CRYPTO_POINTS, lambda rec: rec["algo"] == "DSA"
     or (rec["algo"] == "RSA" and int(rec["bits"]) < 2048)),
    (DIGEST_POINTS, lambda rec: rec["digest_ok"] != "yes"),
    (SHORT_LIVED_POINTS, _short_lived),
)


def _score(rec):
    return score(rec)


def _shape(parts):
    return {
        "id": int(parts[0]),
        "artifact": parts[1],
        "signer": parts[2],
        "keyid": parts[3],
        "algo": parts[4],
        "bits": parts[5],
        "created": parts[6],
        "expires": parts[7],
        "trust": parts[8],
        "status": parts[9],
        "digest_ok": parts[10],
    }


def read(lines, meter=None):
    """Parse one export into records plus a refusal tally.

    Each touched line bills one abstract unit; the stages that fold the
    accepted records into the table bill their own work.
    """
    meter = Meter() if meter is None else meter
    records = []
    refused = {}
    for raw in lines:
        meter.spend(1)
        parts = raw.split(SEP)
        why = _refuse(parts)
        if why:
            refused[why] = refused.get(why, 0) + 1
            continue
        rec = _shape(parts)
        rec["weight"] = score(rec)
        rec["band"] = _band(rec["weight"])
        records.append(rec)
    return records, refused
