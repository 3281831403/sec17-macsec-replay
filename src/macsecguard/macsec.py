"""MACsec style receive channel with a replay window.

A frame names its secure channel by the eight byte SCI and its association by
the two bit AN; the integrity check value covers the SCI, the AN, the packet
number and the payload.  Channels are selected by the full SCI and the full AN,
and each association keeps its own packet number space.

Stages advance in order: parse, lookup, icv, replay, verdict.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid macsec frame"
STAGES = ("parse", "lookup", "icv", "replay", "verdict")
SUITES = ("gcm-aes-128", "gcm-aes-256")
ICV_LEN = 16
SCI_LEN = 8
MAX_PN = 0xFFFFFFFF
WINDOW = 32
AN_MAX = 3


def _fail():
    raise ValueError(ERROR)


def _blob(value, low, high):
    if not isinstance(value, (bytes, bytearray)):
        _fail()
    data = bytes(value)
    if not low <= len(data) <= high:
        _fail()
    return data


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def parameters():
    """Stage order, suites, window and field widths."""
    return {
        "stages": list(STAGES),
        "suites": list(SUITES),
        "icv_len": ICV_LEN,
        "sci_len": SCI_LEN,
        "max_pn": MAX_PN,
        "window": WINDOW,
        "an_max": AN_MAX,
    }


def integrity_value(key, sci, an, pn, payload):
    """ICV over the channel, the association, the packet number and the payload."""
    return hmac.new(
        bytes(key),
        bytes(sci) + bytes([int(an)]) + int(pn).to_bytes(4, "big") + bytes(payload),
        hashlib.sha256,
    ).digest()[:ICV_LEN]


def install_rx(channels, sci, an, key, suite):
    """Install one receive association; the pair SCI and AN is unique."""
    if not isinstance(channels, list):
        _fail()
    channel = _blob(sci, SCI_LEN, SCI_LEN)
    number = _int(an, 0, AN_MAX)
    secret = _blob(key, 16, 32)
    if suite not in SUITES:
        _fail()
    for entry in channels:
        if entry["sci"] == channel and entry["an"] == number:
            _fail()
    association = {
        "sci": channel,
        "an": number,
        "key": secret,
        "suite": suite,
        "highest": 0,
        "seen": [],
    }
    channels.append(association)
    return association


def lookup_rx(channels, sci, an):
    """One association for one SCI and one AN."""
    for entry in channels:
        if entry["sci"] == sci and entry["an"] == an:
            return entry
    return None


def replay_check(association, pn):
    """Classify a packet number against the receiver window."""
    if pn < 1 or pn > MAX_PN:
        return "bad_pn"
    if pn > association["highest"]:
        return "advance"
    if pn < association["highest"] - WINDOW + 1:
        return "outside"
    if pn in association["seen"]:
        return "duplicate"
    return "ok"


def _accept(association, pn, verdict):
    if verdict == "advance":
        association["highest"] = pn
        association["seen"] = [item for item in association["seen"] if item > pn - WINDOW]
    association["seen"].append(pn)
    return association


def new_secy():
    """Receive associations installed so far."""
    return []


def open_frame(channels, frame):
    """Five ordered stages; the replay state moves only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "stages": ["parse"],
        "reason": "bad_frame",
        "sci": None,
        "an": None,
        "pn": None,
    }
    if not isinstance(channels, list):
        _fail()
    try:
        if not isinstance(frame, dict):
            _fail()
        if set(frame) != {"sci", "an", "pn", "suite", "payload", "icv"}:
            _fail()
        sci = _blob(frame["sci"], SCI_LEN, SCI_LEN)
        an = _int(frame["an"], 0, AN_MAX)
        pn = _int(frame["pn"], 0, MAX_PN)
        suite = frame["suite"]
        if suite not in SUITES:
            _fail()
        payload = _blob(frame["payload"], 1, 256)
        icv = _blob(frame["icv"], ICV_LEN, ICV_LEN)
    except (TypeError, ValueError):
        return result

    result["stage"] = "lookup"
    result["stages"] = list(STAGES[:2])
    association = lookup_rx(channels, sci, an)
    if association is None:
        result["reason"] = "no_channel"
        return result
    if suite != association["suite"]:
        result["reason"] = "suite"
        return result

    result["stage"] = "icv"
    result["stages"] = list(STAGES[:3])
    expected = integrity_value(association["key"], sci, an, pn, payload)
    if not hmac.compare_digest(expected, icv):
        result["reason"] = "bad_icv"
        return result

    result["stage"] = "replay"
    result["stages"] = list(STAGES[:4])
    verdict = replay_check(association, pn)
    if verdict == "bad_pn":
        result["reason"] = "bad_pn"
        return result
    if verdict == "outside":
        result["reason"] = "outside_window"
        return result
    if verdict == "duplicate":
        result["reason"] = "duplicate"
        return result

    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    _accept(association, pn, verdict)
    result["state"] = "accepted"
    result["reason"] = ""
    result["sci"] = sci
    result["an"] = an
    result["pn"] = pn
    return result