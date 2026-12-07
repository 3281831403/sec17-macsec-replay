"""Public smoke tests for MACsec receive processing."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from macsecguard import (
    AN_MAX,
    ICV_LEN,
    MAX_PN,
    SCI_LEN,
    STAGES,
    SUITES,
    WINDOW,
    install_rx,
    integrity_value,
    lookup_rx,
    new_secy,
    open_frame,
    parameters,
    replay_check,
)

KEY = b"k" * 16
SCI_MAC = bytes.fromhex("020000000001")
SCI_ONE = SCI_MAC + b"\x00\x01"
SCI_TWO = SCI_MAC + b"\x00\x02"


def spec_icv(key, sci, an, pn, payload):
    return hmac.new(bytes(key), bytes(sci) + bytes([an]) + pn.to_bytes(4, "big") + bytes(payload), hashlib.sha256).digest()[:ICV_LEN]


def frame(sci=SCI_ONE, an=1, pn=1, payload=b"payload", suite="gcm-aes-128", icv=None):
    return {
        "sci": sci,
        "an": an,
        "pn": pn,
        "suite": suite,
        "payload": payload,
        "icv": spec_icv(KEY, sci, an, pn, payload) if icv is None else icv,
    }


def secy():
    channels = new_secy()
    install_rx(channels, SCI_ONE, 1, KEY, "gcm-aes-128")
    return channels


def test_parameters_and_integrity() -> None:
    assert parameters()["stages"] == list(STAGES)
    assert parameters()["suites"] == list(SUITES) == ["gcm-aes-128", "gcm-aes-256"]
    assert parameters()["icv_len"] == ICV_LEN == 16
    assert parameters()["sci_len"] == SCI_LEN == 8
    assert parameters()["max_pn"] == MAX_PN == 0xFFFFFFFF
    assert parameters()["window"] == WINDOW == 32
    assert parameters()["an_max"] == AN_MAX == 3
    value = integrity_value(KEY, SCI_ONE, 1, 7, b"payload")
    assert value == spec_icv(KEY, SCI_ONE, 1, 7, b"payload") == frame(pn=7)["icv"]
    assert value != integrity_value(KEY, SCI_ONE, 2, 7, b"payload")
    assert value != integrity_value(KEY, SCI_TWO, 1, 7, b"payload")
    assert value != integrity_value(KEY, SCI_ONE, 1, 8, b"payload")
    assert value != integrity_value(KEY, SCI_ONE, 1, 7, b"payloae")
    assert len(value) == ICV_LEN


def test_channel_selection() -> None:
    channels = new_secy()
    one = install_rx(channels, SCI_ONE, 1, KEY, "gcm-aes-128")
    two = install_rx(channels, SCI_TWO, 1, KEY, "gcm-aes-128")
    other_an = install_rx(channels, SCI_ONE, 2, KEY, "gcm-aes-256")
    assert len(channels) == 3
    assert lookup_rx(channels, SCI_ONE, 1) is one
    assert lookup_rx(channels, SCI_TWO, 1) is two
    assert lookup_rx(channels, SCI_ONE, 2) is other_an
    assert lookup_rx(channels, SCI_ONE, 3) is None
    assert lookup_rx(channels, SCI_MAC + b"\x00\x03", 1) is None
    with pytest.raises(ValueError):
        install_rx(channels, SCI_ONE, 1, KEY, "gcm-aes-128")
    with pytest.raises(ValueError):
        install_rx(channels, SCI_ONE, 9, KEY, "gcm-aes-128")
    with pytest.raises(ValueError):
        install_rx(channels, SCI_ONE, 0, b"short", "gcm-aes-128")


def test_icv_and_suite() -> None:
    channels = secy()
    wrong = open_frame(channels, frame(an=1, pn=1, icv=b"\x00" * ICV_LEN))
    assert (wrong["stage"], wrong["reason"]) == ("icv", "bad_icv")
    assert wrong["stages"] == list(STAGES[:3])
    zero_an = open_frame(channels, frame(an=1, pn=2))
    assert zero_an["state"] == "accepted"
    suite = open_frame(channels, frame(an=1, pn=3, suite="gcm-aes-256"))
    assert (suite["stage"], suite["reason"]) == ("lookup", "suite")
    unknown = open_frame(channels, dict(frame(an=1, pn=3), sci=SCI_TWO))
    assert (unknown["stage"], unknown["reason"]) == ("lookup", "no_channel")


def test_replay_window() -> None:
    channels = secy()
    association = lookup_rx(channels, SCI_ONE, 1)
    for pn in (1, 40, 41):
        assert open_frame(channels, frame(an=1, pn=pn))["state"] == "accepted"
    assert association["highest"] == 41
    duplicate = open_frame(channels, frame(an=1, pn=41))
    assert (duplicate["stage"], duplicate["reason"]) == ("replay", "duplicate")
    assert replay_check(association, 41) == "duplicate"
    assert replay_check(association, 9) == "outside"
    assert replay_check(association, 10) == "ok"
    assert replay_check(association, 42) == "advance"
    assert open_frame(channels, frame(an=1, pn=9))["reason"] == "outside_window"
    assert association["highest"] == 41


def test_rollback_and_zero_pn() -> None:
    channels = secy()
    association = lookup_rx(channels, SCI_ONE, 1)
    zero = open_frame(channels, frame(an=1, pn=0))
    assert (zero["stage"], zero["reason"]) == ("replay", "bad_pn")
    assert association["highest"] == 0
    bad = open_frame(channels, frame(an=1, pn=5, icv=b"\x01" * ICV_LEN))
    assert bad["reason"] == "bad_icv"
    assert association["highest"] == 0 and association["seen"] == []
    assert open_frame(channels, frame(an=1, pn=5))["state"] == "accepted"
    assert association["highest"] == 5
    with pytest.raises(ValueError):
        install_rx(channels, SCI_ONE, 1, KEY, "gcm-aes-256")