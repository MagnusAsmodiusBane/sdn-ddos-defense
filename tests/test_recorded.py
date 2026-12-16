"""Tests on switch replies recorded during a smoke run, in tests/fixtures (see make_fixtures.py).

Each fixture holds two consecutive polls of the core switch s1 from one stretch
of the run, and the feature row the controller stored for them while it ran.
If you change how a feature is computed on purpose, record a new smoke run and
make the fixtures again.
"""
import gzip
import json
from pathlib import Path

import pytest

from controller import features

FIXTURES = Path(__file__).parent / "fixtures"
KINDS = sorted(path.name.removesuffix(".json.gz") for path in FIXTURES.glob("*.json.gz"))


def load(kind):
    path = FIXTURES / f"{kind}.json.gz"
    if not path.exists():
        pytest.skip(f"no fixture {path.name}: make the fixtures with tests/make_fixtures.py")
    with gzip.open(path, "rt") as f:
        return json.load(f)


def computed(kind):
    fixture = load(kind)
    return features.compute(fixture["prev"], fixture["curr"])


@pytest.mark.parametrize("kind", KINDS)
def test_recomputing_from_the_recording_gives_the_stored_row(kind):
    """What the controller computed live can be computed again offline from the recording."""
    fixture = load(kind)
    row, stored = features.compute(fixture["prev"], fixture["curr"]), fixture["stored"]
    assert stored["interval"] == pytest.approx(fixture["curr"]["time"] - fixture["prev"]["time"])
    for column in features.COLUMNS:
        assert row[column] == pytest.approx(stored[column]), column


def test_normal_traffic():
    row = computed("normal")
    assert row["two_way_share"] > 0.8       # requests get answers
    assert row["packet_ins_per_s"] < 50     # the rules are already in place
    assert row["new_src_entropy"] < 3


def test_syn_flood():
    """One fake source sends SYNs that are never answered: one busy rule with no replies."""
    row = computed("syn_flood")
    assert row["top_src_share"] > 0.5
    assert row["two_way_share"] < 0.5
    assert row["tcp_share"] > 0.9


def test_udp_flood():
    row, normal = computed("udp_flood"), computed("normal")
    assert row["udp_share"] > 0.85
    assert row["pkts_per_s"] > 5 * normal["pkts_per_s"]


def test_spoofed_icmp_flood():
    """Each packet has a new fake source, so each costs a new rule and a packet-in."""
    row, normal = computed("icmp_flood"), computed("normal")
    assert row["new_src_entropy"] > 8       # hundreds of new rules, each from another source
    assert row["new_dst_entropy"] < 1       # all aimed at one victim
    assert row["packet_ins_per_s"] > normal["packet_ins_per_s"] + 100
    assert row["median_pkts_per_flow"] <= 1  # most rules match nothing: each fake source's one
                                             # packet went to the controller instead


def test_flash_crowd_does_not_look_like_an_attack():
    """More requests from real clients: they reuse their rules and get replies."""
    row = computed("flash_crowd")
    assert row["two_way_share"] > 0.8
    assert row["new_src_entropy"] < 3
    assert row["packet_ins_per_s"] < 50
