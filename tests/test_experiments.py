"""Tests for the experiments' shared helpers (ml/report.py) and E2's split into known and new attacks."""
import numpy as np
import pandas as pd

from experiments.e2_drift import is_new, known_and_new, training_windows
from ml.report import cell, printed_to


def test_printed_output_also_goes_to_a_file(tmp_path, capsys):
    path = tmp_path / "results" / "tables.txt"
    with printed_to(path):
        print("recall 0.99")
    assert path.read_text() == "recall 0.99\n"
    assert capsys.readouterr().out == "recall 0.99\n"


def test_a_cell_shows_mean_and_spread_or_a_dash():
    assert cell(pd.Series([0.5, 0.7]), 2) == "0.60 ± 0.14"
    assert cell(pd.Series([0.25]), 1, percent=True) == "25.0"
    assert cell(pd.Series([np.nan, np.nan]), 2) == "-"


def test_new_means_udp_or_the_low_rate_scenario():
    assert is_new("udp", "demo") and is_new("syn+udp", "mixed") and is_new("syn", "stealth")
    assert not is_new("syn", "mixed") and not is_new("icmp", "demo")


def test_training_leaves_out_udp_and_the_low_rate_scenario():
    rows = pd.DataFrame({"run": ["m"] * 10 + ["s"] * 2, "t": [float(t) for t in range(2, 22, 2)] + [2.0, 4.0],
                         "interval": 2.0, "scenario": ["mixed"] * 10 + ["stealth"] * 2})
    stretches = {"m": [(5.0, 9.0, "udp"), (9.0, 13.0, "syn")], "s": [(0.0, 4.0, "syn")]}
    kept = training_windows(rows, stretches)
    # the windows ending at 6, 8 and 10 s overlap the UDP stretch; the SYN-only ones after it stay
    assert kept["t"].tolist() == [2.0, 4.0, 12.0, 14.0, 16.0, 18.0, 20.0]
    assert set(kept["run"]) == {"m"}


def test_known_and_new_attacks_are_scored_apart():
    test = pd.DataFrame({"kind": ["attack"] * 4 + ["calm"], "label": ["syn", "syn", "udp", "udp", "normal"],
                         "scenario": "demo"})
    alarm = np.array([True, True, False, True, False])
    each_attack = [{"new": False, "delay s": 2.0}, {"new": True, "delay s": None}, {"new": True, "delay s": 6.0}]
    scores = known_and_new(alarm, test, each_attack)
    assert scores["recall known"] == 1.0 and scores["recall new"] == 0.5
    assert scores["missed known"] == 0 and scores["delay known"] == 2.0
    assert scores["missed new"] == 1 and scores["attacks new"] == 2 and scores["delay new"] == 6.0
