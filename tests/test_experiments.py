"""Tests for the experiments' shared helpers (ml/report.py), E2's split into known and new attacks,
the helpers of its plot and its cutoff sweep, and E6's label settings, detectors, tables and check."""
import numpy as np
import pandas as pd
import pytest

from experiments.e2_cutoffs import rates, replay, seed_windows
from experiments.e2_drift import is_new, known_and_new, training_windows
from experiments.e2_plot import crowd_spans, score_summary
from experiments.e6_labels import (DELAYS, DRIFT_OFF, E2_SETTING, ONLINE, SETTINGS, SHARES, VARIANTS, by_seed,
                                   check_against_e2, grid, setting_name, setting_rows)
from ml.detectors import Online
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


def test_crowd_spans_join_back_to_back_stretches(tmp_path):
    labels = tmp_path / "labels.csv"
    labels.write_text("start_s,end_s,start_time,end_time,label,tag\n0,150,0,150,normal,\n"
                      "150,170,150,170,normal,flash_crowd\n170,190,170,190,icmp,flash_crowd\n"
                      "190,210,190,210,normal,flash_crowd\n210,300,210,300,normal,\n")
    assert crowd_spans(labels) == [(150.0, 210.0)]


def test_score_summary_compares_kinds_of_window_with_the_cutoff():
    rows = pd.DataFrame({"run": "r", "t": [2.0, 4.0, 6.0, 8.0, 10.0], "label": ["normal", "udp", "udp", "udp", "syn"],
                         "scenario": "demo", "seed": 1})
    scored = pd.DataFrame({"run": "r", "t": [2.0, 4.0, 6.0, 8.0, 10.0], "kind": ["calm"] + ["attack"] * 4,
                           "anomaly score": [0.5, 0.95, 0.97, 0.85, 0.99]})
    table = score_summary(scored, rows, pd.Series({1: 0.9}))
    assert table.loc[1, "cutoff"] == 0.9 and table.loc[1, "calm"] == 0.5
    assert table.loc[1, "new attack"] == 0.95 and table.loc[1, "known attack"] == 0.99
    assert table.loc[1, "new above cutoff"] == pytest.approx(2 / 3)  # 0.95 and 0.97 are above 0.9; 0.85 isn't


def test_replaying_online_plus_anomaly_with_another_cutoff():
    windows = pd.DataFrame({"run": ["a"] * 5 + ["b"] * 2, "t": [2.0, 4.0, 6.0, 8.0, 10.0, 2.0, 4.0],
                            "online flag": [False, False, True, False, False, False, False],
                            "score": [0.5, 0.9, 0.5, 0.95, 0.97, 0.95, 0.5],
                            "group": ["calm", "new attack", "new attack", "new attack", "crowd", "crowd", "calm"]})
    alarm = replay(windows, 0.8)  # flags a: F T T T T, b: T F; an alarm needs two in a row in one run
    assert alarm.tolist() == [False, False, True, True, True, False, False]
    shares = rates(windows, alarm)
    assert shares["new attack"] == 2 / 3 and shares["crowd"] == 0.5 and shares["calm"] == 0.0
    assert np.isnan(shares["aftermath"])
    assert not replay(windows, np.inf).any()  # with no score above the cutoff, only the forest's lone flag


def test_each_test_window_gets_its_group_and_the_online_forest_s_flag():
    verdicts = pd.DataFrame({"run": "r", "t": [2.0, 4.0] * 3, "kind": ["calm", "attack"] * 3,
                             "detector": ["forest"] * 2 + ["online"] * 2 + ["online + anomaly"] * 2,
                             "flag": [True, True, False, True, False, True], "alarm": [False] * 5 + [True],
                             "anomaly score": [np.nan] * 4 + [0.3, 0.9]})
    rows = pd.DataFrame({"run": "r", "t": [2.0, 4.0], "seed": 3, "label": ["normal", "udp"], "scenario": "demo"})
    windows = seed_windows(verdicts, rows)
    assert windows["group"].tolist() == ["calm", "new attack"]
    assert windows["online flag"].tolist() == [False, True]  # the online forest's, not the batch forest's
    assert windows["score"].tolist() == [0.3, 0.9] and windows["e2 alarm"].tolist() == [False, True]
    assert windows["seed"].tolist() == [3, 3]


def test_e6_tries_every_mix_of_share_and_delay_and_no_labels_at_all():
    assert len(SETTINGS) == len(SHARES) * len(DELAYS) + 1
    assert {(share, delay) for share, delay in SETTINGS if share} == {(s, d) for s in SHARES for d in DELAYS}
    assert (0.0, None) in SETTINGS and E2_SETTING in SETTINGS


def test_e6_grid_has_a_row_per_share_and_a_column_per_delay():
    folds = pd.DataFrame([{"detector": "online", "label share": share, "label delay": delay,
                           "recall new": share + delay / 1000} for share, delay in SETTINGS if share]
                         + [{"detector": "online", "label share": 0.0, "label delay": np.nan, "recall new": 0.5},
                            {"detector": "forest", "label share": np.nan, "label delay": np.nan, "recall new": 0.9}])
    table, none = grid(folds, "online", "recall new")
    assert table.index.tolist() == SHARES and table.columns.tolist() == DELAYS
    assert table.loc[0.2, 60] == 0.2 + 60 / 1000 and none == 0.5
    assert setting_rows(folds, "online", 0.05, 10)["recall new"].tolist() == [0.05 + 10 / 1000]
    assert setting_rows(folds, "online", 0.0, None)["recall new"].tolist() == [0.5]


def test_e6_names_each_online_detector_as_it_names_itself():
    assert list(VARIANTS) == [*ONLINE, DRIFT_OFF]
    for name, settings in VARIANTS.items():
        assert Online(**settings).name == name


def test_e6_by_seed_has_a_row_per_setting_and_a_column_per_seed():
    folds = pd.DataFrame([{"detector": name, "held_out_seed": seed, "label share": share,
                           "label delay": np.nan if delay is None else delay,
                           "recall new": seed / 10 + share + (delay or 0) / 1000 + (name == "online + anomaly")}
                          for name in ONLINE for seed in (1, 2) for share, delay in SETTINGS])
    table = by_seed(folds, "online", "recall new")
    assert table.index.tolist() == [setting_name(share, delay) for share, delay in SETTINGS]
    assert table.columns.tolist() == ["seed 1", "seed 2"]
    assert table.loc["100%, 10 s late", "seed 2"] == 0.2 + 1.0 + 0.01
    assert table.loc["5%, 60 s late", "seed 1"] == 0.1 + 0.05 + 0.06
    assert table.loc["none", "seed 1"] == 0.1


def test_e6_checks_both_of_e2_s_online_detectors_against_e2(tmp_path, capsys):
    columns = ("recall new", "recall known", "crowd alarms", "aftermath alarms")
    e2 = pd.DataFrame([{"detector": name, "held_out_seed": seed, **{c: seed / 10 for c in columns}}
                       for name in ("forest", *ONLINE) for seed in (1, 2)])
    e2.to_csv(tmp_path / "e2_folds.csv", index=False)
    share, delay = E2_SETTING
    folds = pd.DataFrame([{"detector": name, "held_out_seed": seed, "label share": share, "label delay": delay,
                           **{c: seed / 10 for c in columns}} for name in VARIANTS for seed in (2, 1)])
    check_against_e2(folds, tmp_path)  # the drift-off detector, which E2 never ran, is left out
    assert "score exactly as in E2" in capsys.readouterr().out
    folds.loc[(folds["detector"] == "online + anomaly") & (folds["held_out_seed"] == 2), "crowd alarms"] += 0.01
    check_against_e2(folds, tmp_path)
    assert "don't score as in e2_folds.csv" in capsys.readouterr().out
