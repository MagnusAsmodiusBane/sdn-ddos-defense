"""Tests for ml/scoring.py (how detectors are scored) and a quick check of each detector in ml/detectors.py."""
import numpy as np
import pandas as pd
import pytest

from ml import scoring
from ml.detectors import FEATURES, Online, make_detectors


def windows(ends, run="r", share=0.0, crowd=False):
    """Windows of 2 s ending at the given seconds of a run."""
    return pd.DataFrame({"run": run, "t": [float(t) for t in ends], "interval": 2.0,
                         "attack_share": share, "flash_crowd": crowd})


def test_an_alarm_needs_two_attack_windows_in_a_row_in_one_run():
    rows = pd.concat([windows(range(2, 14, 2), "a"), windows([2, 4], "b")], ignore_index=True)
    flags = [True, True, False, True, True, True, True, True]
    assert scoring.alarms(flags, rows).tolist() == [False, True, False, False, True, True, False, True]


def test_back_to_back_attack_stretches_count_as_one_attack(tmp_path):
    labels = tmp_path / "labels.csv"
    labels.write_text("start_s,end_s,start_time,end_time,label,tag\n"
                      "0,30,0,30,normal,\n30,60,30,60,udp,\n60,90,60,90,syn+udp,\n90,120,90,120,syn,\n"
                      "120,150,120,150,normal,flash_crowd\n150,160,150,160,icmp,flash_crowd\n"
                      "160,170,160,170,normal,\n")
    assert scoring.attack_periods(labels) == [(30.0, 120.0), (150.0, 160.0)]
    assert [a["labels"] for a in scoring.attacks(labels)] == [["udp", "syn+udp", "syn"], ["icmp"]]


def test_windows_that_overlap_a_span():
    rows = pd.concat([windows(range(2, 22, 2), "a"), windows([6], "b")], ignore_index=True)
    found = scoring.overlapping(rows, {"a": [(5.0, 9.0)]})
    assert rows["t"][found].tolist() == [6.0, 8.0, 10.0]  # a's windows 4-6, 6-8 and 8-10 s; b has no span


def test_kinds_of_window():
    rows = pd.concat([windows([10]), windows([21], share=0.5), windows([30], share=1.0),
                      windows([41], share=0.5), windows([44, 52]), windows([60], crowd=True)],
                     ignore_index=True)
    kinds = scoring.window_kinds(rows, {"r": [(20.0, 40.0)]})
    # 44: its window (42-44) starts within 10 s of the attack's end; 52's (50-52) doesn't
    assert kinds.tolist() == ["calm", "straddle", "attack", "straddle", "aftermath", "calm", "crowd"]


def test_detection_delay_runs_from_the_attack_start_to_the_first_alarm():
    rows = pd.concat([windows(range(2, 62, 2), "a"), windows(range(2, 62, 2), "b")], ignore_index=True)
    alarm = ((rows["run"] == "a") & rows["t"].isin([24.0, 26.0])).to_numpy()
    delays = scoring.detection_delays(alarm, rows, {"a": [(20.0, 40.0)], "b": [(20.0, 40.0)]})
    assert delays == [4.0, None]  # b's attack raised no alarm: missed


def test_scores():
    rows = pd.concat([windows([2, 4, 6, 8]), windows([10, 12], share=1.0), windows([14, 16], crowd=True)],
                     ignore_index=True)
    rows["kind"] = scoring.window_kinds(rows, {"r": [(8.0, 12.0)]})
    assert rows["kind"].tolist() == ["calm", "calm", "calm", "calm", "attack", "attack", "aftermath", "aftermath"]
    alarm = np.array([False, False, False, True, True, False, True, False])
    scores = scoring.score(alarm, rows, {"r": [(8.0, 12.0)]})
    assert scores["recall"] == 0.5
    assert scores["precision"] == 0.5      # one hit, one false alarm in a calm window
    assert scores["calm alarms"] == 0.25
    assert scores["aftermath alarms"] == 0.5
    assert scores["delay s"] == 2.0 and scores["missed"] == 0


def test_no_alarms_scores_zero_f1_not_an_error():
    rows = windows([2, 4], share=1.0)
    rows["kind"] = "attack"
    scores = scoring.score(np.array([False, False]), rows, {"r": [(0.0, 4.0)]})
    assert scores["f1"] == 0 and np.isnan(scores["precision"]) and scores["missed"] == 1


def test_attack_by_attack():
    rows = windows(range(2, 42, 2))
    inside = rows["t"].isin([12, 14, 16, 18, 20, 32, 34, 36])  # wholly inside 9-20 s or 30-36 s
    rows["kind"] = np.where(inside, "attack", "calm")              # (8-10 s straddles the first start)
    alarm = rows["t"].isin([14, 16]).to_numpy()
    attacks = [{"start": 9.0, "end": 20.0, "labels": ["syn"]},
               {"start": 30.0, "end": 36.0, "labels": ["udp"], "new": True}]
    scores = scoring.attack_by_attack(alarm, rows, {"r": attacks})
    assert [(s["windows"], s["recall"], s["delay s"]) for s in scores] == [(5, 0.4, 5.0), (3, 0.0, None)]
    assert scores[1]["new"] and scores[0]["labels"] == ["syn"] and scores[0]["run"] == "r"


@pytest.fixture(scope="module")
def obvious():
    """Calm windows, then floods that change packets/s and the entropies a lot, twice over."""
    rng = np.random.default_rng(1)

    def make(n, start_time, attack):
        rows = pd.DataFrame({c: rng.normal(1.0, 0.05, n) for c in FEATURES})
        rows["pkts_per_s"] = rng.normal(5000 if attack else 400, 50, n)
        rows["src_entropy"] = rng.normal(1.9, 0.05, n)
        rows["dst_entropy"] = rng.normal(0.2 if attack else 1.5, 0.05, n)
        rows["busiest_port"] = 1
        rows["time"] = start_time + 2.0 * np.arange(n)
        rows["attack_share"] = 1.0 if attack else 0.0
        rows["flash_crowd"] = False
        return rows

    def part(start):
        return pd.concat([make(200, start, False), make(100, start + 400, True), make(100, start + 600, False)],
                         ignore_index=True)

    return part(0.0), part(10_000.0)


@pytest.mark.parametrize("detector", make_detectors(seed=1), ids=lambda d: d.name)
def test_each_detector_flags_an_obvious_flood(obvious, detector):
    train, test = obvious
    flags = detector.fit(train).predict(test)
    attack = (test["attack_share"] == 1).to_numpy()
    assert flags.dtype == bool and len(flags) == len(test)
    assert flags[attack].mean() > 0.9
    assert flags[~attack].mean() < 0.1


def test_online_keeps_each_window_s_anomaly_score(obvious):
    train, test = obvious
    detector = Online(seed=1)
    detector.fit(train).predict(test)
    scores = np.array(detector.scores)
    attack = (test["attack_share"] == 1).to_numpy()
    assert len(scores) == len(test) and ((scores >= 0) & (scores <= 1)).all()
    assert scores[attack].mean() > scores[~attack].mean()
    plain = Online(seed=1, anomaly_score=False)
    plain.fit(train).predict(test)
    assert np.isnan(plain.scores).all()


def test_online_notes_where_its_drift_detectors_fire(obvious):
    train, test = obvious
    flipped = test.assign(attack_share=1.0 - test["attack_share"])  # every label now says the opposite
    detector = Online(seed=1, label_delay=0.0, label_share=1.0, anomaly_score=False)
    detector.fit(train).predict(flipped)
    assert detector.drifts and all(0 < p < len(test) for p in detector.drifts)
    assert detector.drifts == sorted(detector.drifts)


def test_online_without_drift_detection_never_replaces_a_tree(obvious):
    train, test = obvious
    flipped = test.assign(attack_share=1.0 - test["attack_share"])  # the labels that set off drift detection above
    detector = Online(seed=1, label_delay=0.0, label_share=1.0, anomaly_score=False, drift_detection=False)
    detector.fit(train).predict(flipped)
    assert detector.name == "online, drift detection off"
    assert not detector.drifts and detector.forest.n_drifts_detected() == 0


def test_online_keeps_the_scores_its_cutoff_comes_from():
    rng = np.random.default_rng(2)
    n = 800
    train = pd.DataFrame({c: rng.normal(1.0, 0.05, n) for c in FEATURES}, index=1000 + np.arange(n))
    train["time"] = 2.0 * np.arange(n)
    train["attack_share"] = np.where((np.arange(n) >= 600) & (np.arange(n) < 620), 1.0, 0.0)
    train.loc[train["attack_share"] == 1, "pkts_per_s"] = 50.0
    train["flash_crowd"] = False
    detector = Online(seed=1).fit(train.sample(frac=1, random_state=0))  # it puts them in time order itself
    scored = detector.normal_scores
    assert len(scored) == (train["attack_share"] == 0).sum() - 500  # every normal window after the first 500
    assert (train.loc[scored.index, "attack_share"] == 0).all()
    assert scored.index.is_monotonic_increasing  # scored in time order
    assert detector.cutoff == np.quantile(scored, 0.99)


def test_the_cutoff_leaves_out_the_10_s_after_attacks():
    rng = np.random.default_rng(3)
    n = 800
    train = pd.DataFrame({c: rng.normal(1.0, 0.05, n) for c in FEATURES})
    train["time"] = 2.0 * np.arange(n)
    train["attack_share"] = np.where((np.arange(n) >= 600) & (np.arange(n) < 620), 1.0, 0.0)
    train["kind"] = np.select([train["attack_share"] == 1, (np.arange(n) >= 620) & (np.arange(n) < 640)],
                              ["attack", "aftermath"], "calm")
    train.loc[train["kind"] != "calm", "pkts_per_s"] = 50.0  # the leftovers still look like the attack
    train["flash_crowd"] = False
    detector = Online(seed=1).fit(train)
    scores = detector.normal_scores
    after = (train.loc[scores.index, "kind"] == "aftermath").to_numpy()
    assert after.any()  # scored and kept, but left out of the cutoff
    assert detector.cutoff == np.quantile(scores[~after], 0.99)
    assert detector.cutoff < np.quantile(scores, 0.99)  # with them, it would be higher


def test_online_learns_nothing_while_testing_without_labels(obvious):
    train, test = obvious
    flipped = test.assign(attack_share=1.0 - test["attack_share"])  # labels that would make it relearn everything
    without = Online(seed=1, label_delay=0.0, label_share=0.0, anomaly_score=False)
    flags = without.fit(train).predict(flipped)
    with_labels = Online(seed=1, label_delay=0.0, label_share=1.0, anomaly_score=False)
    with_labels.fit(train).predict(flipped)
    assert with_labels.drifts and not without.drifts  # no labels: nothing learned, so no drift found
    unflipped = Online(seed=1, label_delay=0.0, label_share=0.0, anomaly_score=False).fit(train).predict(test)
    assert (flags == unflipped).all()  # what the labels would have said made no difference
