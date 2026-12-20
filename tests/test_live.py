"""Tests for live detection: judging one window (ml/detectors.py), model files (ml/train.py), the
controller's verdicts (controller/detection.py, controller/store.py) and their check (ml/live_check.py)."""
import gzip
import json
import logging
import sqlite3
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from controller import features
from controller.detection import LiveDetector
from controller.store import DETECTION_COLUMNS, Store
from ml.detectors import model_inputs, window_inputs
from ml.live_check import false_alarm_spans, replay, with_verdicts
from ml.train import load_model, note, save_model, train

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def model(obvious, tmp_path_factory):
    """online + anomaly trained on the obvious windows and saved: (path, detector)."""
    detector = train(obvious[0], seed=1)
    path = tmp_path_factory.mktemp("models") / "obvious.pkl"
    save_model(detector, path, note(obvious[0].assign(run="r1", seed=1), "obvious", 1))
    return path, detector


@pytest.fixture(scope="module")
def calm_and_flood(model, obvious):
    """A test window the model leaves alone and one it flags, as feature rows of switch 1."""
    _, detector = model
    test = obvious[1]
    flags = [detector.flag_one(x)[0] for x in model_inputs(test).to_dict("records")]
    calm = next(i for i in range(200) if not flags[i])
    flood = next(i for i in range(200, 300) if flags[i])
    return ({**test.iloc[calm].to_dict(), "dpid": 1}, {**test.iloc[flood].to_dict(), "dpid": 1})


def test_one_window_is_judged_as_predict_judges_it_without_labels(model, obvious):
    _, detector = model
    test = obvious[1]
    one_by_one = [detector.flag_one(x) for x in model_inputs(test).to_dict("records")]
    flags = detector.predict(test)  # it got label_share=0 from train(), so it learns nothing here
    assert [flag for flag, _, _ in one_by_one] == flags.tolist()
    assert [score for _, _, score in one_by_one] == detector.scores
    assert flags[200:300].mean() > 0.9 and flags[:200].mean() < 0.1


def test_the_forest_or_the_anomaly_score_can_flag_a_window_alone(model, obvious):
    detector, _ = load_model(model[0])  # a copy whose cutoff can be changed
    windows = model_inputs(obvious[1]).to_dict("records")
    forest_says = [detector.flag_one(x)[1] >= 0.5 for x in windows]
    detector.cutoff = 2.0  # no score is above it: only the forest flags
    assert [detector.flag_one(x)[0] for x in windows] == forest_says
    detector.cutoff = -1.0  # every score is above it: every window is flagged
    assert all(detector.flag_one(x)[0] for x in windows) and not all(forest_says)


def test_one_window_s_inputs_are_its_row_of_model_inputs(obvious):
    test = obvious[1]
    assert window_inputs(test.iloc[250].to_dict()) == model_inputs(test).to_dict("records")[250]


def test_a_saved_model_comes_back_the_same(model, calm_and_flood, obvious):
    path, detector = model
    again, about = load_model(path)
    assert about["dataset"] == "obvious" and about["windows"] == 400 and about["runs"] == 1
    assert about["quietest_pkts_per_s"] == obvious[0]["pkts_per_s"].min()
    assert again.cutoff == detector.cutoff
    for row in calm_and_flood:
        assert again.flag_one(window_inputs(row)) == detector.flag_one(window_inputs(row))


def test_the_controller_skips_windows_quieter_than_any_it_learned_from(model, calm_and_flood, caplog):
    calm, flood = calm_and_flood
    live = LiveDetector(model[0], switch=1)
    assert 0 < live.quietest <= calm["pkts_per_s"]
    idle = {**calm, "pkts_per_s": 0.0}  # a network with no clients running yet, or any more
    with caplog.at_level(logging.WARNING, logger="Detection"):
        verdicts = [live.judge({**row, "time": 100.0 + 2 * i}) for i, row in enumerate([flood, flood, idle, flood])]
    assert verdicts[1]["alarm"] and verdicts[2] is None
    assert verdicts[3]["flag"] and not verdicts[3]["alarm"]  # the quiet window ended the alarm and broke the pair
    assert [r.getMessage() for r in caplog.records][1] == "alarm at s1 over after 2 s: too little traffic to judge"


def test_the_controller_starts_afresh_when_its_switch_comes_and_goes(model, calm_and_flood, caplog):
    _, flood = calm_and_flood
    live = LiveDetector(model[0], switch=1)
    with caplog.at_level(logging.WARNING, logger="Detection"):
        assert live.judge({**flood, "time": 10.0})["flag"] and live.judge({**flood, "time": 12.0})["alarm"]
        live.start_afresh("s1 disconnected", 15.0)
        live.start_afresh("s1 connected", 40.0)  # no alarm going on: nothing to say
        verdict = live.judge({**flood, "time": 44.0})
    assert verdict["flag"] and not verdict["alarm"]  # the last run's window doesn't count as the one before
    messages = [r.getMessage() for r in caplog.records]
    assert messages[1:] == ["alarm at s1 over after 3 s: s1 disconnected"]


def test_the_network_is_calm_after_a_window_judged_and_not_flagged(model, calm_and_flood):
    calm, flood = calm_and_flood
    live = LiveDetector(model[0], switch=1)
    states = [live.calm]
    for i, row in enumerate([calm, flood, calm, {**calm, "pkts_per_s": 0.0}, calm, {**flood, "dpid": 2}]):
        live.judge({**row, "time": 100.0 + 2 * i})
        states.append(live.calm)
    live.start_afresh("s1 disconnected", 113.0)
    # none judged yet, calm, flagged, calm, too quiet to judge, calm, s2's window (not s1's), s1 gone
    assert states + [live.calm] == [False, True, False, True, False, True, True, False]


def test_a_model_saved_without_its_quietest_window_judges_every_window(model, calm_and_flood, tmp_path):
    detector, about = load_model(model[0])
    path = tmp_path / "older.pkl"
    save_model(detector, path, {k: v for k, v in about.items() if k != "quietest_pkts_per_s"})
    live = LiveDetector(path, switch=1)
    assert live.quietest == 0.0 and live.judge({**calm_and_flood[0], "pkts_per_s": 1.0, "time": 1.0}) is not None


def test_the_controller_alarms_on_the_second_flagged_window_in_a_row(model, calm_and_flood, caplog):
    calm, flood = calm_and_flood
    live = LiveDetector(model[0], switch=1)
    windows = [calm, flood, flood, flood, calm, flood, calm]
    with caplog.at_level(logging.WARNING, logger="Detection"):
        verdicts = [live.judge({**row, "time": 100.0 + 2 * i}) for i, row in enumerate(windows)]
    assert [v["flag"] for v in verdicts] == [False, True, True, True, False, True, False]
    assert [v["alarm"] for v in verdicts] == [False, False, True, True, False, False, False]
    assert list(verdicts[0]) == DETECTION_COLUMNS and verdicts[2]["time"] == 104.0
    messages = [r.getMessage() for r in caplog.records]
    assert len(messages) == 2 and messages[0].startswith("ALARM at s1:")
    assert messages[1] == "alarm at s1 over after 4 s"


def test_the_controller_judges_only_its_switch(model, calm_and_flood):
    _, flood = calm_and_flood
    live = LiveDetector(model[0], switch=1)
    assert live.judge({**flood, "dpid": 2, "time": 10.0}) is None
    verdict = live.judge({**flood, "time": 12.0})
    assert verdict["flag"] and not verdict["alarm"]  # s2's window doesn't count as s1's previous one


def test_the_controller_judges_rows_computed_from_recorded_polls(model):
    path = FIXTURES / "syn_flood.json.gz"
    if not path.exists():
        pytest.skip("no recorded fixtures: make them with tests/make_fixtures.py")
    with gzip.open(path, "rt") as f:
        fixture = json.load(f)
    prev, curr = fixture["prev"], fixture["curr"]
    row = {**features.compute(prev, curr), "time": curr["time"], "dpid": curr["dpid"],
           "interval": curr["time"] - prev["time"]}
    verdict = LiveDetector(model[0], switch=curr["dpid"]).judge(row)
    assert isinstance(verdict["flag"], bool) and 0 <= verdict["score"] <= 1 and 0 <= verdict["forest_proba"] <= 1


def test_the_store_keeps_verdicts(tmp_path):
    store = Store(tmp_path / "telemetry.sqlite")
    store.add_detection({"time": 1.5, "dpid": 1, "flag": True, "forest_proba": 0.75, "score": 0.9, "alarm": False})
    assert store.db.execute("SELECT * FROM detections").fetchall() == [(1.5, 1.0, 1.0, 0.75, 0.9, 0.0)]


def test_the_check_matches_each_verdict_to_its_window(tmp_path):
    store = Store(tmp_path / "telemetry.sqlite")
    for time, dpid, flag in ((10.0, 1, False), (12.0, 1, True), (12.0, 2, True), (14.0, 1, True), (99.0, 1, True)):
        store.add_detection({"time": time, "dpid": dpid, "flag": flag, "forest_proba": 0.1, "score": time / 100,
                             "alarm": flag and time == 14.0})
    rows = pd.DataFrame({"time": [10.0, 12.0, 14.0, 16.0], "dpid": [1, 1, 1, 1], "t": [2.0, 4.0, 6.0, 8.0]})
    windows = with_verdicts(store.db, rows)
    assert windows["time"].tolist() == [10.0, 12.0, 14.0]  # 16 s got no verdict; 99 s is after the run
    assert windows["flag"].tolist() == [False, True, True] and windows["alarm"].tolist() == [False, False, True]
    assert windows["dpid"].dtype == "int64" and windows["t"].tolist() == [2.0, 4.0, 6.0]
    assert with_verdicts(sqlite3.connect(":memory:"), rows).empty  # a database from before: no verdicts


def test_the_replay_judges_as_the_detector_does(model, obvious):
    _, detector = model
    test = obvious[1]
    again = replay(detector, test)
    assert again["flag"].tolist() == detector.predict(test).tolist()
    assert again["score"].tolist() == detector.scores and again.index.equals(test.index)


def test_false_alarms_join_into_spans():
    windows = pd.DataFrame({"t": [2.0, 4.0, 6.0, 8.0, 10.0, 12.0], "interval": 2.0,
                            "kind": ["calm", "crowd", "crowd", "attack", "calm", "calm"]})
    alarm = np.array([True, True, False, True, True, False])
    spans = false_alarm_spans(windows, alarm)
    assert [(s["start"], s["end"], s["kinds"]) for s in spans] == [(0.0, 4.0, {"calm", "crowd"}),
                                                                   (8.0, 10.0, {"calm"})]
