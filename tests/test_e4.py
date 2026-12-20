"""Tests for E4's measurements (experiments/e4_mitigation.py), on a made-up 100 s run."""
import csv
import json
import sqlite3

import numpy as np
import pandas as pd
import pytest

from controller.store import FEATURE_COLUMNS, SESSION_COLUMNS, Store
from experiments import e4_mitigation as e4

T0 = 1000.0
EVENTS = [{"start": 20, "end": 40, "attack": "syn", "from": ["h5"], "rate": 1000, "spoof": "10.0.0.250"},
          {"start": 50, "end": 60, "flash_crowd": {"hosts": ["h2"], "rate": 10}},
          {"start": 70, "end": 80, "attack": "udp", "from": ["h9"], "rate": 2000},
          {"start": 85, "end": 95, "attack": "udp", "from": ["h1", "h9"], "rate": 600}]
STRETCHES = [(0, 20, "normal", ""), (20, 40, "syn", ""), (40, 50, "normal", ""), (50, 60, "normal", "flash_crowd"),
             (60, 70, "normal", ""), (70, 80, "udp", ""), (80, 85, "normal", ""), (85, 95, "udp", ""),
             (95, 100, "normal", "")]
SETTINGS = {"poll": 2.0, "model": "data/models/v1.pkl", "switch": 1, "respond": "block", "rise": 100.0,
            "protect": "10.0.0.100,10.0.0.101", "packet_in_cap": 100.0, "usual_polls": 7}


def write_requests(path, rows, start=T0):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["time", "outcome", "latency_ms"])
        writer.writerows([f"{start + t:.3f}", outcome, f"{ms:.1f}"] for t, outcome, ms in rows)


def make_run(folder, name="demo-seed6-20261220-080000", start=T0):
    run = folder / name
    (run / "normal").mkdir(parents=True)
    (run / "run.json").write_text(json.dumps({"scenario": {"name": "demo", "seed": 6, "duration": 100,
                                                           "events": EVENTS},
                                              "start_time": start, "end_time": start + 100}))
    with open(run / "labels.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["start_s", "end_s", "start_time", "end_time", "label", "tag"])
        writer.writerows([a, b, f"{start + a:.3f}", f"{start + b:.3f}", label, tag] for a, b, label, tag in STRETCHES)
    seconds = [t + 0.5 for t in range(100)]
    # h1: SYN-flood failures at 20-30 s, then slow successes; blocked 86-98 s as one of the 85-95 s attackers,
    # its last two requests in that time got through all the same
    write_requests(run / "normal" / "http_h1.csv",
                   [(t, "timeout" if 20 < t < 30 or 86 < t < 96 else "ok", 1000.0 if 30 < t < 40 else 4.0)
                    for t in seconds], start)
    # h2: fine, except while blocked by mistake at 55-57 s, and once more after the block, for its own reasons
    write_requests(run / "normal" / "http_h2.csv",
                   [(t, "timeout" if 55 < t < 57 or t == 58.5 else "ok", 5.0) for t in seconds], start)
    write_requests(run / "normal" / "udp_h4.csv", [(t, "timeout" if t in (70.0, 72.0) else "ok", 2.0)
                                                    for t in range(0, 100, 2)], start)
    write_requests(run / "flash" / "http_h2_at50.csv", [(50.2 + i / 10, "ok", 6.0) for i in range(100)], start)
    received = [{"sum": {"start": i, "end": i + 1, "bytes": 125_000 if 70 <= i < 80 else 375_000}} for i in range(100)]
    (run / "normal" / "bulk_h8.json").write_text(json.dumps({
        "start": {"timestamp": {"timesecs": int(start)}}, "intervals": [],
        "server_output_json": {"start": {"timestamp": {"timesecs": int(start)}}, "intervals": received}}))
    return run


def fill_database(path, start=T0, settings=SETTINGS, every=2.0):
    store = Store(path)
    store.add_session({"time": start - 100, **settings})
    for at, alarm in ((4.0, 1), (22.4, 1), (24.4, 1), (30.0, 0), (72.4, 1), (87.0, 1)):
        store.add_detection({"time": start + at, "dpid": 1, "flag": 1, "forest_proba": 0.9, "score": 0.9,
                             "alarm": alarm})
    for at, dpid, port, ip, action in ((22.4, 3, 2, "10.0.0.5", "block"), (44.4, 3, 2, "10.0.0.5", "unblock"),
                                       (55.0, 2, 3, "10.0.0.2", "block"), (57.0, 2, 3, "10.0.0.2", "unblock"),
                                       (72.4, 4, 2, "10.0.0.9", "block"), (84.0, 4, 2, "10.0.0.9", "unblock"),
                                       (86.0, 2, 2, "10.0.0.1", "block"), (86.5, 4, 2, "10.0.0.9", "block"),
                                       (98.0, 2, 2, "10.0.0.1", "unblock")):
        store.add_action({"time": start + at, "dpid": dpid, "port": port, "mac": "m", "ip": ip, "action": action,
                          "rate": 600.0, "baseline": 0.0, "what": "everything"})
    for t in np.arange(0, 100, every):  # a poll of both switches every 2 s, or as asked
        for dpid in (1, 4):
            rules = 1000 if dpid == 4 and 70 <= t < 80 else 30
            store.add({**{c: 0.0 for c in FEATURE_COLUMNS}, "time": start + t + 0.1, "dpid": dpid,
                       "active_flows": rules, "controller_cpu": 0.5 if t == 72 else 0.1 if 50 <= t < 60 else 0.02}, [])
    return sqlite3.connect(path)


@pytest.fixture
def measured(tmp_path):
    run = make_run(tmp_path / "e4-block")
    db = fill_database(tmp_path / "telemetry.sqlite")
    return {row["part"]: row for row in e4.measure_run(run, db)}


def test_each_attack_is_a_part_named_apart_when_its_kind_repeats(measured):
    assert list(measured) == ["calm", "syn", "flash crowd", "udp 70-80 s", "udp 85-95 s", "after an attack"]
    assert {row["arm"] for row in measured.values()} == {"block, 14 s memory + cap 100"}
    assert [row["kind"] for row in measured.values()] == [
        "calm", "attack", "flash crowd", "attack", "attack", "after an attack"]
    assert {row["poll"] for row in measured.values()} == {2.0}


def test_web_success_and_slow_successes_during_an_attack(measured):
    syn = measured["syn"]
    assert syn["web_requests"] == 40 and syn["web_ok"] == pytest.approx(30 / 40)  # h1 failed 10, h2 none
    assert syn["web_p95_ms"] == pytest.approx(1000)  # a third of the successes took a second
    assert measured["calm"]["web_requests"] == 60 and measured["calm"]["web_ok"] == 1  # 0-20 and 60-70 s
    assert measured["after an attack"]["web_ok"] == pytest.approx(39 / 40)  # h1, still blocked, failed at 95.5 s


def test_udp_answers_and_the_bulk_transfer_as_received(measured):
    assert measured["udp 70-80 s"]["udp_ok"] == pytest.approx(3 / 5)
    assert measured["udp 70-80 s"]["bulk_mbps"] == pytest.approx(1.0)
    assert measured["calm"]["bulk_mbps"] == pytest.approx(3.0)


def test_alarms_and_blocks_are_timed_from_the_attack_s_start(measured):
    assert measured["syn"]["alarm_after_s"] == pytest.approx(2.4)
    assert measured["syn"]["block_after_s"] == pytest.approx(2.4)
    assert measured["udp 85-95 s"]["block_after_s"] == pytest.approx(1.0)  # h1 went first, then h9
    assert measured["calm"]["alarm_s"] == 2.0 and measured["flash crowd"]["alarm_s"] == 0  # 1 window of 2 s
    assert measured["after an attack"]["alarm_s"] == 0
    assert np.isnan(measured["syn"].get("alarm_s", np.nan))


def test_blocks_of_bystanders_and_the_requests_their_hosts_lost(measured):
    crowd = measured["flash crowd"]
    assert crowd["bystander_blocks"] == 1 and crowd["lost_requests"] == 2  # h2 at 55.5 and 56.5 s, not 58.5 s
    assert crowd["web_ok"] == pytest.approx(17 / 20)
    assert measured["syn"]["bystander_blocks"] == measured["udp 85-95 s"]["bystander_blocks"] == 0  # attackers
    assert measured["udp 85-95 s"]["lost_requests"] == 9  # h1, an attacker here, lost its own web requests too
    assert measured["after an attack"]["lost_requests"] == 1  # 95.5 s; at 96.5 and 97.5 s h1 got through
    assert measured["syn"]["lost_requests"] == measured["calm"]["lost_requests"] == 0


def test_what_the_controller_carried(measured):
    assert measured["udp 70-80 s"]["most_rules"] == 1030  # both switches at the same poll
    assert measured["udp 70-80 s"]["top_cpu_pct"] == pytest.approx(50)
    assert measured["udp 70-80 s"]["mean_cpu_pct"] == pytest.approx(11.6)  # 2 polls of 10 at 50%, the rest at 2%
    assert measured["calm"]["mean_cpu_pct"] == pytest.approx(2)
    assert measured["flash crowd"]["mean_cpu_pct"] == pytest.approx(10)
    assert measured["calm"]["most_rules"] == 60


def test_each_run_takes_the_settings_of_the_controller_running_then(tmp_path):
    db = fill_database(tmp_path / "telemetry.sqlite")
    Store(tmp_path / "telemetry.sqlite").add_session({"time": T0 + 500, **SETTINGS, "respond": "", "packet_in_cap": 0})
    assert e4.arm(e4.settings_at(db, T0)) == "block, 14 s memory + cap 100"
    assert e4.arm(e4.settings_at(db, T0 + 600)) == "no defense"
    assert e4.settings_at(db, T0 - 200) is None and e4.arm(None) == "unknown"
    assert e4.arm({**SETTINGS, "respond": "", "model": ""}) == "cap 100, no detector"
    assert e4.arm({**SETTINGS, "respond": "targeted", "packet_in_cap": 0, "usual_polls": 15}) == "targeted, 30 s memory"
    assert e4.arm({**SETTINGS, "poll": 1.0, "usual_polls": 14}) == "block, 14 s memory + cap 100, polling every 1 s"
    assert e4.arm({**SETTINGS, "respond": "", "poll": 5.0}) == "cap 100, polling every 5 s"
    assert e4.settings_at(sqlite3.connect(tmp_path / "older.sqlite"), T0) is None  # no sessions table at all


def test_sessions_from_before_the_memory_was_recorded_had_the_first_one(tmp_path):
    older = [c for c in SESSION_COLUMNS if c != "usual_polls"]  # the sessions table as E4 first knew it
    db = sqlite3.connect(tmp_path / "telemetry.sqlite")
    db.execute(f"CREATE TABLE sessions ({', '.join(older)})")
    db.execute(f"INSERT INTO sessions VALUES ({', '.join('?' * len(older))})",
               [T0 - 100 if c == "time" else SETTINGS[c] for c in older])
    db.commit()
    found = e4.settings_at(db, T0)
    assert found["usual_polls"] is None and found["rise"] == 100.0
    assert e4.arm(found) == "block, 30 s memory + cap 100"
    db.close()
    Store(tmp_path / "telemetry.sqlite")  # the controller's next start adds the column, empty in the old rows
    found = e4.settings_at(sqlite3.connect(tmp_path / "telemetry.sqlite"), T0)
    assert found["usual_polls"] is None and e4.arm(found) == "block, 30 s memory + cap 100"


def test_runs_come_from_batch_folders_or_run_folders(tmp_path):
    first = make_run(tmp_path / "e4-none", "demo-seed6-a")
    second = make_run(tmp_path / "e4-none", "demo-seed7-b")
    (tmp_path / "e4-none" / "demo-seed6.log").write_text("a batch log, not a run")
    (tmp_path / "e4-none" / "demo-seed9-unfinished").mkdir()  # stopped before it wrote run.json
    other = make_run(tmp_path / "elsewhere", "demo-seed8-c")
    assert list(e4.runs_in([tmp_path / "e4-none", other])) == [first, second, other]


def test_normal_traffic_splits_into_calm_and_the_seconds_after_attacks():
    stretches = [{"start": T0 + a, "end": T0 + b, "label": label, "tag": tag} for a, b, label, tag in STRETCHES]
    parts = {name: intervals for name, intervals, _ in e4.parts_of({"events": EVENTS}, stretches, T0)}
    assert parts["calm"] == [(0, 20), (60, 70)]
    assert parts["after an attack"] == [(40, 50), (80, 85), (95, 100)]  # the crowd at 50-60 s is a part of its own
    assert e4.subtract([(0, 100)], [(10, 20), (90, 120)]) == [(0, 10), (20, 90)]


def test_an_attack_inside_a_flash_crowd_and_the_seconds_after_it_are_not_the_crowd_s():
    events = [{"start": 10, "end": 50, "flash_crowd": {"hosts": ["h1", "h2"], "rate": 10}},
              {"start": 20, "end": 30, "attack": "icmp", "from": ["h12"], "rate": 300}]
    stretches = [{"start": T0 + a, "end": T0 + b, "label": label, "tag": tag} for a, b, label, tag in (
        (0, 10, "normal", ""), (10, 20, "normal", "flash_crowd"), (20, 30, "icmp", "flash_crowd"),
        (30, 50, "normal", "flash_crowd"), (50, 60, "normal", ""))]
    parts = {name: intervals for name, intervals, _ in e4.parts_of({"events": events}, stretches, T0)}
    assert parts == {"calm": [(0, 10), (50, 60)], "flash crowd": [(10, 20), (40, 50)], "icmp": [(20, 30)],
                     "after an attack": [(30, 40)]}


def test_lab_host_names(tmp_path):
    assert [e4.host_name(ip) for ip in ("10.0.0.5", "10.0.0.12", "10.0.0.100", "10.0.0.101")] == [
        "h5", "h12", "web", "udpsvc"]


def test_the_tables_put_the_arms_side_by_side(capsys):
    parts = pd.DataFrame([{"arm": "no defense", "part": "syn", "web_ok": 0.05, "block_after_s": np.nan},
                          {"arm": "no defense", "part": "syn", "web_ok": 0.07, "block_after_s": np.nan},
                          {"arm": "block, 14 s memory + cap 100", "part": "syn", "web_ok": 0.9,
                           "block_after_s": 2.4}])
    e4.print_tables(parts)
    printed = capsys.readouterr().out
    assert "no defense" in printed and "block, 14 s memory + cap 100" in printed
    syn_rows = [line.split() for line in printed.splitlines() if line.startswith("syn")]
    assert syn_rows[0] == ["syn", "6%", "90%"]  # the mean of 5% and 7%, then the blocking arm
    assert syn_rows[1] == ["syn", "-", "2.4"]
