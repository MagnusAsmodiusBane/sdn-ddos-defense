"""Tests for E3's replay of each detector's alarms through the blocker (experiments/e3_collateral.py)."""
import numpy as np
import pandas as pd
import pytest

from experiments import e3_collateral as e3
from ml.detectors import Entropy, Forest, Online, Threshold, model_inputs

T0 = 1000.0


def run(flags, h5=(), h6=(), quiet_at=()):
    """A made-up run: s1's windows every 2 s from 2 to 80 s, flagged at the times in flags (time ->
    forest probability); s3's ports polled 0.1 s before each, h5 sending 900 packets/s at the times
    in h5 and nothing otherwise, h6 170 at the times in h6 and 20 otherwise."""
    times = np.arange(2.0, 82.0, 2.0)
    windows = pd.DataFrame({"time": T0 + times, "pkts_per_s": [100.0 if t in quiet_at else 500.0 for t in times],
                            "flag": [t in flags for t in times], "proba": [flags.get(t, 0.01) for t in times]})
    polls = []
    for t in times:
        polls.append((T0 + t, 1, 1, 500.0))
        for port, rate in ((2, 900.0 if t in h5 else 0.0), (3, 170.0 if t in h6 else 20.0), (4, 0.0), (5, 0.0)):
            polls.append((T0 + t - 0.1, 3, port, rate))
    return windows, pd.DataFrame(polls, columns=["time", "dpid", "port", "rx_packets"])


ATTACK = {t: 0.9 for t in (30.0, 32.0, 34.0, 36.0, 38.0)}  # the forest knows this one
CROWD = {60.0: 0.02, 62.0: 0.02}                           # only the anomaly score flags it, for 2 windows
FLOOD = set(np.arange(28.0, 42.0, 2.0))                     # h5's polls at 27.9-39.9 s
SURGE = set(np.arange(58.0, 68.0, 2.0))                     # h6's at 57.9-65.9 s


def test_lab_hosts_sit_where_the_topology_puts_them():
    hosts = e3.lab_hosts()
    where = {hosts.ips[mac]: port for mac, port in hosts.ports.items()}
    assert where["10.0.0.1"] == (2, 2) and where["10.0.0.4"] == (2, 5) and where["10.0.0.5"] == (3, 2)
    assert where["10.0.0.12"] == (4, 5) and where["10.0.0.100"] == (5, 2) and where["10.0.0.101"] == (5, 3)
    assert len(where) == 14


def test_a_known_attack_s_host_is_blocked_at_the_first_alarm_and_let_go_when_it_stops():
    windows, polls = run(ATTACK, h5=FLOOD)
    made, alarmed = e3.replay(windows, polls, quietest=300.0, wait=True)
    assert [(b["ip"], b["at"] - T0, b["lifted"] - T0, b["baseline"]) for b in made] == [
        ("10.0.0.5", 32.0, pytest.approx(43.9), 0.0)]  # quiet at 41.9 and 43.9 s
    assert [t - T0 for t in alarmed] == [32.0, 34.0, 36.0, 38.0]


def test_an_alarm_only_the_anomaly_score_raised_waits_a_window():
    windows, polls = run(CROWD, h6=SURGE)
    waiting, alarmed = e3.replay(windows, polls, quietest=300.0, wait=True)
    assert waiting == [] and [t - T0 for t in alarmed] == [62.0]  # one window, then the alarm was over
    at_once, _ = e3.replay(windows, polls, quietest=300.0, wait=False)
    assert [(b["ip"], b["at"] - T0, b["rate"], b["baseline"]) for b in at_once] == [("10.0.0.6", 62.0, 170.0, 20.0)]
    assert at_once[0]["lifted"] - T0 == pytest.approx(69.9)


def test_a_window_too_quiet_to_judge_breaks_the_pair():
    windows, polls = run(CROWD, h6=SURGE, quiet_at={62.0})
    made, alarmed = e3.replay(windows, polls, quietest=300.0, wait=False)
    assert made == [] and alarmed == []


def test_a_bigger_rise_needed_leaves_a_crowd_client_alone():
    windows, polls = run(CROWD, h6=SURGE)
    made, _ = e3.replay(windows, polls, quietest=300.0, wait=False, rise=200.0)
    assert made == []


def test_a_block_is_an_attacker_s_if_its_host_was_in_the_attack_then():
    events = [{"start": 28, "end": 40, "attack": "syn", "from": ["h5"]},
              {"start": 58, "end": 66, "flash_crowd": {"hosts": ["h6"]}}]
    assert e3.who(32.0, "10.0.0.5", events) == "attacker"
    assert e3.who(49.0, "10.0.0.5", events) == "attacker"  # still in the 10 s after it
    assert e3.who(51.0, "10.0.0.5", events) == "bystander"
    assert e3.who(62.0, "10.0.0.6", events) == "bystander"
    blocks = [{"ip": "10.0.0.5", "t": 35.0}, {"ip": "10.0.0.5", "t": 31.0}, {"ip": "10.0.0.6", "t": 62.0}]
    assert e3.time_to_block(blocks, events) == [3.0]  # its first block, wherever it is in the list
    assert np.isnan(e3.time_to_block([], events)[0])


def test_each_detector_judges_the_test_windows_without_learning_from_them(obvious):
    train, test = obvious
    test = test.assign(time=test["time"] + 0.0)
    for detector in (Threshold(), Entropy()):
        found = e3.verdicts(detector, train, test)
        assert found["proba"].isna().all() and found["flag"].tolist() == detector.predict(test).tolist()
    forest = e3.verdicts(Forest(seed=3), train, test)
    assert (forest["flag"] == (forest["proba"] >= 0.5)).all()
    unsure = train.assign(attack_share=np.where(np.arange(len(train)) % 2 == 0, 0.0, train["attack_share"]))
    halfway = e3.verdicts(Forest(seed=3), unsure, test)  # half the flood windows labelled normal
    assert halfway["flag"].tolist() == Forest(seed=3).fit(unsure).predict(test).tolist()
    assert halfway["proba"].between(0.3, 0.7).any()  # so where its flag cuts matters
    online = e3.verdicts(Online(seed=3), train, test)
    fresh = Online(seed=3).fit(train)  # the same model, never shown a test window
    expected = [fresh.flag_one(x) for x in model_inputs(test).to_dict("records")]
    assert online["flag"].tolist() == [e[0] for e in expected] and online["proba"].tolist() == [e[1] for e in expected]
    assert online["flag"].mean() == pytest.approx(0.25, abs=0.05)  # the 100 flood windows of 400


def test_the_summary_counts_bystanders_per_run_by_when(capsys):
    blocks = pd.DataFrame([{"detector": "threshold", "who": "bystander", "during": "flash crowd"},
                           {"detector": "threshold", "who": "bystander", "during": "flash crowd"},
                           {"detector": "threshold", "who": "attacker", "during": "an attack"},
                           {"detector": "threshold", "who": "bystander", "during": "after an attack"}])
    attacks = pd.DataFrame([{"detector": d, "run": "r", "seconds": s}
                            for d, s in (("threshold", 3.0), ("threshold", np.nan), ("entropy", 5.0))])
    table = e3.summary(blocks, attacks, {"threshold": (3, 20), "entropy": (0, 20)}, runs=2)
    rows = table.set_index("detector")
    assert rows.loc["threshold", "attacks_blocked"] == 1 and rows.loc["threshold", "attacks"] == 2
    assert rows.loc["threshold", "crowd"] == 1.0 and rows.loc["threshold", "after"] == 0.5
    assert rows.loc["threshold", "attack"] == 0.0 and rows.loc["entropy", "crowd"] == 0.0  # no blocks at all
    assert rows.loc["threshold", "crowd_alarm_share"] == pytest.approx(0.15)
    e3.print_summary(table, runs=2)
    printed = capsys.readouterr().out
    entropy = [line.split() for line in printed.splitlines() if line.startswith("entropy")]
    assert "1 of 2" in printed and entropy[0][1:5] == ["1", "of", "1", "5.0"]
    e3.print_summary(table.assign(seconds_to_block=np.nan), runs=2)
    assert [line.split()[4] for line in capsys.readouterr().out.splitlines() if line.startswith("entropy")] == ["-"]


def test_a_shorter_memory_spares_a_crowd_s_latecomer_but_misses_a_flood_flagged_late():
    latecomer, flood = set(np.arange(50.0, 82.0, 2.0)), set(np.arange(60.0, 82.0, 2.0))  # from 49.9 and 59.9 s

    def blocked(flags, **senders):
        windows, polls = run(flags, **senders)
        return {m: [b["ip"] for b in e3.replay(windows, polls, quietest=300.0, wait=True, usual_polls=m)[0]]
                for m in (15, 5)}

    assert blocked({t: 0.9 for t in (62.0, 64.0, 66.0)}, h5=flood, h6=latecomer) == {
        15: ["10.0.0.5", "10.0.0.6"], 5: ["10.0.0.5"]}  # h6 had sent 20 packets/s until 14 s before the alarm
    assert blocked({t: 0.9 for t in (70.0, 72.0, 74.0)}, h5=flood) == {15: ["10.0.0.5"], 5: []}  # flagged 10 s in


def test_an_attack_had_the_alarm_on_if_an_alarm_window_overlapped_it():
    events = [{"start": 28, "end": 40, "attack": "syn", "from": ["h5"], "rate": 100},
              {"start": 50, "end": 60, "flash_crowd": {"hosts": ["h6"], "rate": 10}},
              {"start": 70, "end": 80, "attack": "icmp", "from": ["h9", "h12"], "rate": 30}]
    assert e3.alarm_during([30.0, 55.0], events) == [True, False]
    assert e3.alarm_during([28.0, 42.0, 70.0], events) == [False, False]  # windows ending at a start, starting at an end
    assert e3.alarm_during([41.9, 81.5], events) == [True, True]
    assert e3.alarm_during([81.5], events, poll_s=1.0) == [False, False]
    assert [e3.attack_name("stealth", e) for e in events if "attack" in e] == [
        "stealth's syn at 28 s from h5, 100 packets/s", "stealth's icmp at 70 s from h9, h12, 30 packets/s each"]


def test_a_run_s_replay_tells_whose_hosts_were_blocked_each_attack_s_fate_and_the_crowd_s_alarms():
    windows, polls = run({**ATTACK, **CROWD}, h5=FLOOD, h6=SURGE)
    kinds = {30.0: "straddle", 60.0: "crowd", 62.0: "crowd", 64.0: "crowd", 66.0: "crowd"}
    windows = windows.assign(kind=[kinds.get(t - T0, "attack" if 32 <= t - T0 <= 40 else "calm")
                                   for t in windows["time"]])
    events = [{"start": 28, "end": 40, "attack": "syn", "from": ["h5"], "rate": 900},
              {"start": 58, "end": 66, "flash_crowd": {"hosts": ["h6"], "rate": 10}},
              {"start": 70, "end": 76, "attack": "icmp", "from": ["h9"], "rate": 30}]
    made, attacks, crowd = e3.replay_run(windows, polls, {"start_time": T0, "scenario": {"name": "smoke", "events": events}},
                                         quietest=300.0, wait=False)
    assert [(b["ip"], b["t"], b["who"], b["during"]) for b in made] == [
        ("10.0.0.5", 32.0, "attacker", "an attack"), ("10.0.0.6", 62.0, "bystander", "flash crowd")]
    assert made[0]["lifted_t"] == pytest.approx(43.9)
    assert attacks[0] == {"attack": "smoke's syn at 28 s from h5, 900 packets/s", "seconds": 4.0, "alarmed": True}
    assert attacks[1]["attack"].startswith("smoke's icmp") and np.isnan(attacks[1]["seconds"]) and not attacks[1]["alarmed"]
    assert crowd == (1, 4)  # the alarm was on in 1 of the 4 crowd windows: at 62 s


def test_the_findings_split_missed_attacks_by_the_alarm_and_compare_memories(capsys):
    syn, icmp = "smoke's syn at 28 s from h5, 900 packets/s", "stealth's icmp at 190 s from h9, h12, 30 packets/s each"
    usual, other = e3.USUAL_POLLS, 15  # the controller's memory, and one it no longer uses
    attacks = pd.DataFrame([("threshold", usual, "r1", syn, 3.0, True), ("threshold", usual, "r1", icmp, np.nan, False)]
                           + [(e3.LIVE, memory, r, attack, seconds, alarmed) for memory, r, attack, seconds, alarmed in (
                               (usual, "r1", syn, 4.0, True), (usual, "r1", icmp, np.nan, True),
                               (usual, "r2", syn, 2.0, True), (usual, "r2", icmp, np.nan, False),
                               (usual, "r3", syn, 1.0, True), (usual, "r3", icmp, 5.0, True),
                               (other, "r1", syn, np.nan, True), (other, "r1", icmp, 6.0, True),
                               (other, "r2", syn, 2.0, True), (other, "r2", icmp, np.nan, False),
                               (other, "r3", syn, 1.0, True), (other, "r3", icmp, 5.0, True))],
                           columns=e3.ATTACK_COLUMNS)
    now = attacks[attacks["memory"] == usual]
    assert e3.missed(now).values.tolist() == [["threshold", 0, 1], [e3.LIVE, 1, 1]]
    assert e3.misses_of(now, e3.LIVE) == [(icmp, 2, 3, 1)]  # missed in r1 with the alarm on, and in r2
    assert e3.memory_changes(attacks) == [(other, "lost", syn, 1), (other, "gained", icmp, 1)]
    blocks = pd.DataFrame([{"detector": e3.LIVE, "memory": usual, "who": "bystander", "during": "flash crowd"},
                           {"detector": e3.LIVE, "memory": other, "who": "bystander", "during": "an attack"},
                           {"detector": e3.LIVE, "memory": other, "who": "attacker", "during": "an attack"}],
                          columns=e3.BLOCK_COLUMNS)
    e3.print_findings(blocks, attacks, {"threshold": (1, 10), e3.LIVE: (0, 10)}, runs=3)
    said = [line.split() for line in capsys.readouterr().out.splitlines()]
    assert ["threshold", "1", "of", "2", "3.0", "0.00", "0.00", "0.00", "0.00", "10%"] in said
    assert ["online", "+", "anomaly,", "v2", "wait", "4", "of", "6", "3.0", "0.00", "0.33", "0.00", "0.00", "0%"] in said
    assert ["threshold", "0", "1"] in said and ["online", "+", "anomaly,", "v2", "wait", "1", "1"] in said
    assert ["7", "calm", "polls", "(as", "now)", "4", "of", "6", "3.0", "0.00", "0.33", "0.00", "0.00"] in said
    assert ["15", "calm", "polls", "4", "of", "6", "3.5", "0.00", "0.00", "0.00", "0.33"] in said
    out = "\n".join(" ".join(words) for words in said)
    assert f"{icmp}: in 2 of 3 runs, with the alarm on in 1 of them" in out
    assert f"15 calm polls: lost {syn}, in 1 run" in out and f"15 calm polls: gained {icmp}, in 1 run" in out
    e3.print_findings(blocks, now.assign(seconds=1.0), {}, runs=3)
    out = capsys.readouterr().out
    assert "never got blocked:\n  none\n" in out and "  none: every memory blocked the same attacks" in out
