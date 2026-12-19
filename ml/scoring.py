"""Scoring detectors, window by window and attack by attack.

For scoring, each window is one of:
    attack      wholly inside an attack
    straddle    partly inside one: left out of the scores, since either answer is fair
    aftermath   up to 10 s after an attack ends, while a spoofed flood's rules are still in
                the tables (they idle out after 10 s): scored on its own
    crowd       a flash crowd, with no attack
    calm        everything else
An alarm needs two attack windows in a row, so one odd window can't trigger a block.
"""
import csv
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
AFTERMATH_S = 10


def find_labels(dataset, run):
    """A run's labels.csv: in data/runs/<dataset name>/, or anywhere under data/runs."""
    path = REPO / "data" / "runs" / Path(dataset).name / run / "labels.csv"
    found = path if path.exists() else next((REPO / "data" / "runs").glob(f"**/{run}/labels.csv"), None)
    if found is None:
        raise SystemExit(f"Can't find labels.csv for {run} under data/runs")
    return found


def attack_stretches(labels_path):
    """The run's stretches of attack traffic as (start, end, label), in time order."""
    with open(labels_path, newline="") as f:
        return [(float(s["start_s"]), float(s["end_s"]), s["label"]) for s in csv.DictReader(f)
                if s["label"] != "normal"]


def attacks(labels_path):
    """The run's attacks, with back-to-back attack stretches joined into one: dicts of start
    and end seconds and the labels of the stretches joined."""
    joined = []
    for start, end, label in attack_stretches(labels_path):
        if joined and joined[-1]["end"] == start:
            joined[-1]["end"] = end
            joined[-1]["labels"].append(label)
        else:
            joined.append({"start": start, "end": end, "labels": [label]})
    return joined


def attack_periods(labels_path):
    """The run's attacks as (start, end) seconds, with back-to-back attack stretches joined."""
    return [(a["start"], a["end"]) for a in attacks(labels_path)]


def overlapping(rows, spans):
    """True for each window that overlaps one of its run's (start, end) spans (spans maps
    run -> list of spans, in seconds from the run's start)."""
    end, start = rows["t"].to_numpy(), (rows["t"] - rows["interval"]).to_numpy()
    found = np.zeros(len(rows), dtype=bool)
    for run, run_spans in spans.items():
        in_run = (rows["run"] == run).to_numpy()
        for span_start, span_end in run_spans:
            found |= in_run & (end > span_start) & (start < span_end)
    return found


def window_kinds(rows, periods):
    """attack, straddle, aftermath, crowd or calm, for each window (see the top of this file)."""
    share = rows["attack_share"].to_numpy()
    kinds = np.where(share >= 1, "attack", np.where(share > 0, "straddle", "calm")).astype(object)
    end, start = rows["t"].to_numpy(), (rows["t"] - rows["interval"]).to_numpy()
    for run, run_periods in periods.items():
        in_run = (rows["run"] == run).to_numpy()
        for _, attack_end in run_periods:
            after = in_run & (kinds == "calm") & (end > attack_end) & (start < attack_end + AFTERMATH_S)
            kinds[after] = "aftermath"
    kinds[(kinds == "calm") & rows["flash_crowd"].to_numpy()] = "crowd"
    return kinds


def load_windows(dataset, switch=1):
    """The dataset's windows at one switch in time order, with each run's attacks."""
    rows = pd.read_parquet(dataset)
    rows = rows[rows["dpid"] == switch].sort_values("time").reset_index(drop=True)
    periods = {run: attack_periods(find_labels(dataset, run)) for run in rows["run"].unique()}
    rows["kind"] = window_kinds(rows, periods)
    return rows, periods


def alarms(flags, rows):
    """An alarm for each window that looks like an attack and follows one that did too, in the same run."""
    flags = pd.Series(np.asarray(flags, dtype=bool), index=rows.index)
    return (flags & flags.groupby(rows["run"]).shift(1, fill_value=False)).to_numpy()


def detection_delays(alarm, rows, periods):
    """For each attack: seconds from its start to the end of the first window that raised an
    alarm while it ran, or None if none did."""
    delays = []
    end, start = rows["t"].to_numpy(), (rows["t"] - rows["interval"]).to_numpy()
    for run, run_periods in periods.items():
        in_run = (rows["run"] == run).to_numpy()
        for attack_start, attack_end in run_periods:
            hits = end[in_run & alarm & (end > attack_start) & (start < attack_end)]
            delays.append(hits.min() - attack_start if len(hits) else None)
    return delays


def attack_by_attack(alarm, rows, run_attacks):
    """For each attack (run_attacks maps run -> attacks() of its labels.csv), its run and its
    own keys, plus: the share of its windows with an alarm, counting the windows wholly inside
    it, and its detection delay as in detection_delays (None if it raised no alarm)."""
    kind = rows["kind"].to_numpy()
    end, start = rows["t"].to_numpy(), (rows["t"] - rows["interval"]).to_numpy()
    scores = []
    for run, run_attacks_ in run_attacks.items():
        in_run = (rows["run"] == run).to_numpy()
        for a in run_attacks_:
            during = in_run & (end > a["start"]) & (start < a["end"])
            inside = during & (kind == "attack")
            hits = end[during & alarm]
            scores.append({"run": run, **a, "windows": int(inside.sum()),
                           "recall": alarm[inside].mean() if inside.any() else np.nan,
                           "delay s": hits.min() - a["start"] if len(hits) else None})
    return scores


def score(alarm, rows, periods):
    kind = rows["kind"].to_numpy()

    def rate(k):
        mask = kind == k
        return alarm[mask].mean() if mask.any() else np.nan

    hits = alarm[kind == "attack"].sum()
    false_alarms = alarm[(kind == "calm") | (kind == "crowd")].sum()
    recall = rate("attack")
    precision = hits / (hits + false_alarms) if hits + false_alarms else np.nan  # no alarms: undefined
    f1 = 2 * precision * recall / (precision + recall) if hits else 0.0
    delays = detection_delays(alarm, rows, periods)
    found = [d for d in delays if d is not None]
    return {"recall": recall, "precision": precision, "f1": f1, "calm alarms": rate("calm"),
            "crowd alarms": rate("crowd"), "aftermath alarms": rate("aftermath"),
            "delay s": np.mean(found) if found else np.nan, "missed": len(delays) - len(found),
            "attacks": len(delays)}


def recall_by_attack(alarm, rows):
    """Recall on attack windows of each kind of attack, and on the stealth scenario's."""
    attack = (rows["kind"] == "attack").to_numpy()
    label = rows["label"]
    groups = {"SYN": label == "syn", "UDP": label == "udp", "ICMP": label == "icmp",
              "two at once": label.str.contains("+", regex=False), "stealth": rows["scenario"] == "stealth"}
    return {name: alarm[attack & mask.to_numpy()].mean() if (attack & mask.to_numpy()).any() else np.nan
            for name, mask in groups.items()}
