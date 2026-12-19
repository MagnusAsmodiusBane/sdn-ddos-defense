"""Check the controller's live detection on runs recorded while it ran with --model.

    uv run python ml/live_check.py data/runs/live/demo-seed6-20261219-190000
    uv run python ml/live_check.py data/runs/live/* --model data/models/v1.pkl

For each run it reads the run's feature rows and the controller's verdicts on
them from SQLite, then:
  - replays the model on the same rows offline. It must flag exactly the windows
    the controller flagged, with the same scores, or the live path differs from
    the one the experiments scored;
  - scores the alarms against the run's labels, as the experiments do: each
    attack's share of windows caught and how soon the alarm came, then the
    alarms with no attack going on.
"""
import argparse
import sqlite3
import sys
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from controller.store import DETECTION_COLUMNS  # noqa: E402
from ml.dataset import load_run  # noqa: E402
from ml.detectors import model_inputs  # noqa: E402
from ml.scoring import alarms, attack_by_attack, attacks, window_kinds  # noqa: E402
from ml.train import load_model  # noqa: E402

NAMES = {"calm": "calm", "crowd": "flash crowd", "aftermath": "the 10 s after an attack"}


def with_verdicts(db, rows):
    """The run's windows that the controller judged, each with its verdict, matched on time and switch."""
    query = f"SELECT {', '.join(DETECTION_COLUMNS)} FROM detections WHERE time >= ? AND time <= ?"
    try:
        found = db.execute(query, (rows["time"].min(), rows["time"].max())).fetchall()
    except sqlite3.OperationalError:  # a database from before live detection: no such table
        found = []
    found = pd.DataFrame(found, columns=DETECTION_COLUMNS)
    found["dpid"] = found["dpid"].round().astype("int64")
    found[["flag", "alarm"]] = found[["flag", "alarm"]].astype(bool)
    return rows.merge(found, on=["time", "dpid"]).reset_index(drop=True)


def replay(detector, windows):
    """The detector's verdicts on these windows, judged offline: flag, forest_proba and score."""
    judged = [detector.flag_one(x) for x in model_inputs(windows).to_dict("records")]
    return pd.DataFrame(judged, columns=["flag", "forest_proba", "score"], index=windows.index)


def false_alarm_spans(windows, alarm):
    """Alarms in calm or flash-crowd windows, joined into spans of windows in a row: dicts of
    start and end seconds and the kinds of window."""
    spans = []
    for i in np.flatnonzero(alarm & windows["kind"].isin(["calm", "crowd"]).to_numpy()):
        w = windows.iloc[i]
        if spans and spans[-1]["last"] == i - 1:
            spans[-1].update(end=w["t"], last=i)
            spans[-1]["kinds"].add(w["kind"])
        else:
            spans.append({"start": w["t"] - w["interval"], "end": w["t"], "last": i, "kinds": {w["kind"]}})
    return spans


def check_run(run, db, detector, quietest):
    found = load_run(run, db)
    if isinstance(found, str):
        print(f"Skipped: {found}")
        return
    rows, _, scenario = found
    windows = with_verdicts(db, rows)
    if windows.empty:
        print("Skipped: the controller left no verdicts on this run. Was it started with --model?")
        return
    switch = int(windows["dpid"].iloc[0])
    mine = rows[rows["dpid"] == switch]
    unjudged, quiet = len(mine) - len(windows), int((mine["pkts_per_s"] < quietest).sum())
    run_attacks = attacks(run / "labels.csv")
    windows["kind"] = window_kinds(windows, {run.name: [(a["start"], a["end"]) for a in run_attacks]})
    print(f"Scenario {scenario['name']}, seed {scenario['seed']}, {scenario['duration']} s. The controller judged "
          f"{len(windows)} windows at s{switch}" + (f"; {unjudged} more had no verdict, {quiet} of them quieter than "
                                                    "any training window." if unjudged else "."))

    again = replay(detector, windows)
    same = int((again["flag"] == windows["flag"]).sum())
    gap = max((again["score"] - windows["score"]).abs().max(), (again["forest_proba"] - windows["forest_proba"]).abs().max())
    print(f"Replayed offline, the model flags the same {same} of {len(windows)} windows, with "
          + ("exactly the controller's scores." if gap == 0 else f"scores within {gap:.1g} of the controller's."))
    if same < len(windows):
        print("  It differs at: " + ", ".join(f"{t:.0f} s" for t in windows["t"][again["flag"] != windows["flag"]]))
    differ = int((alarms(windows["flag"], windows) != windows["alarm"]).sum())
    if differ:
        print(f"Note: {differ} of the controller's alarm verdicts {'differs' if differ == 1 else 'differ'} from two "
              "flagged windows in a row within the run. Live, the window just before the run counts as the one "
              "before the first.")

    alarm = windows["alarm"].to_numpy()
    each = attack_by_attack(alarm, windows, {run.name: run_attacks})
    print(f"\n{'seconds':>11}  {'attack':<26}{'windows':>8}{'caught':>8}{'alarm after':>13}")
    for a in each:
        caught = "-" if np.isnan(a["recall"]) else f"{a['recall']:.0%}"
        delay = "missed" if a["delay s"] is None else f"{a['delay s']:.1f} s"
        print(f"{a['start']:>5g}-{a['end']:<5g}  {' then '.join(a['labels']):<26}{a['windows']:>8}{caught:>8}{delay:>13}")
    delays = [a["delay s"] for a in each if a["delay s"] is not None]
    print(f"Caught {len(delays)} of {len(each)} attacks" + (f", the alarm coming {np.mean(delays):.1f} s after the "
                                                           "start on average." if delays else "."))
    kinds = windows["kind"].to_numpy()
    counts = [f"{name} {alarm[kinds == kind].sum()} of {(kinds == kind).sum()}"
              for kind, name in NAMES.items() if (kinds == kind).any()]
    print("\nAlarms with no attack going on, in windows: " + ", ".join(counts))
    for span in false_alarm_spans(windows, alarm):
        print(f"  {span['start']:.0f}-{span['end']:.0f} s, during " + " and ".join(NAMES[k] for k in sorted(span["kinds"])))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("runs", type=Path, nargs="+", help="run folders recorded while the controller ran with --model")
    parser.add_argument("--model", type=Path, default=REPO / "data" / "models" / "v1.pkl",
                        help="the model the controller ran (default data/models/v1.pkl)")
    parser.add_argument("--db", type=Path, default=REPO / "data" / "telemetry.sqlite")
    args = parser.parse_args()
    for path, what in ((args.db, "database"), (args.model, "model")):
        if not path.exists():
            sys.exit(f"No {what} at {path}")
    detector, about = load_model(args.model)
    print(f"Model {args.model.name}: online + anomaly, trained on {about['windows']:,} windows at s{about['switch']} "
          f"from {about['runs']} runs of dataset {about['dataset']}; anomaly cutoff {detector.cutoff:.3f}"
          + (f"; it judges windows of {about['quietest_pkts_per_s']:.0f} packets/s or more."
             if "quietest_pkts_per_s" in about else "."))
    db = sqlite3.connect(args.db)  # only read, so the controller can keep writing to it
    for run in (r for r in args.runs if r.is_dir()):
        print(f"\n== {run.name}")
        check_run(run, db, detector, about.get("quietest_pkts_per_s", 0.0))


if __name__ == "__main__":
    main()
