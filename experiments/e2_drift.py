"""E2: what happens when attacks change? Every detector trains without UDP or low-rate
attacks, then is tested on seeds that have them.

    uv run python experiments/e2_drift.py data/datasets/v1

The folds are E1's: train on 4 seeds and test on the 5th, 5 times over. But training leaves
out every window that overlaps a UDP attack, and the whole stealth scenario, whose attacks
are low-rate. Those windows are dropped, not relabelled as normal, so the anomaly score never
learns them as normal traffic. Each held-out seed is then replayed in time order (smoke, demo,
mixed, stealth), so its UDP floods, UDP bursts and low-rate attacks arrive as attacks no
detector has seen. The online detectors get 20% of the test seed's labels, 30 s late, so they
can learn the new attacks as they go; the others can't. Uses one switch: s1, the core.

An attack counts as new if any part of it is new: mixed's UDP flood, which a SYN flood joins
and outlasts, is one new attack. Recall counts each window by its own traffic.

Writes to data/results/<dataset>/: e2_tables.txt (everything printed), e2_folds.csv (each
fold's scores, and the anomaly score's cutoff), e2_attacks.csv (each attack's recall and
delay, for every detector and fold), e2_drifts.csv (each time the online forest's ADWIN
detectors found drift), e2_alarms.parquet (every detector's verdict on every window, with
the anomaly score) and e2_normal_scores.parquet (the scores of the normal training windows
each fold's cutoff comes from). experiments/e2_plot.py draws them; experiments/e2_cutoffs.py
tries other cutoffs.
"""
import argparse
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from ml.detectors import make_detectors  # noqa: E402
from ml.report import cell, printed_to  # noqa: E402
from ml.scoring import (alarms, attack_by_attack, attack_stretches, attacks, find_labels,  # noqa: E402
                        load_windows, overlapping, score)

LOW_RATE = "stealth"  # the scenario whose attacks are all low-rate


def is_new(label, scenario):
    """True for attack traffic no detector trains on: anything with UDP in it, and every
    attack in the low-rate scenario."""
    return "udp" in label or scenario == LOW_RATE


def training_windows(train, stretches):
    """The training windows without the low-rate scenario and without any window that
    overlaps a stretch of UDP traffic (stretches maps run -> attack_stretches())."""
    udp = {run: [(start, end) for start, end, label in run_stretches if "udp" in label]
           for run, run_stretches in stretches.items()}
    return train[(train["scenario"] != LOW_RATE).to_numpy() & ~overlapping(train, udp)]


def known_and_new(alarm, test, each_attack):
    """Recall on known and on new attack windows, and the delay and missed count of known and
    of new attacks (each_attack: attack_by_attack() of attacks with a "new" key)."""
    attack = (test["kind"] == "attack").to_numpy()
    new = np.array([is_new(label, scenario) for label, scenario in zip(test["label"], test["scenario"])])
    scores = {}
    for group, windows in (("known", attack & ~new), ("new", attack & new)):
        group_attacks = [a for a in each_attack if a["new"] == (group == "new")]
        delays = [a["delay s"] for a in group_attacks if a["delay s"] is not None]
        scores |= {f"recall {group}": alarm[windows].mean() if windows.any() else np.nan,
                   f"delay {group}": np.mean(delays) if delays else np.nan,
                   f"missed {group}": len(group_attacks) - len(delays),
                   f"attacks {group}": len(group_attacks)}
    return scores


def print_tables(folds, per_attack, n_folds):
    names = list(dict.fromkeys(folds["detector"]))
    for group, title in (("known", "Attacks the detectors trained on: SYN and ICMP floods"),
                         ("new", "New attacks: UDP, and the stealth scenario's low-rate attacks")):
        n = int(folds[f"attacks {group}"].mean())
        print(f"\n{title} ({n} per seed; mean ± standard deviation over {n_folds} folds):")
        print(f"{'detector':<18}{'recall':>14}{'delay (s)':>14}{f'missed of {n}':>16}")
        for name in names:
            f = folds[folds["detector"] == name]
            print(f"{name:<18}{cell(f[f'recall {group}'], 2):>14}{cell(f[f'delay {group}'], 1):>14}"
                  f"{cell(f[f'missed {group}'], 1):>16}")
    print("\nAlarms with no attack going on, as % of windows:")
    print(f"{'detector':<18}{'calm':>14}{'flash crowd':>14}{'after attack':>14}")
    for name in names:
        f = folds[folds["detector"] == name]
        print(f"{name:<18}{cell(f['calm alarms'], 1, True):>14}{cell(f['crowd alarms'], 1, True):>14}"
              f"{cell(f['aftermath alarms'], 1, True):>14}")

    print(f"\nAttack by attack, in the order they arrive: the share of each attack's windows with an alarm "
          f"(mean over {n_folds} seeds)")
    key = ["scenario", "start", "end", "labels", "new"]
    recall = per_attack.groupby(key + ["detector"])["recall"].mean().unstack("detector")
    order = per_attack.groupby(key)["place"].mean().reset_index().sort_values(["place", "start"])
    widths = {name: len(name) + 2 for name in names}
    print(f"{'attack':<41}" + "".join(f"{name:>{widths[name]}}" for name in names))
    for _, a in order.iterrows():
        values = recall.loc[tuple(a[k] for k in key)]
        span = f"{a['start']:.0f}-{a['end']:.0f} s"
        label = f"{a['scenario']:<8}{span:<10}{a['labels'].upper():<18}{'new' if a['new'] else ''}"
        print(f"{label:<41}" + "".join(f"{values[name]:>{widths[name]}.2f}" if pd.notna(values[name])
                                       else f"{'-':>{widths[name]}}" for name in names))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset", type=Path, help="a folder of Parquet files from ml/dataset.py")
    parser.add_argument("--switch", type=int, default=1, help="the switch whose windows to use (default 1)")
    args = parser.parse_args()
    if not any(args.dataset.glob("*.parquet")):
        sys.exit(f"No Parquet files in {args.dataset}. Make them with ml/dataset.py first.")
    out = REPO / "data" / "results" / args.dataset.name
    with printed_to(out / "e2_tables.txt"):
        run(args.dataset, args.switch, out)


def prepare(dataset, switch):
    """What E2's test needs (E6 runs the same test): the windows at one switch and each run's
    attacks (as load_windows gives them), each run's seed, scenario and place in its seed's
    order, each run's stretches of attack traffic, and its attacks, each marked new or not."""
    rows, periods = load_windows(dataset, switch)
    if rows["seed"].nunique() < 2:
        sys.exit("Leaving one seed out needs runs with at least 2 different seeds")
    runs = rows.groupby("run").agg(seed=("seed", "first"), scenario=("scenario", "first"), began=("time", "min"))
    runs["place"] = runs.groupby("seed")["began"].rank(method="first").astype(int) - 1  # order within its seed
    labels = {run: find_labels(dataset, run) for run in runs.index}
    stretches = {run: attack_stretches(path) for run, path in labels.items()}
    run_attacks = {run: [dict(a, new=any(is_new(label, runs.loc[run, "scenario"]) for label in a["labels"]))
                         for a in attacks(path)] for run, path in labels.items()}
    return rows, periods, runs, stretches, run_attacks


def run(dataset, switch, out):
    rows, periods, runs, stretches, run_attacks = prepare(dataset, switch)
    seeds = sorted(rows["seed"].unique())

    kinds = rows["kind"].value_counts()
    print(f"{len(runs)} runs, {len(rows):,} windows at s{switch}: "
          + ", ".join(f"{k} {kinds.get(k, 0):,}" for k in ("attack", "calm", "crowd", "aftermath", "straddle")))
    every = [a for run_attacks_ in run_attacks.values() for a in run_attacks_]
    n_new = sum(a["new"] for a in every)
    print(f"{len(every)} attacks in all: {len(every) - n_new} of the kinds the detectors train on and {n_new} new.")
    dropped = len(rows) - len(training_windows(rows, stretches))
    print(f"Training leaves out the stealth scenario and every window that overlaps a UDP attack: "
          f"{dropped:,} of the {len(rows):,} windows.")
    print(f"Leaving out one of {len(seeds)} seeds at a time:", flush=True)

    folds, per_attack, verdicts, drifts, normal_scores = [], [], [], [], []
    for held_out in seeds:
        train = training_windows(rows[rows["seed"] != held_out], stretches)
        test = rows[rows["seed"] == held_out]
        test_periods = {run: periods[run] for run in test["run"].unique()}
        test_attacks = {run: run_attacks[run] for run in test["run"].unique()}
        timings = []
        for detector in make_detectors(seed=int(held_out)):
            began = time.time()
            flags = detector.fit(train).predict(test)
            alarm = alarms(flags, test)
            timings.append(f"{detector.name} {time.time() - began:.0f} s")
            each = attack_by_attack(alarm, test, test_attacks)
            cutoff = detector.cutoff if getattr(detector, "anomaly_score", False) else np.nan
            folds.append({"held_out_seed": held_out, "detector": detector.name, "cutoff": cutoff,
                          **score(alarm, test, test_periods), **known_and_new(alarm, test, each)})
            per_attack += [{"held_out_seed": held_out, "detector": detector.name,
                            "scenario": runs.loc[a["run"], "scenario"], "place": runs.loc[a["run"], "place"], **a}
                           for a in each]
            verdicts.append(pd.DataFrame({"run": test["run"], "t": test["t"], "kind": test["kind"],
                                          "detector": detector.name, "flag": flags, "alarm": alarm,
                                          "anomaly score": getattr(detector, "scores", np.nan)}))
            drifts += [{"held_out_seed": held_out, "detector": detector.name, "run": test["run"].iloc[p],
                        "t": test["t"].iloc[p]} for p in getattr(detector, "drifts", [])]
            if getattr(detector, "anomaly_score", False):
                scored = train.loc[detector.normal_scores.index]
                normal_scores.append(pd.DataFrame({"held_out_seed": held_out, "run": scored["run"], "t": scored["t"],
                                                   "kind": scored["kind"], "score": detector.normal_scores}))
        print(f"  seed {held_out}: " + ", ".join(timings), flush=True)

    folds, per_attack = pd.DataFrame(folds), pd.DataFrame(per_attack)
    drifts = pd.DataFrame(drifts, columns=["held_out_seed", "detector", "run", "t"])
    per_attack["labels"] = per_attack["labels"].str.join(", ")
    print_tables(folds, per_attack, len(seeds))
    # both online detectors share one forest, so they find the same drift
    found = drifts[drifts["detector"] == "online"].groupby("held_out_seed").size().reindex(seeds, fill_value=0)
    print("\nDrift found by the online forest's ADWIN detectors while testing: "
          + ", ".join(f"seed {seed} {n}" for seed, n in found.items()))

    folds.to_csv(out / "e2_folds.csv", index=False)
    per_attack.to_csv(out / "e2_attacks.csv", index=False)
    drifts.to_csv(out / "e2_drifts.csv", index=False)
    pd.concat(verdicts).to_parquet(out / "e2_alarms.parquet", index=False)
    pd.concat(normal_scores).to_parquet(out / "e2_normal_scores.parquet", index=False)
    print(f"\nWrote e2_tables.txt, e2_folds.csv, e2_attacks.csv, e2_drifts.csv, e2_alarms.parquet and "
          f"e2_normal_scores.parquet to {out}")


if __name__ == "__main__":
    main()
