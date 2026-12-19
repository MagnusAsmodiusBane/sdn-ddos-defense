"""E1: which detector works best? All four, each tested on seeds it never trained on.

    uv run python experiments/e1_detectors.py data/datasets/v1

Leave one seed out: train on 4 seeds and test on the 5th, 5 times over, so every run is
tested once by detectors that never saw it; the tables show the mean and standard deviation
over the folds. The online detectors learn from every training label first; on the test
seed they get 20% of the labels, 30 s late. Uses one switch: s1, the core, which carries
every attack.

Writes to data/results/<dataset>/: e1_folds.csv and e1_by_attack.csv (each fold's scores)
and e1_alarms.parquet (every detector's verdict on every window).
"""
import argparse
import sys
import time
from pathlib import Path

import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from ml.detectors import make_detectors  # noqa: E402
from ml.scoring import alarms, load_windows, recall_by_attack, score  # noqa: E402


def cell(values, decimals, percent=False):
    """Mean ± standard deviation over the folds that have a value ('-' if none do)."""
    values = values.dropna() * (100 if percent else 1)
    if values.empty:
        return "-"
    if len(values) == 1:
        return f"{values.mean():.{decimals}f}"
    return f"{values.mean():.{decimals}f} ± {values.std():.{decimals}f}"


def print_tables(folds, by_attack, n_folds, attacks_per_fold):
    names = list(dict.fromkeys(folds["detector"]))
    print(f"\nFinding attacks (mean ± standard deviation over {n_folds} folds):")
    print(f"{'detector':<18}{'recall':>14}{'precision':>14}{'F1':>14}{'delay (s)':>14}"
          f"{f'missed of {attacks_per_fold}':>16}")
    for name in names:
        f = folds[folds["detector"] == name]
        print(f"{name:<18}{cell(f['recall'], 2):>14}{cell(f['precision'], 2):>14}{cell(f['f1'], 2):>14}"
              f"{cell(f['delay s'], 1):>14}{cell(f['missed'], 1):>16}")
    print("\nAlarms with no attack going on, as % of windows:")
    print(f"{'detector':<18}{'calm':>14}{'flash crowd':>14}{'after attack':>14}")
    for name in names:
        f = folds[folds["detector"] == name]
        print(f"{name:<18}{cell(f['calm alarms'], 1, True):>14}{cell(f['crowd alarms'], 1, True):>14}"
              f"{cell(f['aftermath alarms'], 1, True):>14}")
    kinds = [c for c in by_attack.columns if c not in ("detector", "held_out_seed")]
    print("\nRecall by kind of attack (mean over folds):")
    print(f"{'detector':<18}" + "".join(f"{k:>13}" for k in kinds))
    for name in names:
        f = by_attack[by_attack["detector"] == name]
        print(f"{name:<18}" + "".join(f"{f[k].mean():>13.2f}" if f[k].notna().any() else f"{'-':>13}"
                                      for k in kinds))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset", type=Path, help="a folder of Parquet files from ml/dataset.py")
    parser.add_argument("--switch", type=int, default=1, help="the switch whose windows to use (default 1)")
    args = parser.parse_args()
    if not any(args.dataset.glob("*.parquet")):
        sys.exit(f"No Parquet files in {args.dataset}. Make them with ml/dataset.py first.")

    rows, periods = load_windows(args.dataset, args.switch)
    seeds = sorted(rows["seed"].unique())
    if len(seeds) < 2:
        sys.exit("Leaving one seed out needs runs with at least 2 different seeds")
    kinds = rows["kind"].value_counts()
    print(f"{rows['run'].nunique()} runs, {len(rows):,} windows at s{args.switch}: "
          + ", ".join(f"{k} {kinds.get(k, 0):,}" for k in ("attack", "calm", "crowd", "aftermath", "straddle")))
    print(f"{sum(len(p) for p in periods.values())} attacks in all. Leaving out one of {len(seeds)} seeds "
          "at a time:", flush=True)

    folds, by_attack, verdicts = [], [], []
    for held_out in seeds:
        train, test = rows[rows["seed"] != held_out], rows[rows["seed"] == held_out]
        test_periods = {run: periods[run] for run in test["run"].unique()}
        timings = []
        for detector in make_detectors(seed=int(held_out)):
            began = time.time()
            flags = detector.fit(train).predict(test)
            alarm = alarms(flags, test)
            timings.append(f"{detector.name} {time.time() - began:.0f} s")
            folds.append({"held_out_seed": held_out, "detector": detector.name,
                          **score(alarm, test, test_periods)})
            by_attack.append({"held_out_seed": held_out, "detector": detector.name,
                              **recall_by_attack(alarm, test)})
            verdicts.append(pd.DataFrame({"run": test["run"], "t": test["t"], "kind": test["kind"],
                                          "detector": detector.name, "flag": flags, "alarm": alarm}))
        print(f"  seed {held_out}: " + ", ".join(timings), flush=True)

    folds, by_attack = pd.DataFrame(folds), pd.DataFrame(by_attack)
    attacks_per_fold = int(folds["attacks"].mean())
    print_tables(folds, by_attack, len(seeds), attacks_per_fold)

    out = REPO / "data" / "results" / args.dataset.name
    out.mkdir(parents=True, exist_ok=True)
    folds.to_csv(out / "e1_folds.csv", index=False)
    by_attack.to_csv(out / "e1_by_attack.csv", index=False)
    pd.concat(verdicts).to_parquet(out / "e1_alarms.parquet", index=False)
    print(f"\nWrote e1_folds.csv, e1_by_attack.csv and e1_alarms.parquet to {out}")


if __name__ == "__main__":
    main()
