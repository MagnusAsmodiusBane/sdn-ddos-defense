"""E6: how many labels does online learning need? E2's test again, with the labels the online
detectors get while testing released sooner or later, for more or fewer windows.

    uv run python experiments/e6_labels.py data/datasets/v1

The setup is E2's: every detector trains without UDP or low-rate attacks, then each held-out
seed is replayed in time order, so 10 of its 15 attacks are new. In E2 the online detectors got
labels for 20% of the test seed's windows, each 30 s late. Here the labels arrive 10, 30 or 60 s
after their windows, for 100%, 20% or 5% of them; in one more setting there are none, so the
online detectors learn nothing while testing, which shows what the labels add. E6 uses E2's
test rather than E1's because labels only matter for what a detector hasn't learned yet. The
batch forest, which never learns while testing, is scored once for reference.

One more detector shows how the online forest learns from those labels: the same forest with
its ADWIN drift detectors turned off, so no tree is ever replaced and the trees can only keep
growing. Each fold's count of drift detections while testing is kept too, and each held-out
seed's catch is shown on its own.

Writes to data/results/<dataset>/: e6_tables.txt (everything printed), e6_folds.csv (each
fold's scores and drift detections, for every detector and setting), e6_attacks.csv (each
attack's recall and delay) and e6_labels.png (new-attack windows caught and flash-crowd windows
flagged, for every setting).
"""
import argparse
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from experiments.e2_drift import known_and_new, prepare, training_windows  # noqa: E402
from ml.detectors import Forest, Online  # noqa: E402
from ml.plots import BLUE, INK, INK_2, add_titles  # noqa: E402  (sets the style too)
from ml.report import cell, printed_to  # noqa: E402
from ml.scoring import alarms, attack_by_attack, score  # noqa: E402

import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

SHARES = [1.0, 0.2, 0.05]  # the share of the test seed's windows that get a label
DELAYS = [10, 30, 60]      # how many seconds after its window each label arrives
SETTINGS = [(share, delay) for share in SHARES for delay in DELAYS] + [(0.0, None)]  # the last: no labels
E2_SETTING = (0.2, 30)
ONLINE = {"online": {"anomaly_score": False}, "online + anomaly": {"anomaly_score": True}}  # E2's, as Online(**...)
DRIFT_OFF = "online, drift detection off"
VARIANTS = {**ONLINE, DRIFT_OFF: {"anomaly_score": False, "drift_detection": False}}  # every online detector E6 runs


def setting_name(share, delay):
    if share == 0:
        return "none"
    return f"{share:.0%}, {delay} s late" + (" (E2)" if (share, delay) == E2_SETTING else "")


def setting_rows(folds, name, share, delay):
    """One detector's folds with one label setting."""
    mine = folds[(folds["detector"] == name) & (folds["label share"] == share)]
    return mine if delay is None else mine[mine["label delay"] == delay]


def grid(folds, name, column):
    """The mean of a column for one online detector over the folds: a table with a row for each
    share of windows labelled and a column for each delay, and the mean with no labels."""
    mine = folds[folds["detector"] == name]
    table = (mine[mine["label share"] > 0].groupby(["label share", "label delay"])[column].mean()
             .unstack("label delay").reindex(index=SHARES, columns=DELAYS))
    return table, mine.loc[mine["label share"] == 0, column].mean()


def by_seed(folds, name, column):
    """One online detector's column for each label setting (rows) and held-out seed (columns)."""
    table = pd.DataFrame({setting_name(share, delay): setting_rows(folds, name, share, delay)
                          .set_index("held_out_seed")[column] for share, delay in SETTINGS}).T
    table.columns = [f"seed {seed}" for seed in table.columns]
    return table


def row_cells(f):
    return (f"{cell(f['recall new'], 2):>13}{cell(f['missed new'], 1):>14}{cell(f['delay new'], 1):>13}"
            f"{cell(f['recall known'], 2):>14}{cell(f['crowd alarms'], 1, True):>15}"
            f"{cell(f['aftermath alarms'], 1, True):>16}")


def print_tables(folds, n_folds):
    n_new = int(folds["attacks new"].mean())
    header = (f"{'labels':<22}{'new caught':>13}{f'missed of {n_new}':>14}{'delay (s)':>13}{'known caught':>14}"
              f"{'flash crowd %':>15}{'after attack %':>16}")
    print(f"\nE2's test with other labels (mean ± standard deviation over {n_folds} folds). New attacks: UDP, "
          "and the stealth scenario's low-rate attacks.")
    for name in VARIANTS:
        print(f"\n{name}{' (the online forest, but no tree is ever replaced)' if name == DRIFT_OFF else ''}:")
        print(header)
        for share, delay in SETTINGS:
            print(f"{setting_name(share, delay):<22}" + row_cells(setting_rows(folds, name, share, delay)))
    print("\nforest (never learns while testing), for reference:")
    print(header)
    print(f"{'-':<22}" + row_cells(folds[folds["detector"] == "forest"]))

    print_grid(folds, VARIANTS, "recall new", "{:>12.2f}", "New-attack windows caught (mean over the folds), "
               "by share of windows labelled and how late:")
    print_grid(folds, ["online"], "drifts", "{:>12.1f}", "Drift detections while testing (mean per fold; online + "
               "anomaly's forest learns the same labels, so it has the same):")
    for name in ONLINE:
        print(f"\n{name}: new-attack windows caught (%), by held-out seed:")
        print(by_seed(folds, name, "recall new").mul(100).to_string(float_format=lambda v: f"{v:.0f}"))


def print_grid(folds, names, column, number, title):
    """A column's mean over the folds for each online detector named, by share of windows
    labelled and how late, and with no labels."""
    print(f"\n{title}")
    print(f"{'':<30}{'labelled':>10}" + "".join(f"{f'{d} s late':>12}" for d in DELAYS))
    for name in names:
        table, none = grid(folds, name, column)
        for i, share in enumerate(SHARES):
            print(f"{(name if i == 0 else ''):<30}{share:>10.0%}"
                  + "".join(number.format(table.loc[share, d]) for d in DELAYS))
        print(f"{'':<30}{'none':>10}" + number.format(none))


def plot(folds, path, n_folds):
    fig, axes = plt.subplots(1, len(ONLINE), figsize=(9.6, 4.3))
    top = add_titles(fig, "E6: how many labels does online learning need?",
                     f"Each cell: new-attack windows caught (large) and flash-crowd windows flagged (small), "
                     f"mean over {n_folds} held-out seeds.")
    cmap = LinearSegmentedColormap.from_list("more caught", ["#ffffff", BLUE])
    for ax, name in zip(axes, ONLINE):
        recall, none_recall = grid(folds, name, "recall new")
        crowd, none_crowd = grid(folds, name, "crowd alarms")
        ax.imshow(recall.to_numpy(dtype=float) * 100, cmap=cmap, vmin=0, vmax=100, aspect="auto")
        for i, share in enumerate(SHARES):
            for j, delay in enumerate(DELAYS):
                ax.text(j, i - 0.12, f"{recall.loc[share, delay]:.0%}", ha="center", va="center", fontsize=12,
                        color=INK)
                ax.text(j, i + 0.24, f"crowd {crowd.loc[share, delay]:.0%}", ha="center", va="center",
                        fontsize=7.5, color=INK)
        ax.set_xticks(range(len(DELAYS)), [f"{d} s" for d in DELAYS])
        ax.set_yticks(range(len(SHARES)), [f"{s:.0%}" for s in SHARES])
        ax.set_xlabel("how late each label arrives")
        ax.set_ylabel("windows labelled")
        ax.set_title(f"{name}\nno labels at all: {none_recall:.0%} caught, crowd {none_crowd:.0%}", pad=8)
        ax.grid(False)
        for spine in ax.spines.values():
            spine.set_visible(False)
    height = fig.get_figheight()
    fig.subplots_adjust(top=top - 0.6 / height, bottom=0.55 / height, left=0.09, right=0.98, wspace=0.3)
    fig.savefig(path, dpi=150)
    plt.close(fig)


def check_against_e2(folds, out):
    """E2's own setting should give exactly E2's scores for both online detectors."""
    e2_path = out / "e2_folds.csv"
    if not e2_path.exists():
        return
    e2 = pd.read_csv(e2_path).set_index(["detector", "held_out_seed"])
    same = True
    for name in ONLINE:
        mine = setting_rows(folds, name, *E2_SETTING).set_index("held_out_seed")
        for column in ("recall new", "recall known", "crowd alarms", "aftermath alarms"):
            same &= bool(np.allclose(mine[column], e2.loc[name, column].reindex(mine.index), rtol=0, atol=1e-12))
    print("Check: with E2's labels (20%, 30 s late), both online detectors score exactly as in E2." if same else
          "Note: with E2's labels, the online detectors don't score as in e2_folds.csv. If E2's results are older "
          "than the detectors, run experiments/e2_drift.py again.")


def run(dataset, switch, out):
    rows, periods, runs, stretches, run_attacks = prepare(dataset, switch)
    seeds = sorted(rows["seed"].unique())
    print(f"{len(runs)} runs, {len(rows):,} windows at s{switch}. E2's test, with {len(SETTINGS)} ways of giving the "
          f"online detectors labels while testing.\nLeaving out one of {len(seeds)} seeds at a time:", flush=True)
    folds, per_attack = [], []
    for held_out in seeds:
        began = time.time()
        train = training_windows(rows[rows["seed"] != held_out], stretches)
        test = rows[rows["seed"] == held_out]
        test_periods = {run: periods[run] for run in test["run"].unique()}
        test_attacks = {run: run_attacks[run] for run in test["run"].unique()}
        cases = [("forest", np.nan, np.nan, Forest(seed=int(held_out)))]
        cases += [(name, share, delay, Online(seed=int(held_out), label_delay=delay or 0.0, label_share=share,
                                              **settings))
                  for name, settings in VARIANTS.items() for share, delay in SETTINGS]
        for name, share, delay, detector in cases:
            alarm = alarms(detector.fit(train).predict(test), test)
            each = attack_by_attack(alarm, test, test_attacks)
            key = {"held_out_seed": held_out, "detector": name, "label share": share, "label delay": delay}
            drifts = len(detector.drifts) if isinstance(detector, Online) else np.nan  # while testing
            folds.append({**key, **score(alarm, test, test_periods), **known_and_new(alarm, test, each),
                          "drifts": drifts})
            per_attack += [{**key, "scenario": runs.loc[a["run"], "scenario"], **a} for a in each]
        print(f"  seed {held_out}: {len(cases)} runs of the detectors in {time.time() - began:.0f} s", flush=True)

    folds, per_attack = pd.DataFrame(folds), pd.DataFrame(per_attack)
    per_attack["labels"] = per_attack["labels"].str.join(", ")
    check_against_e2(folds, out)
    print_tables(folds, len(seeds))
    folds.to_csv(out / "e6_folds.csv", index=False)
    per_attack.to_csv(out / "e6_attacks.csv", index=False)
    plot(folds, out / "e6_labels.png", len(seeds))
    print(f"\nWrote e6_tables.txt, e6_folds.csv, e6_attacks.csv and e6_labels.png to {out}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset", type=Path, help="a folder of Parquet files from ml/dataset.py")
    parser.add_argument("--switch", type=int, default=1, help="the switch whose windows to use (default 1)")
    args = parser.parse_args()
    if not any(args.dataset.glob("*.parquet")):
        sys.exit(f"No Parquet files in {args.dataset}. Make them with ml/dataset.py first.")
    out = REPO / "data" / "results" / args.dataset.name
    with printed_to(out / "e6_tables.txt"):
        run(args.dataset, args.switch, out)


if __name__ == "__main__":
    main()
