"""Draw E2 for two held-out seeds: where the attacks were, which detectors raised alarms, and
the anomaly score against its cutoff.

    uv run python experiments/e2_plot.py data/datasets/v1
    uv run python experiments/e2_plot.py data/datasets/v1 --seeds 2 1

Reads E2's results from data/results/<dataset>/, so run experiments/e2_drift.py first. By
default draws the held-out seeds on which online + anomaly did best and worst on new attacks.
Each seed's runs are drawn back to back, in the order they were recorded. Writes
data/results/<dataset>/e2_timeline.png.
"""
import argparse
import csv
import sys
from pathlib import Path

import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from experiments.e2_drift import is_new  # noqa: E402
from ml.plots import AQUA, AXIS, BLUE, GRAY, INK, INK_2, ORANGE, add_titles  # noqa: E402  (sets the style too)
from ml.scoring import attacks, find_labels  # noqa: E402

import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402
from matplotlib.transforms import blended_transform_factory  # noqa: E402

LEARNERS = ["forest", "online", "online + anomaly"]  # top to bottom in the alarm strips
WINDOW_S = 2.0


def crowd_spans(labels_path):
    """The run's flash crowds as (start, end) seconds, with back-to-back stretches joined."""
    spans = []
    with open(labels_path, newline="") as f:
        for s in csv.DictReader(f):
            if s["tag"] != "flash_crowd":
                continue
            start, end = float(s["start_s"]), float(s["end_s"])
            if spans and spans[-1][1] == start:
                spans[-1] = (spans[-1][0], end)
            else:
                spans.append((start, end))
    return spans


def score_summary(scored, rows, cutoffs):
    """For each held-out seed: online + anomaly's cutoff, its median anomaly score in each kind
    of window, and the share of new-attack windows scored above the cutoff."""
    windows = scored.merge(rows[["run", "t", "label", "scenario"]], on=["run", "t"])
    new = [is_new(label, scenario) for label, scenario in zip(windows["label"], windows["scenario"])]
    windows["group"] = windows["kind"].where(windows["kind"] != "attack",
                                             ["new attack" if n else "known attack" for n in new])
    windows["seed"] = windows["run"].map(rows.groupby("run")["seed"].first())
    table = windows.groupby(["seed", "group"])["anomaly score"].median().unstack()
    table = table.reindex(columns=["calm", "crowd", "aftermath", "known attack", "new attack"])
    table.columns.name, table.index.name = None, "held-out seed"
    table.insert(0, "cutoff", cutoffs)
    above = windows[windows["group"] == "new attack"].assign(above=lambda d: d["anomaly score"] > d["seed"].map(cutoffs))
    table["new above cutoff"] = above.groupby("seed")["above"].mean()
    return table


def runs_back_to_back(rows):
    """The runs in the order they were recorded, each with where it starts on a shared time axis."""
    first_poll = rows.groupby("run")["time"].min().sort_values()
    offsets, start = {}, 0.0
    for run in first_poll.index:
        offsets[run] = start
        start += rows.loc[rows["run"] == run, "t"].max()
    return offsets, start


def draw_seed(score_ax, alarm_ax, seed, rows, verdicts, drifts, cutoff, recall_new, dataset):
    offsets, end = runs_back_to_back(rows)
    scenario = rows.groupby("run")["scenario"].first()
    on_top = blended_transform_factory(score_ax.transData, score_ax.transAxes)
    for run, offset in offsets.items():
        labels = find_labels(dataset, run)
        for a in attacks(labels):
            new = any(is_new(label, scenario[run]) for label in a["labels"])
            for ax in (score_ax, alarm_ax):
                ax.axvspan(offset + a["start"], offset + a["end"], color=ORANGE if new else GRAY,
                           alpha=0.22 if new else 0.25, lw=0)
        for start, stop in crowd_spans(labels):
            for ax in (score_ax, alarm_ax):
                ax.axvspan(offset + start, offset + stop, color=AQUA, alpha=0.18, lw=0)
        if offset > 0:
            for ax in (score_ax, alarm_ax):
                ax.axvline(offset, color=AXIS, lw=0.8)
        score_ax.text(offset + 6, 1.0, scenario[run], transform=on_top, va="bottom", fontsize=7.5, color=INK_2)

    verdicts = verdicts.assign(x=verdicts["run"].map(offsets) + verdicts["t"]).sort_values("x")
    scored = verdicts[verdicts["detector"] == "online + anomaly"]
    for run in offsets:  # one line per run, so runs aren't joined across the gap between them
        part = scored[scored["run"] == run]
        score_ax.plot(part["x"], part["anomaly score"], color=BLUE, lw=0.9, solid_joinstyle="round")
    score_ax.axhline(cutoff, color=INK, lw=0.9, ls=(0, (4, 3)))
    lowest = scored["anomaly score"].min()
    score_ax.set_ylim(max(0.0, min(lowest, cutoff) - 0.05), 1.0)
    score_ax.set_ylabel("anomaly score")
    score_ax.set_title(f"Held-out seed {seed}: online + anomaly caught {recall_new:.0%} of new-attack windows "
                       f"(cutoff {cutoff:.2f})", pad=14)
    score_ax.grid(axis="x", visible=False)
    score_ax.tick_params(labelbottom=False)

    rows_top_down = LEARNERS + ["drift (ADWIN)"]  # both online detectors share one forest, so one drift row
    for name in LEARNERS:
        row = len(rows_top_down) - 1 - rows_top_down.index(name)
        mine = verdicts[(verdicts["detector"] == name) & verdicts["alarm"]]
        alarm_ax.broken_barh([(x - WINDOW_S, WINDOW_S) for x in mine["x"]], (row - 0.32, 0.64), color=INK, lw=0)
    found = drifts[drifts["detector"] == "online"]
    alarm_ax.plot(found["run"].map(offsets) + found["t"], [0] * len(found), ls="none", marker="v", ms=5, color=INK_2)
    alarm_ax.set_yticks(range(len(rows_top_down)), list(reversed(rows_top_down)))
    alarm_ax.set_ylim(-0.6, len(rows_top_down) - 0.4)
    alarm_ax.grid(False)
    alarm_ax.set_xlim(0, end)
    alarm_ax.set_xlabel("seconds, the seed's runs back to back")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset", type=Path, help="the folder of Parquet files E2 ran on")
    parser.add_argument("--seeds", type=int, nargs="+", help="held-out seeds to draw (default: best and worst)")
    parser.add_argument("--switch", type=int, default=1, help="the switch E2 used (default 1)")
    args = parser.parse_args()
    out = REPO / "data" / "results" / args.dataset.name
    if not all((out / f).exists() for f in ("e2_alarms.parquet", "e2_folds.csv", "e2_drifts.csv")):
        sys.exit(f"No E2 results with drift alarms in {out}. Run experiments/e2_drift.py on this dataset first.")
    verdicts = pd.read_parquet(out / "e2_alarms.parquet")
    folds, drifts = pd.read_csv(out / "e2_folds.csv"), pd.read_csv(out / "e2_drifts.csv")
    rows = pd.read_parquet(args.dataset)
    rows = rows[rows["dpid"] == args.switch]
    mine = folds[folds["detector"] == "online + anomaly"].set_index("held_out_seed")
    seeds = args.seeds or list(dict.fromkeys([mine["recall new"].idxmax(), mine["recall new"].idxmin()]))
    unknown = set(seeds) - set(mine.index)
    if unknown:
        sys.exit(f"E2 has no held-out seed {', '.join(map(str, sorted(unknown)))}")
    scored = verdicts[verdicts["detector"] == "online + anomaly"]
    print("Online + anomaly's anomaly score: its cutoff, the median score in each kind of window, "
          "and the share of new-attack windows above the cutoff, by held-out seed:")
    print(score_summary(scored, rows, mine["cutoff"]).round(2).to_string())

    fig = plt.figure(figsize=(11, 3.4 * len(seeds) + 1.2))
    top = add_titles(fig, "E2: attacks the detectors never trained on",
                     "Each held-out seed's runs back to back. Top: online + anomaly's anomaly score and its "
                     "cutoff. Bottom: the windows on which each detector raised an alarm.")
    handles = [Patch(color=ORANGE, alpha=0.4, lw=0, label="new attack (UDP, or low-rate)"),
               Patch(color=GRAY, alpha=0.45, lw=0, label="SYN or ICMP flood, seen in training"),
               Patch(color=AQUA, alpha=0.35, lw=0, label="flash crowd"),
               Line2D([], [], color=BLUE, lw=1.2, label="anomaly score"),
               Line2D([], [], color=INK, lw=0.9, ls=(0, (4, 3)), label="cutoff"),
               Patch(color=INK, lw=0, label="alarm"),
               Line2D([], [], ls="none", marker="v", ms=5, color=INK_2, label="drift found (ADWIN)")]
    height = fig.get_figheight()
    fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(0.015, top), ncol=7, frameon=False,
               fontsize=7.5, handlelength=1.6, columnspacing=1.4)
    grid = fig.add_gridspec(len(seeds), 1, top=top - 0.75 / height, bottom=0.55 / height, left=0.125, right=0.98,
                            hspace=0.42)
    for i, seed in enumerate(seeds):
        inner = grid[i].subgridspec(2, 1, height_ratios=[1.6, 1.15], hspace=0.08)
        score_ax = fig.add_subplot(inner[0])
        alarm_ax = fig.add_subplot(inner[1], sharex=score_ax)
        seed_runs = rows[rows["seed"] == seed]
        draw_seed(score_ax, alarm_ax, seed, seed_runs, verdicts[verdicts["run"].isin(seed_runs["run"].unique())],
                  drifts[drifts["held_out_seed"] == seed], mine.loc[seed, "cutoff"], mine.loc[seed, "recall new"],
                  args.dataset)
    path = out / "e2_timeline.png"
    fig.savefig(path, dpi=150)
    print(f"Wrote {path} (held-out seeds {', '.join(map(str, seeds))})")


if __name__ == "__main__":
    main()
