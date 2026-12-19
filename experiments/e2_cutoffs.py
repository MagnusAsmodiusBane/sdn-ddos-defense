"""Replay E2's online + anomaly detector with other cutoffs for its anomaly score: does any
cutoff catch the new attacks without raising alarms on flash crowds?

    uv run python experiments/e2_cutoffs.py data/datasets/v1

Online + anomaly flags a window when its online forest does or when its anomaly score is above
the cutoff, and nothing it learns depends on the cutoff. So its alarms for any cutoff follow
exactly from E2's saved results, without running the detectors again; the script first checks
that E2's own cutoff gives back E2's alarms. A rule sets each fold's cutoff at a percentile of
the anomaly scores of the training windows labelled normal: all of them, as E2 first did, or
all but those in the 10 s after an attack, while its leftover rules are still in the tables.
E2 now uses the second, at the 99th percentile.

Reads E2's results from data/results/<dataset>/, so run experiments/e2_drift.py first, and
writes there: e2_cutoffs.txt (everything printed), e2_cutoffs.csv (each rule's results for
each held-out seed) and e2_cutoffs.png (each seed's trade-off as the cutoff moves).
"""
import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from experiments.e2_drift import is_new  # noqa: E402
from ml.plots import BLUE, INK, INK_2, add_titles  # noqa: E402  (sets the style too)
from ml.report import cell, printed_to  # noqa: E402
from ml.scoring import alarms  # noqa: E402

import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402

PERCENTILES = [90, 95, 97.5, 99, 99.5, 99.9]
E2_RULE, E2_PERCENTILE = "no aftermath", 99  # the rule the online detector uses (ml/detectors.py)
RULES = {"all": "all training windows labelled normal",
         "no aftermath": "the same, leaving out the 10 s after each attack"}
GROUPS = {"new attack": "new attacks", "known attack": "known attacks", "crowd": "flash crowds",
          "calm": "calm", "aftermath": "after attack"}
KIND_NAMES = {"calm": "calm", "crowd": "flash crowd", "aftermath": "in the 10 s after an attack"}


def seed_windows(verdicts, rows):
    """Every test window, in E2's order: its held-out seed, its group (new attack, known attack,
    crowd, calm, aftermath or straddle), the online forest's flag, the anomaly score, and
    online + anomaly's alarm in E2."""
    online = verdicts.loc[verdicts["detector"] == "online", ["run", "t", "kind", "flag"]]
    scored = verdicts.loc[verdicts["detector"] == "online + anomaly", ["run", "t", "anomaly score", "alarm"]]
    windows = (online.merge(scored, on=["run", "t"]).merge(rows[["run", "t", "seed", "label", "scenario"]],
                                                          on=["run", "t"])
               .rename(columns={"flag": "online flag", "anomaly score": "score", "alarm": "e2 alarm"}))
    new = np.array([is_new(label, scenario) for label, scenario in zip(windows["label"], windows["scenario"])])
    windows["group"] = np.where(windows["kind"] == "attack", np.where(new, "new attack", "known attack"),
                                windows["kind"])
    return windows


def replay(windows, cutoff):
    """Online + anomaly's alarms with this cutoff: a flag from the online forest or a score above
    the cutoff, in two windows in a row of one run."""
    return alarms(windows["online flag"].to_numpy() | (windows["score"].to_numpy() > cutoff), windows)


def rates(windows, alarm):
    """The share of windows with an alarm, in each group."""
    group = windows["group"].to_numpy()
    return {g: alarm[group == g].mean() if (group == g).any() else np.nan for g in GROUPS}


def calibration(normal, rule):
    """The training windows a rule sets the cutoff from."""
    return normal if rule == "all" else normal[normal["kind"] != "aftermath"]


def print_tables(results, normal, seeds):
    print(f"\nOnline + anomaly with other cutoffs: % of windows with an alarm (mean ± standard deviation over "
          f"{len(seeds)} held-out seeds)")
    header = f"{'percentile':<14}{'cutoff':>14}" + "".join(f"{name:>15}" for name in GROUPS.values())
    for rule, source in RULES.items():
        print(f"\nCutoff at a percentile of the anomaly scores of {source}:")
        print(header)
        for p in PERCENTILES:
            r = results[(results["rule"] == rule) & (results["percentile"] == p)]
            name = f"{p:g}" + (" (E2)" if rule == E2_RULE and p == E2_PERCENTILE else "")
            print(f"{name:<14}{cell(r['cutoff'], 2):>14}" + "".join(f"{cell(r[g], 0, True):>15}" for g in GROUPS))
    alone = results[results["rule"] == "online forest alone"]
    print("\nWithout the anomaly score (the online forest alone):")
    print(header)
    print(f"{'-':<14}{'-':>14}" + "".join(f"{cell(alone[g], 0, True):>15}" for g in GROUPS))

    print("\nNew-attack windows caught / flash-crowd windows with an alarm (%), by held-out seed:")
    print(f"{'rule':<15}{'percentile':<12}" + "".join(f"{'seed ' + str(s):>12}" for s in seeds))
    for rule in RULES:
        for p in PERCENTILES:
            r = results[(results["rule"] == rule) & (results["percentile"] == p)].set_index("held_out_seed")
            cells = [f"{r.loc[s, 'new attack']:.0%} / {r.loc[s, 'crowd']:.0%}" for s in seeds]
            print(f"{rule:<15}{p:<12g}" + "".join(f"{c:>12}" for c in cells))

    print("\nWhich training windows score above each cutoff (all normal windows), over all the seeds:")
    print(f"{'percentile':<12}{'windows':>9}" + "".join(f"{name:>15}" for name in ("calm", "flash crowd", "after attack")))
    for p in PERCENTILES:
        above = pd.concat([g[g["score"] > np.quantile(g["score"], p / 100)]
                           for _, g in normal.groupby("held_out_seed")])
        shares = above["kind"].value_counts(normalize=True)
        print(f"{p:<12g}{len(above):>9}" + "".join(f"{shares.get(k, 0):>15.0%}" for k in KIND_NAMES))


def plot(curves, results, seeds, path):
    fig, axes = plt.subplots(1, len(seeds), figsize=(2.15 * len(seeds) + 0.7, 3.6), sharex=True, sharey=True,
                             squeeze=False)
    axes = axes[0]
    top = add_titles(fig, "E2 replayed with other cutoffs for the anomaly score",
                     "Each line: one held-out seed, traced by moving online + anomaly's cutoff. "
                     "Dots: cutoffs set at percentiles of the normal training windows' scores.")
    for ax, seed in zip(axes, seeds):
        curve = curves[seed]
        ax.plot(curve["crowd"] * 100, curve["new attack"] * 100, color=BLUE, lw=1.2, solid_joinstyle="round")
        mine = results[results["held_out_seed"] == seed]
        for rule, marker in (("all", "o"), ("no aftermath", "s")):
            r = mine[mine["rule"] == rule]
            ax.plot(r["crowd"] * 100, r["new attack"] * 100, ls="none", marker=marker, ms=4.5,
                    mfc="white", mec=INK_2, mew=0.9)
        e2 = mine[(mine["rule"] == E2_RULE) & (mine["percentile"] == E2_PERCENTILE)]
        ax.plot(e2["crowd"] * 100, e2["new attack"] * 100, ls="none", marker="s", ms=5.5, color=INK)
        ax.set_title(f"held-out seed {seed}")
        ax.set_xlim(-4, 104)
        ax.set_ylim(-4, 104)
        ax.set_xticks([0, 50, 100])
        ax.set_yticks([0, 25, 50, 75, 100])
    axes[0].set_ylabel("new-attack windows caught (%)")
    fig.text(0.53, 0.12 / fig.get_figheight(), "flash-crowd windows with an alarm (%)", ha="center", color=INK_2)
    handles = [Line2D([], [], color=BLUE, lw=1.2, label="every cutoff"),
               Line2D([], [], ls="none", marker="o", ms=4.5, mfc="white", mec=INK_2,
                      label="percentile of all normal windows"),
               Line2D([], [], ls="none", marker="s", ms=4.5, mfc="white", mec=INK_2,
                      label="percentile without the 10 s after attacks"),
               Line2D([], [], ls="none", marker="s", ms=5.5, color=INK,
                      label="E2's cutoff: the 99th, without the 10 s after attacks")]
    height = fig.get_figheight()
    fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(0.015, top), ncol=4, frameon=False,
               fontsize=7.5, handlelength=1.6, columnspacing=1.4)
    fig.subplots_adjust(top=top - 0.75 / height, bottom=0.62 / height, left=0.07, right=0.99, wspace=0.12)
    fig.savefig(path, dpi=150)
    plt.close(fig)


def run(dataset, switch, out):
    verdicts = pd.read_parquet(out / "e2_alarms.parquet")
    normal = pd.read_parquet(out / "e2_normal_scores.parquet")
    rows = pd.read_parquet(dataset)
    windows = seed_windows(verdicts, rows[rows["dpid"] == switch])
    seeds = sorted(windows["seed"].unique())
    if not normal["kind"].isin(list(KIND_NAMES)).all():
        sys.exit("Some of the scores the cutoffs come from aren't from normal windows: run experiments/e2_drift.py again.")

    kinds = normal["kind"].value_counts(normalize=True)
    print(f"Each fold's cutoff comes from about {normal.groupby('held_out_seed').size().mean():.0f} training windows "
          "labelled normal: " + ", ".join(f"{kinds.get(k, 0):.0%} {name}" for k, name in KIND_NAMES.items()) + ".")
    results, curves = [], {}
    for seed in seeds:
        mine = windows[windows["seed"] == seed]
        scores = normal[normal["held_out_seed"] == seed]
        e2_cutoff = np.quantile(calibration(scores, E2_RULE)["score"], E2_PERCENTILE / 100)
        if not np.array_equal(replay(mine, e2_cutoff), mine["e2 alarm"]):
            sys.exit(f"Replaying held-out seed {seed} at E2's cutoff doesn't give E2's alarms, so the replay is wrong.")
        results.append({"held_out_seed": seed, "rule": "online forest alone", "percentile": np.nan,
                        "cutoff": np.inf, **rates(mine, replay(mine, np.inf))})
        for rule in RULES:
            for p in PERCENTILES:
                cutoff = np.quantile(calibration(scores, rule)["score"], p / 100)
                results.append({"held_out_seed": seed, "rule": rule, "percentile": p, "cutoff": cutoff,
                                **rates(mine, replay(mine, cutoff))})
        grid = np.linspace(mine["score"].min() - 0.01, mine["score"].max() + 0.01, 300)
        curves[seed] = pd.DataFrame([{"cutoff": c, **rates(mine, replay(mine, c))} for c in grid])
    print("Check: replaying each held-out seed at E2's own cutoff gives back E2's alarms exactly.")

    results = pd.DataFrame(results)
    print_tables(results, normal, seeds)
    results.to_csv(out / "e2_cutoffs.csv", index=False)
    plot(curves, results, seeds, out / "e2_cutoffs.png")
    print(f"\nWrote e2_cutoffs.txt, e2_cutoffs.csv and e2_cutoffs.png to {out}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset", type=Path, help="the folder of Parquet files E2 ran on")
    parser.add_argument("--switch", type=int, default=1, help="the switch E2 used (default 1)")
    args = parser.parse_args()
    out = REPO / "data" / "results" / args.dataset.name
    if not all((out / f).exists() for f in ("e2_alarms.parquet", "e2_normal_scores.parquet")):
        sys.exit(f"No E2 results with the cutoffs' scores in {out}. Run experiments/e2_drift.py on this dataset first.")
    with printed_to(out / "e2_cutoffs.txt"):
        run(args.dataset, args.switch, out)


if __name__ == "__main__":
    main()
