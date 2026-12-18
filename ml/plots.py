"""Plot a dataset's features, to see which of them tell attack windows from normal ones.

    uv run python ml/plots.py data/datasets/v1
    uv run python ml/plots.py data/datasets/v1 --switch 5

Uses one switch (s1, the core, by default), and leaves out rows that straddle an
attack's start or end. Writes PNG files to data/plots/<dataset>/:
    timeline_<run>.png   six features through the first run of each scenario, attacks shaded
    distributions.png    every feature's spread in each kind of window: normal, flash crowd,
                         SYN, UDP and ICMP flood (rows with two attacks at once left out)
    separation.png       how well each feature alone tells attack windows from the rest (AUC)
and prints the separation table, so the numbers are in the terminal too.

AUC: pick an attack window and a non-attack window at random; the AUC is how often the
feature is higher in the attack window. 1: always higher; 0: always lower; 0.5: no help.
"""
import argparse
import csv
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # write files; no window
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402
from matplotlib.ticker import FuncFormatter, NullFormatter  # noqa: E402

REPO = Path(__file__).resolve().parent.parent

# Colors from the charting palette: text, chrome, slot 1-3 hues and a neutral gray
INK, INK_2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
BLUE, ORANGE, AQUA, GRAY, MID = "#257de0", "#f47230", "#00b894", "#9c9c9c", "#efefef"
RED = "#ec4647"

FEATURES = {  # column: (name on the plots, log scale?)
    "pkts_per_s": ("packets/s", True),
    "bytes_per_s": ("bytes/s", True),
    "avg_pkt_size": ("average packet size (bytes)", False),
    "drops_per_s": ("drops/s", True),
    "busiest_port_share": ("busiest port's share of packets", False),
    "active_flows": ("rules", True),
    "new_flows_per_s": ("new rules/s", True),
    "packet_ins_per_s": ("packet-ins/s", True),
    "median_pkts_per_flow": ("median packets per rule", True),
    "two_way_share": ("share of packets with replies", False),
    "src_entropy": ("source entropy (bits)", False),
    "dst_entropy": ("destination entropy (bits)", False),
    "new_src_entropy": ("new rules' source entropy (bits)", False),
    "new_dst_entropy": ("new rules' destination entropy (bits)", False),
    "top_src_share": ("top source's share of packets", False),
    "tcp_share": ("TCP share", False),
    "udp_share": ("UDP share", False),
    "icmp_share": ("ICMP share", False),
}
TIMELINE = ["pkts_per_s", "avg_pkt_size", "two_way_share", "top_src_share", "udp_share", "new_src_entropy"]
KINDS = ["normal", "flash crowd", "syn", "udp", "icmp"]  # kinds of window, in plotting order
KIND_NAMES = {"normal": "normal", "flash crowd": "crowd", "syn": "SYN", "udp": "UDP", "icmp": "ICMP"}
COLUMNS = {"syn": "SYN", "udp": "UDP", "icmp": "ICMP", "all": "all", "stealth": "stealth"}

plt.rcParams.update({
    "font.size": 8.5, "axes.titlesize": 9, "axes.titleweight": "normal", "axes.titlelocation": "left",
    "axes.edgecolor": AXIS, "axes.labelcolor": INK_2, "axes.linewidth": 0.6, "text.color": INK,
    "xtick.color": INK_2, "ytick.color": INK_2, "xtick.major.size": 0, "ytick.major.size": 0,
    "xtick.minor.size": 0, "ytick.minor.size": 0,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "axes.axisbelow": True,
    "grid.color": GRID, "grid.linewidth": 0.5, "figure.facecolor": "white", "savefig.facecolor": "white",
})
LOG_TICKS = FuncFormatter(lambda v, _: f"{v:,.0f}")


def add_titles(fig, title, subtitle, x=0.02):
    """Title and subtitle at fixed distances from the top. Returns the top of the space left for plots."""
    height = fig.get_figheight()
    fig.text(x, 1 - 0.15 / height, title, fontsize=11, color=INK, va="top")
    fig.text(x, 1 - 0.42 / height, subtitle, fontsize=8.5, color=INK_2, va="top")
    return 1 - 0.65 / height


def log_axis(ax, lowest, highest):
    """A log scale up to the next power of ten, so the highest values have a labelled tick above
    them: from the decade below the lowest value, or from 0 if it goes below 10."""
    top = 10 ** np.ceil(np.log10(max(highest * 1.05, 10)))
    if lowest >= 10:
        ax.set_yscale("log")
        ax.set_ylim(10 ** np.floor(np.log10(lowest)), top)
    else:
        ax.set_yscale("symlog", linthresh=10)  # linear from 0 to 10, logarithmic above
        ax.set_ylim(0, top)
    ax.yaxis.set_major_formatter(LOG_TICKS)
    ax.yaxis.set_minor_formatter(NullFormatter())


def window_kind(rows):
    """normal, flash crowd, syn, udp, icmp, or two at once."""
    return np.select([rows["label"].str.contains("+", regex=False), rows["label"] != "normal",
                      rows["flash_crowd"]],
                     ["two at once", rows["label"], "flash crowd"], "normal")


def auc(positive, negative):
    """How often a random positive value beats a random negative one (ties count half)."""
    if len(positive) == 0 or len(negative) == 0:
        return np.nan
    ranks = pd.concat([positive, negative], ignore_index=True).rank(method="average")
    return (ranks.iloc[:len(positive)].sum() - len(positive) * (len(positive) + 1) / 2) / (
        len(positive) * len(negative))


def separation(rows):
    """AUC per feature (rows) and per kind of attack (columns), against windows with no attack."""
    calm = rows[~rows["attack"]]
    stealth = rows[rows["scenario"] == "stealth"]
    groups = {"syn": (rows[rows["kind"] == "syn"], calm), "udp": (rows[rows["kind"] == "udp"], calm),
              "icmp": (rows[rows["kind"] == "icmp"], calm), "all": (rows[rows["attack"]], calm),
              "stealth": (stealth[stealth["attack"]], stealth[~stealth["attack"]])}
    return pd.DataFrame({column: {f: auc(pos[f], neg[f]) for f in FEATURES}
                         for column, (pos, neg) in groups.items()})


def find_labels(dataset, run):
    """The run's labels.csv: in data/runs/<dataset name>/, or anywhere under data/runs."""
    path = REPO / "data" / "runs" / dataset.name / run / "labels.csv"
    return path if path.exists() else next((REPO / "data" / "runs").glob(f"**/{run}/labels.csv"), None)


def plot_timeline(rows, dataset, run, switch, out):
    mine = rows[rows["run"] == run].sort_values("t")
    labels = find_labels(dataset, run)
    fig, axes = plt.subplots(len(TIMELINE), 1, figsize=(10, 1.35 * len(TIMELINE) + 0.9), sharex=True)
    first = mine.iloc[0]
    top = add_titles(fig, f"{first['scenario']} scenario, seed {first['seed']}, at s{switch}",
                     "Each point covers the 2 s before it. Orange: an attack; aqua: a flash crowd.")
    stretches = []
    if labels:
        with open(labels, newline="") as f:
            stretches = [s for s in csv.DictReader(f) if s["label"] != "normal" or s["tag"]]
    else:
        print(f"No labels.csv found for {run}, so its timeline has no shading")
    for ax, column in zip(axes, TIMELINE):
        name, log = FEATURES[column]
        for s in stretches:
            a, b = float(s["start_s"]), float(s["end_s"])
            ax.axvspan(a, b, color=ORANGE if s["label"] != "normal" else AQUA, alpha=0.12, lw=0)
        ax.plot(mine["t"], mine[column], color=BLUE, lw=1.0, solid_joinstyle="round", solid_capstyle="round")
        ax.set_title(name, color=INK_2, pad=3)
        if log:
            log_axis(ax, mine[column].min(), mine[column].max())
        ax.grid(axis="x", visible=False)
    for s in stretches:  # name each shaded stretch once, above the first panel
        a, b = float(s["start_s"]), float(s["end_s"])
        name = s["label"].upper() if s["label"] != "normal" else "crowd"
        if s["label"] != "normal" and s["tag"]:
            name += "+crowd"
        axes[0].annotate(name, xy=((a + b) / 2, 1.0), xycoords=("data", "axes fraction"), xytext=(0, 12),
                         textcoords="offset points", ha="center", va="bottom", fontsize=7.5, color=INK_2)
    axes[-1].set_xlabel("seconds into the run")
    axes[-1].set_xlim(0, mine["t"].max())
    fig.tight_layout(rect=(0, 0, 1, top), h_pad=1.0)
    path = out / f"timeline_{run}.png"
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def plot_distributions(rows, switch, out):
    shown = rows[rows["kind"].isin(KINDS)]
    fig, axes = plt.subplots(4, 5, figsize=(15, 11))
    top = add_titles(fig, f"Each feature in each kind of window, at s{switch}",
                     "Dot: median. Thick bar: the middle half of the windows. Thin line: 10th to 90th "
                     "percentile. Gray: no attack; blue: an attack.")
    for ax in axes.flat[len(FEATURES):]:
        ax.set_visible(False)
    for ax, (column, (name, log)) in zip(axes.flat, FEATURES.items()):
        lowest, highest = np.inf, 0
        for x, kind in enumerate(KINDS):
            values = shown.loc[shown["kind"] == kind, column]
            if values.empty:
                continue
            p10, p25, p50, p75, p90 = np.percentile(values, [10, 25, 50, 75, 90])
            lowest, highest = min(lowest, p10), max(highest, p90)
            color = GRAY if kind in ("normal", "flash crowd") else BLUE
            ax.plot([x, x], [p10, p90], color=color, lw=1.0, solid_capstyle="round")
            ax.plot([x, x], [p25, p75], color=color, lw=4.0, solid_capstyle="round")
            ax.plot(x, p50, "o", color=color, ms=4.5, mec="white", mew=1.0)
        ax.set_title(name, color=INK_2, pad=4)
        ax.set_xticks(range(len(KINDS)), [KIND_NAMES[k] for k in KINDS], fontsize=7.5)
        ax.set_xlim(-0.6, len(KINDS) - 0.4)
        ax.grid(axis="x", visible=False)
        if log and np.isfinite(lowest):
            log_axis(ax, lowest, highest)
    fig.tight_layout(rect=(0, 0, 1, top), h_pad=1.8, w_pad=1.5)
    path = out / "distributions.png"
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def plot_separation(table, switch, out):
    cmap = LinearSegmentedColormap.from_list("lower_or_higher", [RED, MID, BLUE])
    fig, ax = plt.subplots(figsize=(6.4, 8.0))
    image = ax.imshow(table.to_numpy(dtype=float), cmap=cmap, vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(table.columns)), [COLUMNS[c] for c in table.columns])
    ax.set_yticks(range(len(table.index)), [FEATURES[f][0] for f in table.index])
    ax.xaxis.tick_top()
    ax.grid(False)
    for spine in ax.spines.values():
        spine.set_visible(False)
    for (i, j), value in np.ndenumerate(table.to_numpy(dtype=float)):
        if not np.isnan(value):
            ax.text(j, i, f"{value:.2f}", ha="center", va="center", fontsize=8,
                    color="white" if abs(value - 0.5) > 0.3 else INK)
    stealth = " Stealth: its attacks against its own calm windows." if "stealth" in table.columns else ""
    top = add_titles(fig, f"How well each feature alone spots attack windows, at s{switch} (AUC)",
                     "Each attack against windows with no attack." + stealth)
    bar = fig.colorbar(image, ax=ax, orientation="horizontal", shrink=0.7, pad=0.03, aspect=30,
                       ticks=[0, 0.5, 1])
    bar.ax.set_xticklabels(["0: lower in attacks", "0.5: no help", "1: higher in attacks"], fontsize=7.5,
                           color=INK_2)
    bar.outline.set_visible(False)
    fig.tight_layout(rect=(0, 0, 1, top))
    path = out / "separation.png"
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def print_separation(table, rows):
    print("\nHow well each feature alone tells attack windows from the rest (AUC: 1 = always higher in")
    print("attack windows, 0 = always lower, 0.5 = no help)."
          + (" Stealth: its attacks against its calm windows." if "stealth" in table.columns else ""))
    print(f"{'feature':<38}" + "".join(f"{COLUMNS[c]:>9}" for c in table.columns))
    for feature, values in table.iterrows():
        print(f"{FEATURES[feature][0]:<38}" + "".join(f"{'-':>9}" if np.isnan(v) else f"{v:>9.2f}"
                                                     for v in values))
    print("\nBest single features (furthest from 0.5):")
    for column in table.columns:
        best = (table[column] - 0.5).abs().sort_values(ascending=False).head(3)
        if best.notna().any():
            print(f"  {COLUMNS[column]:<8} " + ", ".join(f"{FEATURES[f][0]} {table.loc[f, column]:.2f}"
                                                         for f in best.index))
    counts = rows["kind"].value_counts()
    print("\nRows used: " + ", ".join(f"{kind} {counts.get(kind, 0):,}" for kind in [*KINDS, "two at once"])
          + " (two at once counts in all, not in SYN or UDP)")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset", type=Path, help="a folder of Parquet files from ml/dataset.py")
    parser.add_argument("--switch", type=int, default=1, help="the switch to plot (default 1, the core)")
    parser.add_argument("--out", type=Path, help="where to write the PNGs (default data/plots/<dataset>)")
    args = parser.parse_args()
    if not any(args.dataset.glob("*.parquet")):
        sys.exit(f"No Parquet files in {args.dataset}. Make them with ml/dataset.py first.")
    out = args.out or REPO / "data" / "plots" / args.dataset.name
    out.mkdir(parents=True, exist_ok=True)

    rows = pd.read_parquet(args.dataset)
    rows = rows[(rows["dpid"] == args.switch) & ~rows["attack_share"].between(0, 1, inclusive="neither")]
    if rows.empty:
        sys.exit(f"No rows from s{args.switch} in {args.dataset}")
    rows = rows.assign(kind=window_kind(rows))
    print(f"{rows['run'].nunique()} runs, {len(rows):,} rows from s{args.switch}")

    written = []
    for scenario in sorted(rows["scenario"].unique()):
        first_run = rows[rows["scenario"] == scenario].sort_values(["seed", "run"])["run"].iloc[0]
        written.append(plot_timeline(rows, args.dataset, first_run, args.switch, out))
    written.append(plot_distributions(rows, args.switch, out))
    table = separation(rows).dropna(axis=1, how="all")  # e.g. no stealth runs: no stealth column
    written.append(plot_separation(table, args.switch, out))
    print_separation(table, rows)
    print("\nWrote " + ", ".join(path.name for path in written) + f" to {out}")


if __name__ == "__main__":
    main()
