"""Turn runs into labelled data: one Parquet file per run, for training and plots.

    uv run python ml/dataset.py data/runs/smoke-seed1-20261216-091500
    uv run python ml/dataset.py data/runs/*        # every run

A run's feature rows (one per switch per poll) come from the controller's SQLite
database, and the run's labels.csv says what was going on when. Each run goes to
data/datasets/<run>.parquet, with these columns besides the stored ones:
    run, scenario, seed   where the row came from
    stretch               which line of labels.csv the row falls in (0 = the first)
    t                     seconds from the start of the run to the end of the row's window
    label                 what was going on in the middle of the row's window:
                          normal, syn, udp or icmp (two attacks at once: syn+udp)
    attack                True unless the label is normal
    attack_share          how much of the row's window had an attack going on, 0 to 1:
                          rows that straddle an attack's start or end fall in between
    flash_crowd           True during a flash crowd: busy, but not an attack
pandas.read_parquet("data/datasets") reads every run back as one table.

For one run it also checks the polls (rows per switch, late polls) and prints
the averages of a few features at one switch (s1, the core) in each stretch.
For several runs it prints a line per run and the totals (--details for more).
"""
import argparse
import csv
import json
import sqlite3
import sys
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from controller.store import FEATURE_COLUMNS  # noqa: E402

INTEGERS = ["dpid", "busiest_port", "active_flows"]  # SQLite gives back every number as a float
SHOW = [  # (column, heading, decimals) for the table of averages per stretch
    ("pkts_per_s", "pkt/s", 0), ("avg_pkt_size", "pkt B", 0), ("active_flows", "rules", 0),
    ("new_flows_per_s", "new/s", 1),
    ("packet_ins_per_s", "pktin/s", 1), ("new_src_entropy", "new src", 2), ("top_src_share", "top src", 2),
    ("two_way_share", "2-way", 2), ("udp_share", "udp", 2), ("controller_cpu", "cpu", 2),
]


def shown(path):
    """A path as the user would type it: relative to the current folder, if possible."""
    try:
        return str(Path(path).resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def read_stretches(run):
    with open(run / "labels.csv", newline="") as f:
        return [{**s, "start": float(s["start_time"]), "end": float(s["end_time"])}
                for s in csv.DictReader(f)]


def read_rows(db, stretches):
    """The stored rows whose window has its middle inside the run's timeline."""
    query = (f"SELECT {', '.join(FEATURE_COLUMNS)} FROM features "
             "WHERE time - interval / 2 >= ? AND time - interval / 2 < ? ORDER BY time, dpid")
    found = db.execute(query, (stretches[0]["start"], stretches[-1]["end"])).fetchall()
    return pd.DataFrame(found, columns=FEATURE_COLUMNS)


def add_labels(rows, stretches):
    """Add the label columns: each row gets the stretch its window's middle falls in."""
    starts = np.array([s["start"] for s in stretches])
    middles = (rows["time"] - rows["interval"] / 2).to_numpy()
    rows.insert(0, "stretch", np.searchsorted(starts, middles, side="right") - 1)
    rows["label"] = [stretches[i]["label"] for i in rows["stretch"]]
    rows["attack"] = rows["label"] != "normal"
    attacks = [(s["start"], s["end"]) for s in stretches if s["label"] != "normal"]
    rows["attack_share"] = [sum(max(0.0, min(hi, b) - max(lo, a)) for a, b in attacks) / (hi - lo)
                            for lo, hi in zip(rows["time"] - rows["interval"], rows["time"])]
    rows["flash_crowd"] = [bool(stretches[i]["tag"]) for i in rows["stretch"]]


def report(rows, stretches, switch):
    counts = rows.groupby("dpid").size()
    print("Rows per switch: " + ", ".join(f"s{dpid} {n}" for dpid, n in counts.items()))
    usual = rows["interval"].median()
    late = rows[rows["interval"] > 1.5 * usual]
    print(f"Time between polls: {rows['interval'].mean():.2f} s on average, "
          f"{rows['interval'].max():.1f} s at most")
    if len(late):
        where = ", ".join(f"s{r.dpid} at {r.t:.0f} s" for r in late.head(8).itertuples())
        print(f"{len(late)} late poll(s), over {1.5 * usual:.1f} s after the one before: {where}"
              + (" ..." if len(late) > 8 else ""))

    labels = rows.groupby("label").size()
    print("Labels: " + ", ".join(f"{label} {n}" for label, n in labels.items())
          + f" rows; {rows['flash_crowd'].sum()} during a flash crowd, "
          + f"{straddling(rows)} straddling an attack's start or end")

    mine = rows[rows["dpid"] == switch]
    print(f"\nAverages at s{switch} in each stretch:")
    print(f"{'seconds':>11}  {'what was happening':<22}{'rows':>5}" + "".join(f"{h:>8}" for _, h, _ in SHOW))
    for i, s in enumerate(stretches):
        inside = mine[mine["stretch"] == i]
        what = s["label"] + (" + flash crowd" if s["tag"] else "")
        cells = "".join(f"{inside[c].mean():>8.{d}f}" if len(inside) else f"{'-':>8}" for c, _, d in SHOW)
        print(f"{s['start_s']:>5}-{s['end_s']:<5}  {what:<22}{len(inside):>5}{cells}")


def load_run(run, db):
    """The run's rows with their labels, its stretches and its scenario; or why it can't be exported."""
    for name in ("run.json", "labels.csv"):
        if not (run / name).exists():
            return f"no {name} (was the run stopped early?)"
    meta = json.loads((run / "run.json").read_text())
    scenario = meta["scenario"]
    stretches = read_stretches(run)
    rows = read_rows(db, stretches)
    if rows.empty:
        return "the database has no rows from it (was the controller running, with this database?)"
    rows[INTEGERS] = rows[INTEGERS].round().astype("int64")
    add_labels(rows, stretches)
    rows.insert(0, "run", run.name)
    rows.insert(1, "scenario", scenario["name"])
    rows.insert(2, "seed", scenario["seed"])
    rows.insert(4, "t", rows["time"] - meta["start_time"])
    return rows, stretches, scenario


def late_polls(rows):
    return int((rows["interval"] > 1.5 * rows["interval"].median()).sum())


def straddling(rows):
    return int(rows["attack_share"].between(0, 1, inclusive="neither").sum())


def print_totals(tables, tried, out):
    if not tables:
        print(f"\nNone of the {tried} runs could be exported.")
        return
    rows = pd.concat(tables)
    print(f"\n{len(tables)} of {tried} runs exported to {shown(out)}: {len(rows):,} rows")
    labels = rows.groupby("label").size().sort_values(ascending=False)
    print("Rows by label: " + ", ".join(f"{label} {n:,}" for label, n in labels.items())
          + f"; {rows['flash_crowd'].sum():,} of all rows during a flash crowd")
    scenarios = rows.groupby("scenario").size()
    print("Rows by scenario: " + ", ".join(f"{name} {n:,}" for name, n in scenarios.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("runs", type=Path, nargs="+", help="run folders, in data/runs")
    parser.add_argument("--db", type=Path, default=REPO / "data" / "telemetry.sqlite")
    parser.add_argument("--out", type=Path, default=REPO / "data" / "datasets")
    parser.add_argument("--switch", type=int, default=1, help="the switch the table of averages is for")
    parser.add_argument("--details", action="store_true", help="the full report for each run, not a line")
    args = parser.parse_args()
    if not args.db.exists():
        sys.exit(f"{args.db} doesn't exist")
    db = sqlite3.connect(args.db)  # only read, so the controller can keep writing to it
    args.out.mkdir(parents=True, exist_ok=True)
    runs = [run for run in args.runs if run.is_dir()]
    details = args.details or len(runs) == 1
    if not details:
        print(f"Exporting {len(runs)} runs to {shown(args.out)}:")
        print(f"  {'run':<36}{'rows':>6}{'late polls':>12}{'attack':>8}{'flash crowd':>13}{'straddling':>12}")
    tables = []
    for run in runs:
        found = load_run(run, db)
        if isinstance(found, str):
            print(f"\n== {run.name}\nSkipped: {found}" if details else f"  {run.name:<36}skipped: {found}")
            continue
        rows, stretches, scenario = found
        path = args.out / f"{run.name}.parquet"
        rows.to_parquet(path, index=False)
        tables.append(rows)
        if details:
            print(f"\n== {run.name}\nScenario {scenario['name']}, seed {scenario['seed']}, "
                  f"{scenario['duration']} s")
            report(rows, stretches, args.switch)
            print(f"\nWrote {shown(path)}: {len(rows)} rows, {len(rows.columns)} columns")
        else:
            print(f"  {run.name:<36}{len(rows):>6}{late_polls(rows):>12}{int(rows['attack'].sum()):>8}"
                  f"{int(rows['flash_crowd'].sum()):>13}{straddling(rows):>12}")
    if len(runs) > 1:
        print_totals(tables, len(runs), args.out)


if __name__ == "__main__":
    main()
