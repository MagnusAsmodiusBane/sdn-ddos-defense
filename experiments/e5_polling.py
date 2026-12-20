"""E5: how often should the controller poll? The full defense polling every 1, 2 and 5 s.

    uv run python experiments/e5_polling.py data/runs/e5-poll1 data/runs/e5-poll2 data/runs/e5-poll5

The same scenario and seeds with the controller polling the switches at different intervals,
everything else the same: targeted blocking, the packet-in cap, and the blocker's memory in
seconds. Polling more often judges shorter windows. An alarm needs two flagged windows in a row,
so it can come sooner, but each window holds fewer packets, and the controller asks every switch
for every rule's counters more often. One row per poll interval, as the mean over its runs:
  - how fast: seconds from each attack's start to the first alarm, and to the first block of one
    of its hosts; the share of the steady web clients' requests that succeeded during attacks,
    in all and in the attack that hurt them most
  - what it costs: seconds of alarm with no attack going on, per run; the controller's mean CPU
    use while calm, and during the attack that loaded it most; the most rules on all switches at
    once
Then E4's tables, part by part, with one column per poll interval (experiments/e4_mitigation.py
measures both).

Writes to data/results/e5/: e5_tables.txt (everything printed) and e5_parts.csv (one row per run
and part).
"""
import argparse
import json
import sqlite3
import sys
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from experiments.e4_mitigation import describe, measure_all, print_tables, runs_in  # noqa: E402
from ml.report import printed_to  # noqa: E402


def summary(parts):
    """One row per poll interval, from E4's parts (one row per run and part)."""
    rows = []
    for poll, mine in parts.groupby("poll", sort=True):
        attacks = mine[mine["kind"] == "attack"]
        by_attack = attacks.groupby("part", sort=False)  # each attack's mean over the runs
        web, cpu = by_attack["web_ok"].mean().dropna(), by_attack["mean_cpu_pct"].mean().dropna()
        rows.append({
            "poll": poll, "runs": mine["run"].nunique(),
            "alarm_after_s": attacks["alarm_after_s"].mean(), "block_after_s": attacks["block_after_s"].mean(),
            "web_ok": attacks["web_ok"].mean(),
            "worst_attack": web.idxmin() if len(web) else "-", "worst_web_ok": web.min() if len(web) else np.nan,
            "quiet_alarm_s": mine[mine["kind"] != "attack"].groupby("run")["alarm_s"].sum().mean(),
            "calm_cpu_pct": mine.loc[mine["kind"] == "calm", "mean_cpu_pct"].mean(),
            "busiest_attack": cpu.idxmax() if len(cpu) else "-", "busiest_cpu_pct": cpu.max() if len(cpu) else np.nan,
            "most_rules": mine.groupby("run")["most_rules"].max().mean()})
    return pd.DataFrame(rows)


def shown(value, fmt):
    return "-" if pd.isna(value) else fmt.format(value)


def print_summary(table):
    print("\nHow fast (mean over runs):")
    print(f"{'polling every':<15}{'runs':>5}{'first alarm':>13}{'first block':>13}{'web requests ok':>17}"
          f"  {'the attack that hurt web most'}")
    print(f"{'':<15}{'':>5}{'after, s':>13}{'after, s':>13}{'during attacks':>17}")
    for r in table.itertuples(index=False):
        print(f"{f'{r.poll:g} s':<15}{r.runs:>5}{shown(r.alarm_after_s, '{:.1f}'):>13}"
              f"{shown(r.block_after_s, '{:.1f}'):>13}{shown(r.web_ok, '{:.0%}'):>17}"
              f"  {r.worst_attack}: {shown(r.worst_web_ok, '{:.0%}')}")
    print("\nWhat it costs (mean over runs):")
    print(f"{'polling every':<15}{'alarm with no attack':>22}{'controller CPU, % of one core':^36}{'most rules':>12}")
    print(f"{'':<15}{'going on, s per run':>22}{'calm':>8}  {'in the busiest attack':<26}{'at once':>12}")
    for r in table.itertuples(index=False):
        busiest = f"{shown(r.busiest_cpu_pct, '{:.0f}')} ({r.busiest_attack})"
        print(f"{f'{r.poll:g} s':<15}{shown(r.quiet_alarm_s, '{:.1f}'):>22}{shown(r.calm_cpu_pct, '{:.0f}'):>8}  "
              f"{busiest:<26}{shown(r.most_rules, '{:,.0f}'):>12}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", type=Path, nargs="+", help="batch folders or run folders")
    parser.add_argument("--db", type=Path, default=REPO / "data" / "telemetry.sqlite")
    args = parser.parse_args()
    runs = [(run, json.loads((run / "run.json").read_text())) for run in runs_in(args.paths)]
    if not runs:
        sys.exit("No runs found: give batch folders, or folders with a run.json")
    db = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    out = REPO / "data" / "results" / "e5"
    with printed_to(out / "e5_tables.txt"):
        describe(runs, db)
        parts = measure_all(runs, db)
        if parts.empty:
            sys.exit("None of the runs could be measured")
        print_summary(summary(parts))
        print("\nPart by part, as E4 shows it, a column per poll interval:")
        by_poll = parts.sort_values("poll", kind="stable")
        print_tables(by_poll.assign(arm=by_poll["poll"].map("every {:g} s".format)))
        parts.to_csv(out / "e5_parts.csv", index=False)
        print(f"\nEach run's numbers: {out / 'e5_parts.csv'}")


if __name__ == "__main__":
    main()
