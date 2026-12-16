"""Make the fixtures for tests/test_recorded.py from a run the controller recorded.

    uv run python tests/make_fixtures.py data/runs/<run> data/recordings/<file>.jsonl

Start the controller with --record data/recordings/<file>.jsonl before the run.
For each kind of stretch in the run's labels.csv (normal, each attack, the flash
crowd) this takes two consecutive polls of one switch (s1, the core, by default)
from the middle of the longest such stretch, with the feature row the
controller stored for them, and writes tests/fixtures/<kind>.json.gz.
"""
import argparse
import csv
import gzip
import json
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from controller.store import FEATURE_COLUMNS  # noqa: E402

SHOW = [  # (column, heading, decimals) for the table of what each fixture holds
    ("pkts_per_s", "pkt/s", 0), ("active_flows", "rules", 0), ("new_flows_per_s", "new/s", 1),
    ("packet_ins_per_s", "pkt-in/s", 1), ("median_pkts_per_flow", "pkt/rule", 0),
    ("two_way_share", "2-way", 2), ("top_src_share", "top src", 2), ("new_src_entropy", "new src", 2),
    ("new_dst_entropy", "new dst", 2), ("tcp_share", "tcp", 2), ("udp_share", "udp", 2),
]


def kind_of(stretch):
    """normal, syn_flood, udp_flood, icmp_flood, flash_crowd, or a mix like syn_flood_and_flash_crowd."""
    parts = [] if stretch["label"] == "normal" else [stretch["label"].replace("+", "_") + "_flood"]
    if stretch["tag"]:
        parts.append(stretch["tag"])
    return "_and_".join(parts) or "normal"


def read_polls(recording, dpid, start, end):
    """The recorded polls of one switch between two times, in order."""
    polls, broken = [], 0
    with open(recording) as f:
        for line in f:
            try:
                snapshot = json.loads(line)
            except json.JSONDecodeError:
                broken += 1  # e.g. a line cut short when the controller stopped
                continue
            if snapshot["dpid"] == dpid and start <= snapshot["time"] <= end:
                polls.append(snapshot)
    if broken:
        print(f"Skipped {broken} unreadable line(s) in {recording}")
    return sorted(polls, key=lambda p: p["time"])


def write_fixture(path, fixture):
    # mtime=0 keeps the file the same when its contents are, so git sees no change
    with open(path, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as f:
        f.write(json.dumps(fixture, separators=(",", ":")).encode())


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("run", type=Path, help="the run's folder, in data/runs")
    parser.add_argument("recording", type=Path, help="the file the controller's --record option wrote")
    parser.add_argument("--db", type=Path, default=REPO / "data" / "telemetry.sqlite")
    parser.add_argument("--switch", type=int, default=1, help="the switch to take polls from (default 1)")
    parser.add_argument("--out", type=Path, default=REPO / "tests" / "fixtures")
    args = parser.parse_args()

    for path in (args.run / "run.json", args.run / "labels.csv", args.recording, args.db):
        if not path.exists():
            sys.exit(f"{path} is missing")
    meta = json.loads((args.run / "run.json").read_text())
    start, end = meta["start_time"], meta["end_time"]
    with open(args.run / "labels.csv", newline="") as f:
        stretches = [{**s, "start": float(s["start_time"]), "end": float(s["end_time"])}
                     for s in csv.DictReader(f)]

    polls = read_polls(args.recording, args.switch, start - 10, end + 10)
    db = sqlite3.connect(args.db)
    stored = {round(row[0], 6): dict(zip(FEATURE_COLUMNS, row)) for row in db.execute(
        f"SELECT {', '.join(FEATURE_COLUMNS)} FROM features WHERE dpid = ? AND time BETWEEN ? AND ?",
        (args.switch, start - 10, end + 10))}
    pairs = []  # consecutive polls, with the row the controller stored for them
    for prev, curr in zip(polls, polls[1:]):
        row = stored.get(round(curr["time"], 6))
        if row and abs(row["interval"] - (curr["time"] - prev["time"])) < 1e-6:
            pairs.append((prev, curr, row))
    if not pairs:
        sys.exit(f"Found {len(polls)} recorded polls of s{args.switch} in this run and {len(stored)} stored "
                 "rows, but no poll with its row. Was the controller recording during this run, "
                 "with this database?")

    groups = {}
    for stretch in stretches:
        groups.setdefault(kind_of(stretch), []).append(stretch)
    args.out.mkdir(parents=True, exist_ok=True)
    print(f"From {len(polls)} recorded polls of s{args.switch} in {args.run.name}:\n")
    print(f"{'fixture':<13}{'seconds':>12}{'KB':>6}" + "".join(f"{name:>9}" for _, name, _ in SHOW))
    for kind, group in groups.items():
        stretch = max(group, key=lambda s: s["end"] - s["start"])  # the longest; the first if tied
        middle = (stretch["start"] + stretch["end"]) / 2
        inside = [pair for pair in pairs
                  if stretch["start"] <= pair[0]["time"] and pair[1]["time"] <= stretch["end"]]
        if not inside:
            print(f"{kind:<13} skipped: no two polls in a row in {stretch['start_s']}-{stretch['end_s']} s")
            continue
        prev, curr, row = min(inside, key=lambda p: abs((p[0]["time"] + p[1]["time"]) / 2 - middle))
        seconds = [round(prev["time"] - start, 1), round(curr["time"] - start, 1)]
        path = args.out / f"{kind}.json.gz"
        write_fixture(path, {"kind": kind, "run": args.run.name, "switch": args.switch, "seconds": seconds,
                             "prev": prev, "curr": curr, "stored": row})
        cells = "".join(f"{row[column]:>9.{decimals}f}" for column, _, decimals in SHOW)
        window = f"{seconds[0]:g}-{seconds[1]:g}"
        print(f"{kind:<13}{window:>12}{path.stat().st_size / 1024:>6.0f}{cells}")
    try:
        where = args.out.resolve().relative_to(Path.cwd())
    except ValueError:
        where = args.out
    print(f"\nWritten to {where}")


if __name__ == "__main__":
    main()
