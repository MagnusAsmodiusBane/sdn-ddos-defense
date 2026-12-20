"""E4: does mitigation help normal users? The same scenarios with no defense and with one.

    uv run python experiments/e4_mitigation.py data/runs/e4-none data/runs/e4-block

Give batch folders, or run folders. Each run is matched with the controller settings in
force when it started (data/telemetry.sqlite keeps them), so its arm is what the
controller really did, whatever the folder is called. For each part of the scenario
(calm, each attack, the flash crowd, and the 10 s after each attack) the tables show,
as the mean over each arm's runs. A flash crowd's part leaves out any attack inside it,
and the 10 s after one: those are parts of their own, as the live check counts them.

  - web: the share of the steady web clients' requests that succeeded, and the 95th
    percentile time of those that did
  - UDP: the share of UDP requests answered
  - bulk: the bulk transfer's throughput, as its receiving end measured it
  - alarms: seconds from an attack's start to the first alarm; seconds of alarm elsewhere
  - blocks: seconds from an attack's start to the first block of one of its hosts; blocks
    of hosts that weren't attacking (bystanders); and normal requests that failed while
    their host was blocked
  - the controller: the most rules on all switches at once, and its mean and highest CPU use

Writes to data/results/e4/: e4_tables.txt (everything printed) and e4_parts.csv (one row
per run and part).
"""
import argparse
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from controller.store import SESSION_COLUMNS  # noqa: E402
from ml.dataset import read_stretches  # noqa: E402
from ml.live_check import blocks, host_ip  # noqa: E402
from ml.report import printed_to  # noqa: E402
from ml.scoring import AFTERMATH_S  # noqa: E402

REQUEST_COLUMNS = ["host", "t", "ok", "latency_ms"]
FIRST_MEMORY = 15  # the calm polls a host's usual rate came from until E3, before sessions recorded it
FIRST_POLL = 2.0  # seconds between polls until E5 (dataset v1, E1-E4): an arm's name says when a run polled otherwise


def runs_in(paths):
    """The run folders among paths, and inside the batch folders among them."""
    for path in paths:
        if (path / "run.json").exists():
            yield path
        else:
            yield from sorted(p for p in path.iterdir() if (p / "run.json").exists())


def settings_at(db, when):
    """The controller's settings in force at a time (its last start before then), or None. A setting
    the database's sessions are older than is None."""
    have = {row[1] for row in db.execute("PRAGMA table_info(sessions)")}  # none: no sessions table yet
    columns = [c for c in SESSION_COLUMNS if c in have]
    if not columns:
        return None
    row = db.execute(f"SELECT {', '.join(columns)} FROM sessions WHERE time <= ? ORDER BY time DESC LIMIT 1",
                     (when,)).fetchone()
    return {**dict.fromkeys(SESSION_COLUMNS), **dict(zip(columns, row))} if row else None


def arm(settings):
    """A short name for what the controller did."""
    if settings is None:
        return "unknown"
    poll = settings.get("poll") or FIRST_POLL
    done = [settings["respond"]] if settings["respond"] else []
    if done:  # blocking: and how far back a host's usual rate looked, 15 polls before sessions recorded it
        done[0] += f", {(settings.get('usual_polls') or FIRST_MEMORY) * poll:g} s memory"
    if settings["packet_in_cap"]:
        done.append(f"cap {settings['packet_in_cap']:g}")
    return ((" + ".join(done) or "no defense") + ("" if settings["model"] else ", no detector")
            + ("" if poll == FIRST_POLL else f", polling every {poll:g} s"))


def subtract(intervals, holes):
    """The parts of the intervals outside every hole."""
    pieces = list(intervals)
    for h0, h1 in holes:
        pieces = [p for a, b in pieces for p in ((a, min(b, h0)), (max(a, h1), b)) if p[1] > p[0]]
    return pieces


def overlap(intervals, holes):
    """The parts of the intervals inside a hole."""
    return [(max(a, h0), min(b, h1)) for a, b in intervals for h0, h1 in holes if min(b, h1) > max(a, h0)]


def parts_of(scenario, stretches, t0):
    """The scenario's parts: (name, [(start, end) in s from the start], event). Normal traffic splits
    into calm, first, and the AFTERMATH_S after each attack, last, as ml/scoring.py splits it. A flash
    crowd is its normal traffic alone: an attack inside it, and the seconds after, belong to those."""
    normal = [(s["start"] - t0, s["end"] - t0) for s in stretches if s["label"] == "normal" and not s["tag"]]
    crowded = [(s["start"] - t0, s["end"] - t0) for s in stretches if s["label"] == "normal" and s["tag"]]
    events = scenario.get("events") or []
    after = [(e["end"], e["end"] + AFTERMATH_S) for e in events if "attack" in e]
    names = [e.get("attack", "flash crowd") for e in events]
    repeated = Counter(names)
    return ([("calm", subtract(normal, after), None)]
            + [(name + (f" {e['start']}-{e['end']} s" if repeated[name] > 1 else ""),
                [(e["start"], e["end"])] if "attack" in e
                else subtract(overlap(crowded, [(e["start"], e["end"])]), after), e)
               for name, e in zip(names, events)]
            + [("after an attack", sorted(overlap(normal + crowded, after)), None)])


def inside(t, intervals):
    """Which of the times fall in any of the intervals."""
    t = np.asarray(t, dtype=float)
    return np.any([(t >= a) & (t < b) for a, b in intervals], axis=0) if intervals else np.zeros(len(t), bool)


def host_name(ip):
    """A lab host's name from its IP address, as topology/lab.py numbers them."""
    last = ip.rsplit(".", 1)[-1]
    return {"100": "web", "101": "udpsvc"}.get(last, f"h{last}")


def requests(run, pattern, t0):
    """The requests logged by the normal clients matching pattern (traffic/normal.py), as REQUEST_COLUMNS."""
    found = []
    for path in sorted(run.glob(pattern)):
        logged = pd.read_csv(path)
        if not logged.empty:  # http_h1.csv, or http_h1_at280.csv for a flash-crowd client
            found.append(pd.DataFrame({"host": path.stem.split("_")[1], "t": logged["time"] - t0,
                                       "ok": logged["outcome"] == "ok", "latency_ms": logged["latency_ms"]}))
    return pd.concat(found, ignore_index=True) if found else pd.DataFrame(columns=REQUEST_COLUMNS)


def bulk_spans(run, t0):
    """What each bulk transfer's receiving end got, second by second: (start, end, bytes), s from the start."""
    spans = []
    for path in sorted(run.glob("normal/bulk_*.json")):
        try:
            data = json.loads(path.read_text())
            side = data.get("server_output_json") or data  # the receiving end, when iperf3 got its report
            began = side["start"]["timestamp"]["timesecs"] - t0
            spans += [(began + i["sum"]["start"], began + i["sum"]["end"], i["sum"]["bytes"])
                      for i in side["intervals"]]
        except (OSError, ValueError, KeyError, TypeError):
            continue  # a transfer that never ran, or broke off
    return spans


def mbps(spans, intervals):
    """Throughput over the intervals, adding up every transfer; NaN with none."""
    if not spans or not intervals:
        return np.nan
    got = sum(n * max(0.0, min(e, b) - max(s, a)) / (e - s) for s, e, n in spans if e > s for a, b in intervals)
    return got * 8 / 1e6 / sum(b - a for a, b in intervals)


def share_ok(found):
    return found["ok"].mean() if len(found) else np.nan


def p95_ok(found):
    ok = found.loc[found["ok"], "latency_ms"]
    return float(np.percentile(ok, 95)) if len(ok) else np.nan


def measure_run(run, db):
    """One dict per part of the run, or a reason it can't be used."""
    if not (run / "labels.csv").exists():
        return "no labels.csv (was the run stopped early?)"
    meta = json.loads((run / "run.json").read_text())
    scenario, t0 = meta["scenario"], meta["start_time"]
    settings = settings_at(db, t0)
    web = requests(run, "normal/http_*.csv", t0)
    udp = requests(run, "normal/udp_*.csv", t0)
    everyone = pd.concat([web, udp, requests(run, "flash/http_*.csv", t0)], ignore_index=True)
    spans = bulk_spans(run, t0)
    alarms = np.array([t for (t,) in db.execute("SELECT time FROM detections WHERE alarm = 1 AND time >= ? "
                                                 "AND time < ?", (t0, t0 + scenario["duration"]))]) - t0
    polls = pd.DataFrame(db.execute("SELECT time, active_flows, controller_cpu FROM features WHERE time >= ? "
                                    "AND time < ?", (t0, t0 + scenario["duration"])).fetchall(),
                         columns=["time", "rules", "cpu"])
    polls["t"] = polls["time"] - t0
    blocked = blocks(db, t0, scenario["duration"], scenario)
    lost = []  # the times of normal requests that failed while their host was blocked
    for b in blocked.itertuples():
        ended = scenario["duration"] if np.isnan(b.lifted) else b.lifted
        theirs = everyone[(everyone["host"] == host_name(b.ip)) & (everyone["t"] >= b.at) & (everyone["t"] < ended)]
        lost += theirs.loc[~theirs["ok"], "t"].tolist()

    found, poll = [], (settings or {}).get("poll") or FIRST_POLL
    for name, intervals, event in parts_of(scenario, read_stretches(run), t0):
        kind = "attack" if event and "attack" in event else "flash crowd" if event else name
        row = {"run": run.name, "scenario": scenario["name"], "seed": scenario["seed"], "arm": arm(settings),
               "poll": poll, "part": name, "kind": kind}
        w, u = web[inside(web["t"], intervals)], udp[inside(udp["t"], intervals)]
        row.update(web_ok=share_ok(w), web_p95_ms=p95_ok(w), web_requests=len(w), udp_ok=share_ok(u),
                   udp_requests=len(u), bulk_mbps=mbps(spans, intervals))
        if event and "attack" in event:
            start, end = event["start"], event["end"]
            late = [t - start for t in alarms if start <= t <= end + AFTERMATH_S]
            row["alarm_after_s"] = min(late) if late else np.nan
            theirs = blocked[blocked["ip"].isin({host_ip(h) for h in event["from"]})
                             & (blocked["at"] >= start) & (blocked["at"] <= end + AFTERMATH_S)]
            row["block_after_s"] = theirs["at"].min() - start if len(theirs) else np.nan
        else:
            row["alarm_s"] = int(inside(alarms, intervals).sum()) * poll  # each alarm window covers a poll
        row["bystander_blocks"] = int(((blocked["who"] == "bystander") & inside(blocked["at"], intervals)).sum())
        row["lost_requests"] = int(inside(lost, intervals).sum())
        p = polls[inside(polls["t"], intervals)]
        row["most_rules"] = p.groupby((p["t"] / poll).round())["rules"].sum().max()
        row["mean_cpu_pct"] = p["cpu"].mean() * 100 if len(p) else np.nan  # each poll's CPU covers its interval
        row["top_cpu_pct"] = p["cpu"].max() * 100 if len(p) else np.nan
        found.append(row)
    return found


TABLES = [  # (title, column, format)
    ("Steady web clients' requests that succeeded", "web_ok", lambda v: f"{v:.0%}"),
    ("95th percentile time of those that succeeded, ms", "web_p95_ms", lambda v: f"{v:.0f}"),
    ("UDP requests answered", "udp_ok", lambda v: f"{v:.0%}"),
    ("Bulk transfer, Mbps, as received", "bulk_mbps", lambda v: f"{v:.1f}"),
    ("Seconds from an attack's start to the first alarm", "alarm_after_s", lambda v: f"{v:.1f}"),
    ("Seconds of alarm with no attack going on", "alarm_s", lambda v: f"{v:.1f}"),
    ("Seconds from an attack's start to the first block of one of its hosts", "block_after_s",
     lambda v: f"{v:.1f}"),
    ("Blocks of bystanders", "bystander_blocks", lambda v: f"{v:.1f}"),
    ("Normal requests that failed while their host was blocked", "lost_requests", lambda v: f"{v:.1f}"),
    ("Most rules on all switches at once", "most_rules", lambda v: f"{v:,.0f}"),
    ("The controller's mean CPU use, % of one core", "mean_cpu_pct", lambda v: f"{v:.0f}"),
    ("The controller's highest CPU use, % of one core", "top_cpu_pct", lambda v: f"{v:.0f}"),
]


def print_tables(parts):
    arms = list(dict.fromkeys(parts["arm"]))
    names = list(dict.fromkeys(parts["part"]))
    width = max(16, *(len(a) + 2 for a in arms))
    for title, column, fmt in TABLES:
        if column not in parts or parts[column].isna().all():
            continue
        print(f"\n{title} (mean over runs):")
        print(f"{'':<22}" + "".join(f"{a:>{width}}" for a in arms))
        for name in names:
            values = [parts.loc[(parts["arm"] == a) & (parts["part"] == name), column].dropna() for a in arms]
            if all(v.empty for v in values):
                continue
            print(f"{name:<22}" + "".join(f"{(fmt(v.mean()) if len(v) else '-'):>{width}}" for v in values))


def measure_all(runs, db):
    """Every run's parts, one row each, saying which runs can't be used and why."""
    parts = []
    for run, _ in runs:
        found = measure_run(run, db)
        if isinstance(found, str):
            print(f"skipping {run.name}: {found}")
        else:
            parts += found
    return pd.DataFrame(parts)


def describe(runs, db):
    """Who the runs are, arm by arm, and the scenario's parts."""
    by_arm = {}
    for run, meta in runs:
        settings = settings_at(db, meta["start_time"])
        by_arm.setdefault(arm(settings), []).append((run, meta, settings))
    for name, members in by_arm.items():
        seeds = ", ".join(f"{m['scenario']['name']} seed {m['scenario']['seed']}" for _, m, _ in members)
        print(f"{name}: {len(members)} runs ({seeds})")
        models = {s["model"] for _, _, s in members if s}
        if len(models) > 1:
            print(f"  warning: these runs used different models: {', '.join(sorted(models))}")
    first = runs[0][1]["scenario"]
    print(f"\nThe parts of {first['name']}:")
    for e in first.get("events") or []:
        if "attack" in e:
            print(f"  {e['attack']} {e['start']}-{e['end']} s from {', '.join(e['from'])}, {e['rate']} packets/s each"
                  + (f", spoofing {e['spoof']}" if e.get("spoof") else ""))
        else:
            print(f"  flash crowd {e['start']}-{e['end']} s: {len(e['flash_crowd']['hosts'])} hosts")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", type=Path, nargs="+", help="batch folders or run folders")
    parser.add_argument("--db", type=Path, default=REPO / "data" / "telemetry.sqlite")
    args = parser.parse_args()
    runs = [(run, json.loads((run / "run.json").read_text())) for run in runs_in(args.paths)]
    if not runs:
        sys.exit("No runs found: give batch folders, or folders with a run.json")
    db = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    out = REPO / "data" / "results" / "e4"
    with printed_to(out / "e4_tables.txt"):
        describe(runs, db)
        parts = measure_all(runs, db)
        print_tables(parts)
        parts.to_csv(out / "e4_parts.csv", index=False)
        print(f"\nEach run's numbers: {out / 'e4_parts.csv'}")


if __name__ == "__main__":
    main()
