"""E3: does a flash crowd get blocked by mistake? Each detector's alarms, replayed through the blocker.

    uv run python experiments/e3_collateral.py data/datasets/v1

A flash crowd is where a detector's false alarms cost most: an alarm sends the blocker looking
for hosts whose sending jumped, and a crowd is many hosts whose sending jumped. E1 counted each
detector's false alarms; this asks which hosts they would have had blocked.

Leave one seed out, as in E1: each detector trains on 4 seeds, then judges the 5th seed's
windows the way the live controller does, one at a time and learning nothing from them. Each of
that seed's runs is then replayed through the controller's own alarm and blocking rules
(controller/detection.py and controller/mitigation.py) on the port counters it stored for the
run (data/telemetry.sqlite): usual rates from the windows the detector judged calm, a block on
each host whose sending rose 100 packets/s or more over its usual rate while the alarm was on,
and its lift after 2 quiet polls. Only online + anomaly can tell an alarm the anomaly score
raised alone from a known attack, so it is replayed twice: blocking at once, as block v1 does,
and waiting a window in that case, as block v2 does. The others block at once either way.

The runs had no blocking, so the replay can't know how a host would have reacted to a block: a
blocked TCP client backs off and is soon let go, while here it keeps its recorded rate. So it
counts blocks, not how long they would have lasted or what they would have cost.

Two more answers come with it. For each detector, the attacks never blocked, split by whether the
alarm was on while they ran: a quiet attacker can raise the alarm yet never send enough over its
usual rate to be singled out. And the controller's own setup (online + anomaly, waiting a window)
is replayed again with each host's usual rate taken from more or fewer of its calm polls
(MEMORIES). A short memory catches up sooner with a host that just joined a flash crowd, which a
long one still takes for quiet, but also with an attacker the detector is slow to flag. The
controller's 7 polls came from this table: with 15, an attack hidden in a flash crowd got crowd
clients blocked too.

Writes to data/results/<dataset>/: e3_tables.txt (everything printed), e3_blocks.csv (every
block of every replay, with the memory it used) and e3_attacks.csv (every attack of every replay:
seconds to its first block, NaN if none, and whether the alarm was on while it ran).
"""
import argparse
import json
import logging
import sqlite3
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from controller.detection import LiveDetector  # noqa: E402
from controller.mitigation import USUAL_POLLS, Blocker, Hosts, ready  # noqa: E402
from ml.detectors import Forest, Online, make_detectors, model_inputs  # noqa: E402
from ml.live_check import host_ip  # noqa: E402
from ml.report import printed_to  # noqa: E402
from ml.scoring import AFTERMATH_S, find_labels, load_windows  # noqa: E402

SWITCH = 1                              # the switch the detectors judge: s1, the core
PROTECT = ("10.0.0.100", "10.0.0.101")  # web and udpsvc, as run_controller.py protects them by default
QUIET = logging.getLogger("e3")         # the replayed alarms' log lines go nowhere
QUIET.addHandler(logging.NullHandler())
QUIET.propagate = False
DURING = {"attack": "an attack", "straddle": "an attack", "aftermath": "after an attack", "crowd": "flash crowd",
          "calm": "calm"}
LIVE = "online + anomaly, v2 wait"      # the replay of what the controller runs: --respond targeted
MEMORIES = tuple(dict.fromkeys((USUAL_POLLS, 15, 10, 7, 5)))  # its calm polls a host's usual rate comes from
BLOCK_COLUMNS = ["detector", "memory", "run", "seed", "ip", "t", "lifted_t", "rate", "baseline", "who", "during",
                 "at", "lifted", "key"]
ATTACK_COLUMNS = ["detector", "memory", "run", "attack", "seconds", "alarmed"]


def lab_hosts():
    """Every lab host where topology/lab.py's LabTopo puts it: h1-h4 on ports 2-5 of s2, h5-h8 on s3
    and h9-h12 on s4 (port 1 of each goes to s1), and web and udpsvc on ports 2 and 3 of s5."""
    hosts = Hosts()
    for n in range(1, 13):
        hosts.saw(2 + (n - 1) // 4, 2 + (n - 1) % 4, f"00:00:00:00:00:{n:02x}", f"10.0.0.{n}")
    for port, last_byte in ((2, 100), (3, 101)):
        hosts.saw(5, port, f"00:00:00:00:00:{last_byte:02x}", f"10.0.0.{last_byte}")
    return hosts


def verdicts(detector, train, test):
    """The detector, trained on train, judging each test window as the live controller does: one at a
    time, learning nothing. Columns flag and proba (the forest's probability; NaN without a forest)."""
    if isinstance(detector, Online):
        detector.fit(train)
        judged = [detector.flag_one(x) for x in model_inputs(test).to_dict("records")]
        return pd.DataFrame({"flag": [j[0] for j in judged], "proba": [j[1] for j in judged]}, index=test.index)
    if isinstance(detector, Forest):
        detector.fit(train)
        proba = detector.model.predict_proba(model_inputs(test))[:, list(detector.model.classes_).index(True)]
        return pd.DataFrame({"flag": proba >= 0.5, "proba": proba}, index=test.index)
    return pd.DataFrame({"flag": detector.fit(train).predict(test), "proba": np.nan}, index=test.index)


def replay(windows, polls, quietest, wait, rise=100.0, poll_s=2.0, usual_polls=USUAL_POLLS):
    """The blocks the controller would have made in one run, going as it goes (controller/telemetry.py):
    windows are the run's windows at SWITCH (time, pkts_per_s, flag, proba), polls the port counters
    of every switch (time, dpid, port, rx_packets per second). Returns the blocks, as dicts of ip, key,
    at, lifted (NaN if still on at the end), rate and baseline, and the times of the alarm windows."""
    live = LiveDetector(switch=SWITCH, log=QUIET, quietest=quietest)
    blocker, hosts = Blocker(rise, PROTECT, usual_polls=usual_polls), lab_hosts()
    judged = {w.time: w for w in windows.itertuples()}
    made, on, alarmed = [], {}, []  # on: (dpid, port) -> position in made of the block on it now
    for (now, dpid), group in polls.groupby(["time", "dpid"], sort=True):
        verdict = None
        if dpid == SWITCH and now in judged:
            w = judged[now]
            verdict = live.judge({"time": now, "dpid": dpid, "pkts_per_s": w.pkts_per_s},
                                 (bool(w.flag), w.proba, np.nan))
        rates = {int(port): {"rx_packets": rx} for port, rx in zip(group["port"], group["rx_packets"])}
        for block, _ in blocker.observe(dpid, now, rates, live.calm):
            made[on.pop(block["key"])]["lifted"] = now
        if verdict and verdict["alarm"]:
            alarmed.append(now)
            if ready(verdict, live.alarm_since, wait):
                for suspect in blocker.suspects(hosts, now, poll_s):
                    blocker.block(suspect, now)
                    on[suspect["key"]] = len(made)
                    made.append({"ip": suspect["ip"], "key": suspect["key"], "at": now, "lifted": np.nan,
                                 "rate": suspect["rate"], "baseline": suspect["baseline"]})
    return made, alarmed


def who(block_t, ip, events):
    """'attacker' if the host was in an attack going on, or ended under AFTERMATH_S ago, else 'bystander'."""
    return next(("attacker" for e in events if "attack" in e and ip in {host_ip(h) for h in e["from"]}
                 and e["start"] <= block_t <= e["end"] + AFTERMATH_S), "bystander")


def time_to_block(blocks, events):
    """For each attack in the run: seconds from its start to the first block of one of its hosts, NaN if none."""
    found = []
    for e in (e for e in events if "attack" in e):
        ips = {host_ip(h) for h in e["from"]}
        hits = [b["t"] for b in blocks if b["ip"] in ips and e["start"] <= b["t"] <= e["end"] + AFTERMATH_S]
        found.append(min(hits) - e["start"] if hits else np.nan)
    return found


def alarm_during(alarmed, events, poll_s=2.0):
    """For each attack in the run: whether an alarm window overlapped it. alarmed holds the alarm windows'
    times in seconds from the run's start; a window covers the poll_s seconds up to its time."""
    return [any(e["start"] < t < e["end"] + poll_s for t in alarmed) for e in events if "attack" in e]


def attack_name(scenario, e):
    """An attack as every seed of its scenario has it: "stealth's icmp at 190 s from h9, h12, 30 packets/s each"."""
    each = " each" if len(e["from"]) > 1 else ""
    return f"{scenario}'s {e['attack']} at {e['start']:g} s from {', '.join(e['from'])}, {e['rate']:g} packets/s{each}"


def port_polls(db, windows):
    """Every switch's port counters from a run's first window to its last."""
    return pd.DataFrame(db.execute("SELECT time, dpid, port, rx_packets FROM ports WHERE time >= ? AND time <= ? "
                                   "ORDER BY time", (windows["time"].min() - 1, windows["time"].max())).fetchall(),
                        columns=["time", "dpid", "port", "rx_packets"])


def summary(blocks, attacks, crowd_alarms, runs):
    """One row per detector: attacks blocked, seconds to block, bystanders blocked per run by when,
    and the share of flash-crowd windows with an alarm."""
    rows = []
    for name in dict.fromkeys(attacks["detector"]):
        theirs = attacks[attacks["detector"] == name]
        mine = blocks[(blocks["detector"] == name) & (blocks["who"] == "bystander")] if len(blocks) else blocks
        alarms, windows = crowd_alarms.get(name, (0, 0))
        rows.append({"detector": name, "attacks_blocked": int(theirs["seconds"].notna().sum()),
                     "attacks": len(theirs), "seconds_to_block": theirs["seconds"].mean(),
                     **{column: int((mine["during"] == during).sum()) / runs if len(mine) else 0.0
                        for column, during in (("calm", "calm"), ("crowd", "flash crowd"),
                                               ("after", "after an attack"), ("attack", "an attack"))},
                     "crowd_alarm_share": alarms / windows if windows else np.nan})
    return pd.DataFrame(rows)


def print_summary(table, runs, title=None, first="detector", alarms=True):
    """The summary as a table. With alarms, the share of crowd windows with an alarm, and what the columns
    mean, under it; without, as for replays of one detector, which share it."""
    print("\n" + (title or f"Blocks the alarms would have made, over {runs} runs, each judged by detectors that "
                           "never trained on its seed:"))
    print(f"{'':<28}{'attacks':>10}{'seconds':>9}  {'bystanders blocked per run, when':>34}"
          + (f"{'crowd windows':>16}" if alarms else ""))
    print(f"{first:<28}{'blocked':>10}{'to block':>9}  {'calm':>8}{'crowd':>8}{'after':>8}{'attack':>10}"
          + (f"{'with an alarm':>16}" if alarms else ""))
    for r in table.itertuples(index=False):
        blocked = f"{r.attacks_blocked} of {r.attacks}"
        seconds = "-" if np.isnan(r.seconds_to_block) else f"{r.seconds_to_block:.1f}"
        print(f"{r.detector:<28}{blocked:>10}{seconds:>9}  {r.calm:>8.2f}{r.crowd:>8.2f}{r.after:>8.2f}"
              f"{r.attack:>10.2f}" + (f"{r.crowd_alarm_share:>15.0%}" if alarms else ""))
    if alarms:
        print("\ncrowd: during a flash crowd; after: in the 10 s after an attack; attack: during an attack, a host "
              "not in it.")


def missed(attacks):
    """One row per detector: its attacks never blocked, with the alarm on while they ran and without."""
    gone, rows = attacks[attacks["seconds"].isna()], []
    for name in dict.fromkeys(attacks["detector"]):
        alarmed = gone.loc[gone["detector"] == name, "alarmed"].astype(bool)
        rows.append({"detector": name, "alarm_on": int(alarmed.sum()), "no_alarm": int((~alarmed).sum())})
    return pd.DataFrame(rows)


def misses_of(attacks, name):
    """The attacks one replay never got blocked, each once for all its seeds: (attack, runs it was missed
    in, runs it was in, runs it was missed in with the alarm on)."""
    found = []
    for attack, runs in attacks[attacks["detector"] == name].groupby("attack", sort=False):
        gone = runs[runs["seconds"].isna()]
        if len(gone):
            found.append((attack, len(gone), len(runs), int(gone["alarmed"].sum())))
    return found


def memory_changes(attacks):
    """For each memory in MEMORIES but the controller's: the attacks the live replay blocks with it and
    not with the controller's ("gained"), and the other way round ("lost"), as (memory, change, attack,
    runs)."""
    live = attacks[attacks["detector"] == LIVE]
    blocked = {memory: {(r.run, r.attack) for r in group.itertuples() if not np.isnan(r.seconds)}
               for memory, group in live.groupby("memory")}
    base, found = blocked.get(USUAL_POLLS, set()), []
    for memory in (m for m in MEMORIES[1:] if m in blocked):
        other = blocked.get(memory, set())
        for change, which in (("lost", base - other), ("gained", other - base)):
            found += [(memory, change, attack, runs) for attack, runs in Counter(a for _, a in sorted(which)).items()]
    return found


def memory_label(memory):
    return f"{memory} calm polls" + (" (as now)" if memory == USUAL_POLLS else "")


def print_findings(blocks, attacks, crowd_alarms, runs):
    """Everything E3 prints after the seeds: the summary, the attacks never blocked, and the memories.
    blocks and attacks are every replay's, with the columns of BLOCK_COLUMNS and ATTACK_COLUMNS."""
    main = attacks[attacks["memory"] == USUAL_POLLS]
    print_summary(summary(blocks[blocks["memory"] == USUAL_POLLS], main, crowd_alarms, runs), runs)
    print("\nAttacks never blocked, by whether the alarm was on while they ran:")
    print(f"{'detector':<28}{'alarm on':>10}{'no alarm':>10}")
    for r in missed(main).itertuples(index=False):
        print(f"{r.detector:<28}{r.alarm_on:>10}{r.no_alarm:>10}")
    print(f"\nAttacks {LIVE} never got blocked:")
    for attack, gone, of, alarmed in misses_of(main, LIVE):
        print(f"  {attack}: in {gone} of {of} runs, with the alarm on in {alarmed} of them")
    if not misses_of(main, LIVE):
        print("  none")
    by_memory = [d[d["detector"] == LIVE].assign(detector=lambda d: d["memory"].map(memory_label))
                 for d in (blocks, attacks)]
    print_summary(summary(*by_memory, {}, runs), runs, first="usual rate from", alarms=False,
                  title=f"{LIVE} again, each host's usual rate taken from its last N calm polls:")
    print(f"\nAttacks blocked otherwise than with {memory_label(USUAL_POLLS)}:")
    for memory, change, attack, n in memory_changes(attacks):
        print(f"  {memory_label(memory)}: {change} {attack}, in {n} run{'s' * (n != 1)}")
    if not memory_changes(attacks):
        print("  none: every memory blocked the same attacks")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset", type=Path, help="a folder of Parquet files from ml/dataset.py")
    parser.add_argument("--db", type=Path, default=REPO / "data" / "telemetry.sqlite")
    parser.add_argument("--rise", type=float, default=100.0, help="packets/s over usual that marks a suspect")
    args = parser.parse_args()
    if not any(args.dataset.glob("*.parquet")):
        sys.exit(f"No Parquet files in {args.dataset}. Make them with ml/dataset.py first.")
    if not args.db.exists():
        sys.exit(f"No database at {args.db}: E3 replays the port counters the controller stored there.")
    out = REPO / "data" / "results" / args.dataset.name
    with printed_to(out / "e3_tables.txt"):
        run(args.dataset, args.db, args.rise, out)


def replays_of(name):
    """The replays of one detector: (name, whether blocks wait a window when only the anomaly score
    flagged). Only online + anomaly has the two kinds of alarm, so only it is replayed both ways."""
    if name == "online + anomaly":
        return [("online + anomaly, at once", False), (LIVE, True)]
    return [(name, True)]


def replay_run(windows, polls, meta, quietest, wait, rise=100.0, poll_s=2.0, usual_polls=USUAL_POLLS):
    """Replay one run (meta: its run.json) and tell what came of it: its blocks, each with when it came
    and whose host it hit; its attacks, each with the seconds to its first block and whether the alarm
    was on while it ran; and its flash-crowd windows as (those with the alarm on, all of them)."""
    t0, scenario = meta["start_time"], meta["scenario"]
    events = scenario.get("events") or []
    kinds = dict(zip(windows["time"], windows["kind"]))
    made, alarmed = replay(windows, polls, quietest, wait, rise, poll_s, usual_polls)
    for b in made:
        b.update(t=b["at"] - t0, lifted_t=b["lifted"] - t0, who=who(b["at"] - t0, b["ip"], events),
                 during=DURING.get(kinds.get(b["at"]), "calm"))
    names = [attack_name(scenario.get("name", "?"), e) for e in events if "attack" in e]
    found = [{"attack": a, "seconds": s, "alarmed": on} for a, s, on in
             zip(names, time_to_block(made, events), alarm_during([t - t0 for t in alarmed], events, poll_s))]
    return made, found, (sum(kinds.get(t) == "crowd" for t in alarmed), int((windows["kind"] == "crowd").sum()))


def run(dataset, db_path, rise, out):
    rows, _ = load_windows(dataset, SWITCH)
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    meta = {r: json.loads((find_labels(dataset, r).parent / "run.json").read_text()) for r in rows["run"].unique()}
    polls = {r: port_polls(db, rows[rows["run"] == r]) for r in meta}
    missing = [r for r, p in polls.items() if p.empty]
    if missing:
        print(f"No port counters in {db_path} for {len(missing)} runs, so they are left out: {', '.join(missing)}")
    seeds = sorted(rows["seed"].unique())
    runs = len(meta) - len(missing)
    print(f"{runs} runs, judged at s{SWITCH}, leaving out one of {len(seeds)} seeds at a time; a suspect sends "
          f"{rise:g} packets/s or more over its usual rate.", flush=True)

    blocks, attacks, crowd_alarms = [], [], {}
    for held_out in seeds:
        train, test = rows[rows["seed"] != held_out], rows[rows["seed"] == held_out]
        quietest, poll_s = float(train["pkts_per_s"].min()), float(train["interval"].median())
        for detector in make_detectors(seed=int(held_out)):
            judged = test[["run", "time", "pkts_per_s", "kind"]].join(verdicts(detector, train, test))
            for name, wait in replays_of(detector.name):
                for memory in MEMORIES if name == LIVE else (USUAL_POLLS,):
                    for r, windows in judged.groupby("run"):
                        if r in missing:
                            continue
                        made, found, crowd = replay_run(windows, polls[r], meta[r], quietest, wait, rise, poll_s,
                                                        memory)
                        tag = {"detector": name, "memory": memory, "run": r}
                        blocks += [{**b, **tag, "seed": held_out} for b in made]
                        attacks += [{**a, **tag} for a in found]
                        if memory == USUAL_POLLS:  # the same alarms with every memory: count them once
                            seen = crowd_alarms.setdefault(name, [0, 0])
                            seen[0], seen[1] = seen[0] + crowd[0], seen[1] + crowd[1]
        print(f"  seed {held_out} done", flush=True)

    blocks, attacks = pd.DataFrame(blocks, columns=BLOCK_COLUMNS), pd.DataFrame(attacks, columns=ATTACK_COLUMNS)
    print_findings(blocks, attacks, crowd_alarms, runs)
    blocks.drop(columns=["key"]).to_csv(out / "e3_blocks.csv", index=False)
    attacks.to_csv(out / "e3_attacks.csv", index=False)
    print(f"\nEvery block and every attack: {out / 'e3_blocks.csv'} and {out / 'e3_attacks.csv'}")


if __name__ == "__main__":
    main()
