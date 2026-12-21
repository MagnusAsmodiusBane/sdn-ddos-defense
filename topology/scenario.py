r"""Run a scenario on the lab network: servers, normal traffic, attacks and flash crowds.

    sudo python3 topology/scenario.py scenarios/smoke.yaml
    sudo python3 topology/scenario.py scenarios/demo.yaml
    sudo python3 topology/scenario.py scenarios/demo.yaml --seed 8   # same timeline, other normal traffic
    python3 topology/scenario.py scenarios/demo.yaml --dry-run       # print the plan only

Start the controller first. Needs PyYAML: sudo apt install python3-yaml

A scenario file (see scenarios/demo.yaml) gives:
    name, duration (seconds), seed, and optionally syn_cookies (Linux's default is true)
    normal:  traffic for the whole run: http and udp {hosts, rate}, bulk {hosts, mbps}, ping {hosts}
    events:  attacks {start, end, attack: syn/udp/icmp, from, target: web/udpsvc, rate, spoof, size}
             and flash crowds {start, end, flash_crowd: {hosts, rate, ramp}}, where the hosts join
             one by one over `ramp` seconds (by default 10, or half the crowd's length if shorter)

Each run writes data/runs/<name>-seed<seed>-<date>-<time>/:
    labels.csv    ground truth: what was happening in each stretch of time
    attacks.csv   one row per attacking host, with the rate it achieved
    normal/       one log per normal client (http_h1.csv, bulk_h8.json, ping_h11.txt, ...)
    flash/        logs of the flash-crowd clients
    logs/         output of every process, for debugging
    started.json  the scenario and its start time, as it starts (the live dashboard shows it)
    run.json      the scenario, its start and end times, and the git commit
"""
import argparse
import csv
import ipaddress
import json
import os
import shutil
import signal
import statistics
import subprocess
import sys
import time
from collections import namedtuple
from datetime import datetime
from functools import partial
from pathlib import Path

sys.dont_write_bytecode = True  # running under sudo must not leave root-owned __pycache__ folders

try:
    import yaml
except ImportError:
    sys.exit("This needs PyYAML: sudo apt install -y python3-yaml")

from lab import LabTopo, prepare_hosts  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
TRAFFIC = REPO / "traffic"
sys.path.insert(0, str(TRAFFIC))
from attacks import LOG_COLUMNS  # noqa: E402

ATTACKS = {"syn", "udp", "icmp"}
SERVERS = {"web", "udpsvc"}
NORMAL_KINDS = {"http", "udp", "bulk", "ping"}
FIRST_IPERF_PORT = 5201
GRACE_S = 5  # after the end, time for the last requests to finish

# One process: `at` is seconds after the start (None = before it), on Mininet host `host`.
Launch = namedtuple("Launch", "at host cmd name stdout")


def check_scenario(s, hosts):
    """Return a list of problems, so a typo fails in a second rather than ten minutes in."""
    problems = [f"missing '{key}'" for key in ("name", "duration", "seed") if key not in s]
    duration = s.get("duration", 0)
    if not isinstance(duration, (int, float)) or duration <= 0:
        problems.append("duration must be a positive number of seconds")
        duration = 0
    if not isinstance(s.get("syn_cookies", True), bool):
        problems.append("syn_cookies must be true or false")
    for kind, spec in (s.get("normal") or {}).items():
        spec = spec or {}
        if kind not in NORMAL_KINDS:
            problems.append(f"normal: unknown traffic type '{kind}' (use {', '.join(sorted(NORMAL_KINDS))})")
            continue
        problems += [f"normal.{kind}: unknown host '{h}'" for h in spec.get("hosts", []) if h not in hosts]
        if kind in ("http", "udp") and "rate" not in spec:
            problems.append(f"normal.{kind}: missing 'rate'")
        if kind == "bulk" and "mbps" not in spec:
            problems.append("normal.bulk: missing 'mbps'")
    for i, e in enumerate(s.get("events") or [], 1):
        where = f"event {i}"
        if not 0 <= e.get("start", -1) < e.get("end", -1) <= duration:
            problems.append(f"{where}: needs 0 <= start < end <= duration ({duration})")
        if "attack" in e:
            if e["attack"] not in ATTACKS:
                problems.append(f"{where}: attack must be one of {', '.join(sorted(ATTACKS))}")
            if e.get("target") not in SERVERS:
                problems.append(f"{where}: target must be one of {', '.join(sorted(SERVERS))}")
            if "rate" not in e:
                problems.append(f"{where}: missing 'rate'")
            if not e.get("from"):
                problems.append(f"{where}: missing 'from' hosts")
            problems += [f"{where}: unknown host '{h}'" for h in e.get("from", []) if h not in hosts]
            spoof = e.get("spoof")
            if spoof and spoof != "random" and not is_ipv4(spoof):
                problems.append(f"{where}: spoof must be 'random' or an IPv4 address")
        elif "flash_crowd" in e:
            crowd = e["flash_crowd"] or {}
            if "rate" not in crowd:
                problems.append(f"{where}: flash_crowd needs 'rate'")
            if not crowd.get("hosts"):
                problems.append(f"{where}: flash_crowd needs 'hosts'")
            ramp = crowd.get("ramp", 0)
            if not (isinstance(ramp, (int, float)) and 0 <= ramp < e.get("end", 0) - e.get("start", 0)):
                problems.append(f"{where}: ramp must be 0 or more and shorter than the flash crowd")
            problems += [f"{where}: unknown host '{h}'" for h in crowd.get("hosts", []) if h not in hosts]
        else:
            problems.append(f"{where}: needs 'attack' or 'flash_crowd'")
    return problems


def is_ipv4(text):
    try:
        ipaddress.IPv4Address(str(text))
        return True
    except ValueError:
        return False


def timeline(events, duration):
    """Cut the run into stretches labelled by what was active: (start, end, label, tag)."""
    cuts = sorted({0, duration, *(e["start"] for e in events), *(e["end"] for e in events)})
    stretches = []
    for a, b in zip(cuts, cuts[1:]):
        active = [e for e in events if e["start"] <= a and b <= e["end"]]
        label = "+".join(sorted({e["attack"] for e in active if "attack" in e})) or "normal"
        tag = "flash_crowd" if any("flash_crowd" in e for e in active) else ""
        if stretches and stretches[-1][2:] == (label, tag):
            stretches[-1] = (stretches[-1][0], b, label, tag)  # same as the one before: extend it
        else:
            stretches.append((a, b, label, tag))
    return stretches


def plan(s, ips, run_dir):
    """Every process the scenario needs, with when and where it starts."""
    normal = s.get("normal") or {}
    duration = s["duration"]
    seeds = iter(range(s["seed"] * 1000, s["seed"] * 1000 + 10_000))  # one per client, repeatable
    bulk_hosts = (normal.get("bulk") or {}).get("hosts", [])
    launches = []
    if s.get("syn_cookies") is False:
        launches.append(Launch(None, "web", ["sysctl", "-w", "net.ipv4.tcp_syncookies=0"],
                               "sysctl_syn_cookies_off", None))
    launches += [
        Launch(None, "web", ["python3", TRAFFIC / "servers.py", "http"], "server_http", None),
        Launch(None, "udpsvc", ["python3", TRAFFIC / "servers.py", "udp"], "server_udp", None),
    ]
    for i, _ in enumerate(bulk_hosts):  # an iperf3 server handles one client at a time
        port = FIRST_IPERF_PORT + i
        # -J: the server's results reach the client's file as JSON, with each second's numbers
        launches.append(Launch(None, "web", ["iperf3", "-s", "-p", port, "-J"], f"server_iperf3_{port}", None))

    for kind in ("http", "udp"):
        spec = normal.get(kind) or {}
        for host in spec.get("hosts", []):
            launches.append(Launch(0, host, [
                "python3", TRAFFIC / "normal.py", kind, "--rate", spec["rate"], "--duration", duration,
                "--out", run_dir / "normal" / f"{kind}_{host}.csv", "--seed", next(seeds),
            ], f"normal_{kind}_{host}", None))
    for i, host in enumerate(bulk_hosts):
        # --fq-rate has the kernel pace the transfer: no bursts, and unlike -b it never
        # speeds up to make up for time lost in a stall. The server's side of the
        # results (bytes received each second) goes in the same JSON file.
        launches.append(Launch(0, host, [
            "iperf3", "-c", ips["web"], "-p", FIRST_IPERF_PORT + i, "-t", duration,
            "--fq-rate", f"{normal['bulk']['mbps']}M", "--get-server-output", "-J",
        ], f"normal_bulk_{host}", run_dir / "normal" / f"bulk_{host}.json"))
    for host in (normal.get("ping") or {}).get("hosts", []):
        launches.append(Launch(0, host, ["ping", "-D", "-O", "-i", 1, "-w", duration, ips["web"]],
                               f"normal_ping_{host}", run_dir / "normal" / f"ping_{host}.txt"))

    for e in s.get("events") or []:
        length = e["end"] - e["start"]
        if "attack" in e:
            for host in e["from"]:
                cmd = ["python3", TRAFFIC / "attacks.py", e["attack"], "--target", ips[e["target"]],
                       "--rate", e["rate"], "--duration", length, "--log", run_dir / "attacks.csv"]
                if e.get("spoof"):
                    cmd += ["--spoof", e["spoof"]]
                if e.get("size") is not None:
                    cmd += ["--size", e["size"]]
                launches.append(Launch(e["start"], host, cmd, f"attack_{e['attack']}_{host}_at{e['start']}", None))
        else:
            crowd = e["flash_crowd"]
            hosts = crowd["hosts"]
            for i, host in enumerate(hosts):
                at = e["start"] + round(i * flash_ramp(e) / len(hosts), 2)  # one by one: the surge builds up
                launches.append(Launch(at, host, [
                    "python3", TRAFFIC / "normal.py", "http", "--rate", crowd["rate"],
                    "--duration", round(e["end"] - at, 2),
                    "--out", run_dir / "flash" / f"http_{host}_at{e['start']}.csv", "--seed", next(seeds),
                ], f"flash_http_{host}_at{e['start']}", None))
    return launches


def flash_ramp(e):
    return e["flash_crowd"].get("ramp", min(10, (e["end"] - e["start"]) / 2))


def event_name(e):
    return f"{e['attack']} flood" if "attack" in e else "flash crowd"


def describe(e):
    if "attack" in e:
        spoof = f", spoofing {e['spoof']}" if e.get("spoof") else ""
        return f"{event_name(e)} on {e['target']} from {', '.join(e['from'])}, {e['rate']} packets/s each{spoof}"
    crowd = e["flash_crowd"]
    return (f"flash crowd: {len(crowd['hosts'])} hosts join over {flash_ramp(e):g} s, "
            f"{crowd['rate']} requests/s each")


def what(label, tag):
    return label + (" + flash crowd" if tag else "")


def shown(path):
    """A path as the user would type it: relative to where they ran the command, if possible."""
    try:
        return str(Path(path).relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def short(cmd):
    return " ".join(shown(part) if isinstance(part, Path) else str(part) for part in cmd)


def print_plan(s, stretches, launches):
    cookies = "off" if s.get("syn_cookies") is False else "on"
    print(f"Scenario '{s['name']}': {s['duration']} s, seed {s['seed']}, SYN cookies {cookies} on web")
    print("\nTimeline (labels.csv):")
    for a, b, label, tag in stretches:
        print(f"  {a:>5g}-{b:<5g} {what(label, tag)}")
    print("\nProcesses:")
    for launch in sorted(launches, key=lambda l: -1 if l.at is None else l.at):
        when = "before" if launch.at is None else f"t={launch.at:g}"
        print(f"  {when:>8}  {launch.host:<7} {short(launch.cmd)}")


def wait_until(t0, offset):
    time.sleep(max(0.0, t0 + offset - time.time()))


def signal_group(proc, sig):
    try:
        os.killpg(proc.pid, sig)  # mnexec -d made each process the leader of its own group
    except ProcessLookupError:
        pass


def stop_all(procs):
    """Stop every process still running, children included (attacks.py runs hping3 as a child)."""
    for _, proc in procs:
        if proc.poll() is None:
            signal_group(proc, signal.SIGTERM)
    deadline = time.time() + 5
    for _, proc in procs:
        try:
            proc.wait(timeout=max(0.0, deadline - time.time()))
        except subprocess.TimeoutExpired:
            signal_group(proc, signal.SIGKILL)
            proc.wait()


def execute(net, s, launches, stretches, run_dir):
    """Start every process at its time, then stop them all.
    Returns (start time, names of processes that exited with an error)."""
    for sub in ("normal", "flash", "logs"):
        (run_dir / sub).mkdir(parents=True, exist_ok=True)
    # attacks.py writes the header only into a new file. Writing it now stops two
    # attacks that end at the same moment from both writing one.
    with open(run_dir / "attacks.csv", "w", newline="") as f:
        csv.writer(f).writerow(LOG_COLUMNS)

    duration = s["duration"]
    events = s.get("events") or []
    notes = {}  # seconds -> lines to print then
    for e in events:
        notes.setdefault(e["end"], []).append(f"{event_name(e)} ended")
    for e in events:
        notes.setdefault(e["start"], []).append(describe(e))
    notes.setdefault(0, []).insert(0, "normal traffic started")
    notes.setdefault(duration, []).append("normal traffic ended")
    for t in range(60, int(duration), 60):  # a sign of life once a minute
        if t not in notes:
            notes[t] = [f"({next(what(l, g) for a, b, l, g in stretches if a <= t < b)})"]
    by_time = {}
    for launch in launches:
        if launch.at is not None:
            by_time.setdefault(launch.at, []).append(launch)

    procs = []

    def start(launch):
        log = open(run_dir / "logs" / f"{launch.name}.log", "w")
        out = open(launch.stdout, "w") if launch.stdout else log
        proc = net.get(launch.host).popen([str(part) for part in launch.cmd], stdin=subprocess.DEVNULL,
                                          stdout=out, stderr=log if launch.stdout else subprocess.STDOUT)
        procs.append((launch, proc))
        for f in {log, out}:
            f.close()  # the process has its own copy

    stopped = []  # servers that died during the run

    def check_servers(t):
        for launch, proc in procs:
            if launch.name.startswith("server_") and proc.poll() is not None and launch.name not in stopped:
                stopped.append(launch.name)
                print(f"{t:>7g} s  WARNING: {launch.name} has stopped, see logs/{launch.name}.log", flush=True)

    try:
        for launch in launches:
            if launch.at is None:
                start(launch)
        time.sleep(1)  # let the servers start listening
        t0 = time.time()
        (run_dir / "started.json").write_text(json.dumps({"scenario": s, "start_time": t0}) + "\n")
        for t in sorted(set(notes) | set(by_time)):
            wait_until(t0, t)
            for text in notes.get(t, []):
                print(f"{t:>7g} s  {text}", flush=True)
            check_servers(t)
            for launch in by_time.get(t, []):
                start(launch)
        wait_until(t0, duration + GRACE_S)
        check_servers(duration + GRACE_S)
    finally:
        stop_all(procs)
    failed = stopped + [launch.name for launch, proc in procs
                        if proc.returncode != 0 and not launch.name.startswith("server_")]
    return t0, failed


def write_labels(path, stretches, t0):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["start_s", "end_s", "start_time", "end_time", "label", "tag"])
        for a, b, label, tag in stretches:
            writer.writerow([a, b, f"{t0 + a:.3f}", f"{t0 + b:.3f}", label, tag])


def read_csvs(paths):
    rows = []
    for path in paths:
        with open(path, newline="") as f:
            rows += list(csv.DictReader(f))
    return rows


def print_summary(run_dir, stretches, t0):
    """How the normal clients fared in each stretch, then the attack rates achieved."""
    http = read_csvs(sorted((run_dir / "normal").glob("http_*.csv")))
    udp = read_csvs(sorted((run_dir / "normal").glob("udp_*.csv")))

    def ok_share(rows):
        return f"{100 * sum(r['outcome'] == 'ok' for r in rows) / len(rows):.0f}%" if rows else "-"

    def latency(rows):
        """Median and 95th percentile of the successful requests, as normal.py computes them."""
        ok = sorted(float(r["latency_ms"]) for r in rows if r["outcome"] == "ok")
        if not ok:
            return "-", "-"
        return f"{statistics.median(ok):.1f} ms", f"{ok[min(len(ok) - 1, int(0.95 * len(ok)))]:.1f} ms"

    print(f"\nHow the normal clients fared:\n{'seconds':>11}  {'what was happening':<24}"
          f"{'web ok':>7}{'median':>10}{'p95':>10}{'udp ok':>8}")
    for a, b, label, tag in stretches:
        h = [r for r in http if t0 + a <= float(r["time"]) < t0 + b]
        u = [r for r in udp if t0 + a <= float(r["time"]) < t0 + b]
        median, p95 = latency(h)
        print(f"{a:>5g}-{b:<5g}  {what(label, tag):<24}{ok_share(h):>7}{median:>10}{p95:>10}{ok_share(u):>8}")

    flash = read_csvs(sorted((run_dir / "flash").glob("http_*.csv")))
    if flash:
        median, p95 = latency(flash)
        print(f"\nFlash-crowd clients: {len(flash)} web requests, {ok_share(flash)} ok, "
              f"median {median}, p95 {p95}")

    attacks = read_csvs([run_dir / "attacks.csv"])
    if attacks:
        print("\nAttack packets per second, achieved of requested:")
        for r in attacks:
            print(f"  {r['kind']:<5} from {r['attacker_ip']:<12}{r['rate_achieved']:>6} of "
                  f"{float(r['rate_requested']):g}")


def git_state():
    """The commit the code came from, and whether it had uncommitted changes."""
    def git(*args):
        out = subprocess.run(["git", "--no-optional-locks", "-c", "safe.directory=*", "-C", str(REPO), *args],
                             capture_output=True, text=True, timeout=10)
        return out.stdout.strip() if out.returncode == 0 else None
    try:
        commit, changes = git("rev-parse", "--short", "HEAD"), git("status", "--porcelain")
    except (OSError, subprocess.TimeoutExpired):
        return {"commit": None, "uncommitted_changes": None}
    return {"commit": commit, "uncommitted_changes": None if changes is None else bool(changes)}


def hand_back(run_dir):
    """Files written under sudo belong to root. Give them to the user who ran sudo."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not (uid and gid and run_dir.exists()):
        return
    created = [run_dir, *run_dir.rglob("*")]
    created += [p for p in run_dir.parents if REPO in p.parents]  # data/ and data/runs/
    for path in created:
        os.chown(path, int(uid), int(gid))


def start_network():
    from mininet.link import TCLink
    from mininet.log import setLogLevel
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController

    setLogLevel("critical")  # hides the harmless sch_htb warnings and Mininet's chatter
    net = Mininet(topo=LabTopo(), switch=partial(OVSSwitch, protocols="OpenFlow13"),
                  link=TCLink, controller=None)
    net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
    net.start()
    try:
        prepare_hosts(net)
    except RuntimeError as e:
        net.stop()
        sys.exit(str(e))
    if not net.waitConnected(timeout=15):
        net.stop()
        sys.exit("The switches could not reach the controller at 127.0.0.1:6653. Is it running?")
    return net


def run(net, s, launches, stretches, run_dir):
    t0, failed = execute(net, s, launches, stretches, run_dir)
    write_labels(run_dir / "labels.csv", stretches, t0)
    (run_dir / "run.json").write_text(json.dumps({
        "scenario": s, "start_time": t0, "end_time": t0 + s["duration"],
        "git": git_state(), "failed_processes": failed}, indent=2) + "\n")
    print_summary(run_dir, stretches, t0)
    if failed:
        print(f"\nThese exited with an error (their output is in logs/): {', '.join(failed)}")
    print(f"\nResults: {shown(run_dir)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scenario", type=Path, help="YAML scenario file")
    parser.add_argument("--dry-run", action="store_true", help="print the plan without running it")
    parser.add_argument("--seed", type=int, help="use this seed instead of the scenario's")
    parser.add_argument("--out", type=Path, default=REPO / "data" / "runs", help="where runs are saved")
    args = parser.parse_args()

    try:
        s = yaml.safe_load(args.scenario.read_text())
    except (OSError, yaml.YAMLError) as e:
        sys.exit(f"Could not read {args.scenario}: {e}")
    if not isinstance(s, dict):
        sys.exit(f"{args.scenario} does not look like a scenario file")
    if args.seed is not None:
        s["seed"] = args.seed
    topo = LabTopo()
    ips = {h: topo.nodeInfo(h)["ip"].split("/")[0] for h in topo.hosts()}
    problems = check_scenario(s, set(ips))
    if problems:
        sys.exit("Problems in the scenario file:\n  " + "\n  ".join(problems))

    run_dir = args.out.resolve() / f"{s['name']}-seed{s['seed']}-{datetime.now():%Y%m%d-%H%M%S}"
    launches = plan(s, ips, run_dir)
    stretches = timeline(s.get("events") or [], s["duration"])
    if args.dry_run:
        print_plan(s, stretches, launches)
        return
    if os.geteuid() != 0:
        sys.exit("Mininet needs root: run this with sudo (--dry-run works without it).")
    missing = [tool for tool in ("hping3", "iperf3", "ping", "ethtool") if shutil.which(tool) is None]
    if missing:
        sys.exit(f"Install these first: sudo apt install -y {' '.join(missing)}")

    print(f"Scenario '{s['name']}', {s['duration']} s. Results will go to {shown(run_dir)}")
    print("Starting the lab network...", flush=True)
    net = start_network()
    try:
        print("Switches connected. Ctrl+C stops the run early.\n", flush=True)
        run(net, s, launches, stretches, run_dir)
    except KeyboardInterrupt:
        print(f"\nStopped early. {shown(run_dir)} has partial logs and no labels.")
    finally:
        print("Stopping the lab network...", flush=True)
        net.stop()
        hand_back(run_dir)


if __name__ == "__main__":
    main()
