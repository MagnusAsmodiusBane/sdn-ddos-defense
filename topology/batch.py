r"""Run several scenarios with several seeds each, one after another, unattended.

    sudo python3 topology/batch.py v1          # smoke, demo, mixed and stealth with seeds 1-5
    sudo python3 topology/batch.py v1 --scenarios smoke mixed --seeds 1-3
    python3 topology/batch.py v1 --dry-run     # list the runs and how long they will take

Start the controller first, and keep the computer awake. Each run goes into
data/runs/<batch>/ as scenario.py makes it, and what it printed goes beside it in
<scenario>-seed<seed>.log. The runs go seed by seed, so a batch stopped early still
has every scenario. Running the same command again skips the runs that finished,
so a batch stopped by Ctrl+C or a crash carries on where it left off.

Then export the batch for training:
    uv run python ml/dataset.py data/runs/<batch>/* --out data/datasets/<batch>
"""
import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True  # running under sudo must not leave root-owned __pycache__ folders

try:
    import yaml
except ImportError:
    sys.exit("This needs PyYAML: sudo apt install -y python3-yaml")

REPO = Path(__file__).resolve().parent.parent
SCENARIO_PY = REPO / "topology" / "scenario.py"
OVERHEAD_S = 30  # per run: starting and stopping the network, and the grace period at the end


def parse_seeds(text):
    """'1-5' gives 1, 2, 3, 4, 5; '1,3,7' gives 1, 3, 7."""
    seeds = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        seeds += range(int(first), int(last or first) + 1)
    return seeds


def finished_run(out, name, seed):
    """The folder of a finished run of this scenario and seed in the batch, or None."""
    return next((d for d in sorted(out.glob(f"{name}-seed{seed}-*")) if (d / "run.json").exists()), None)


def controller_up():
    try:
        socket.create_connection(("127.0.0.1", 6653), timeout=2).close()
        return True
    except OSError:
        return False


def hand_back(*paths):
    """Give files made under sudo back to the user who ran sudo."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid:
        for path in paths:
            if path.exists():
                os.chown(path, int(uid), int(gid))


def clean_mininet():
    """Remove what a crashed run may have left behind: switches, links, processes."""
    if shutil.which("mn"):
        subprocess.run(["mn", "-c"], capture_output=True)


def duration_text(seconds):
    minutes = round(seconds / 60)
    return f"{minutes // 60} h {minutes % 60} min" if minutes >= 60 else f"{minutes} min"


def run_scenario(path, seed, out, log_path):
    """Run one scenario, showing its output and saving it to log_path. Returns its exit code."""
    cmd = [sys.executable, "-u", str(SCENARIO_PY), str(path), "--seed", str(seed), "--out", str(out)]
    with open(log_path, "w") as log:
        # In a session of its own, the run doesn't get Ctrl+C from the terminal: the batch
        # passes it on once, so a second press can't cut the network's cleanup short
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                start_new_session=True)

        def copy_output():
            for line in proc.stdout:
                print(line, end="", flush=True)
                log.write(line)

        try:
            copy_output()
        except KeyboardInterrupt:
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            proc.send_signal(signal.SIGINT)
            copy_output()
            proc.wait()
            raise
        return proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("batch", help="the batch's name, e.g. v1: its runs go into data/runs/<batch>/")
    parser.add_argument("--scenarios", nargs="+", default=["smoke", "demo", "mixed", "stealth"],
                        help="scenario names, from scenarios/<name>.yaml")
    parser.add_argument("--seeds", type=parse_seeds, default=parse_seeds("1-5"), help="e.g. 1-5 or 1,3,7")
    parser.add_argument("--dry-run", action="store_true", help="list the runs without running them")
    args = parser.parse_args()

    scenarios = []  # (name, file, seconds a run takes)
    for name in args.scenarios:
        path = REPO / "scenarios" / f"{name}.yaml"
        if not path.exists():
            sys.exit(f"There is no scenarios/{name}.yaml")
        check = subprocess.run([sys.executable, str(SCENARIO_PY), str(path), "--dry-run"],
                               capture_output=True, text=True)
        if check.returncode != 0:
            sys.exit(f"scenarios/{name}.yaml has a problem:\n{check.stdout}{check.stderr}")
        s = yaml.safe_load(path.read_text())
        scenarios.append((s["name"], path, s["duration"] + OVERHEAD_S))

    out = REPO / "data" / "runs" / args.batch
    runs = [(name, path, seed, seconds) for seed in args.seeds for name, path, seconds in scenarios]
    todo = [run for run in runs if not finished_run(out, run[0], run[2])]
    print(f"Batch {args.batch}: {len(runs)} runs, {len(runs) - len(todo)} finished already, {len(todo)} to go "
          f"(about {duration_text(sum(r[3] for r in todo))}). They go into data/runs/{args.batch}/")
    if args.dry_run:
        for name, _, seed, seconds in runs:
            done = finished_run(out, name, seed)
            status = f"done: {done.name}" if done else ""
            print(f"  {name:<10} seed {seed:<4} {duration_text(seconds):>8}  {status}")
        return
    if os.geteuid() != 0:
        sys.exit("Mininet needs root: run this with sudo (--dry-run works without it).")

    out.mkdir(parents=True, exist_ok=True)
    hand_back(out.parent.parent, out.parent, out)
    clean_mininet()
    started, failures_in_a_row, stopped = time.time(), 0, None
    try:
        for i, (name, path, seed, seconds) in enumerate(todo, 1):
            if not controller_up():
                stopped = ("The controller isn't answering on 127.0.0.1:6653. Start it, then run the same "
                           "command to carry on.")
                break
            left = duration_text(sum(r[3] for r in todo[i - 1:]))
            print(f"\n=== [{i}/{len(todo)}] {name}, seed {seed}, {duration_text(seconds)}. "
                  f"{left} left in the batch.\n", flush=True)
            log_path = out / f"{name}-seed{seed}.log"
            code = run_scenario(path, seed, out, log_path)
            hand_back(log_path)
            if code == 0 and finished_run(out, name, seed):
                failures_in_a_row = 0
                continue
            failures_in_a_row += 1
            print(f"\n{name} seed {seed} didn't finish (exit code {code}). Cleaning up Mininet...", flush=True)
            clean_mininet()
            if failures_in_a_row == 2:
                stopped = (f"Two runs in a row didn't finish, so the batch stopped. "
                           f"Their logs are in data/runs/{args.batch}/.")
                break
    except KeyboardInterrupt:
        stopped = "Stopped by Ctrl+C. Run the same command to carry on where it left off."

    done = [(name, seed, finished_run(out, name, seed)) for name, _, seed, _ in runs]
    print(f"\nBatch {args.batch}: {sum(1 for *_, d in done if d)} of {len(runs)} runs finished. "
          f"This session took {duration_text(time.time() - started)}.")
    print(f"  {'scenario':<10}{'seed':>5}  {'run':<36}notes")
    for name, seed, run_dir in done:
        if run_dir is None:
            print(f"  {name:<10}{seed:>5}  {'(not finished)':<36}")
            continue
        failed = json.loads((run_dir / "run.json").read_text()).get("failed_processes") or []
        notes = f"exited with an error: {', '.join(failed)}" if failed else ""
        print(f"  {name:<10}{seed:>5}  {run_dir.name:<36}{notes}")
    if stopped:
        sys.exit(f"\n{stopped}")
    if not all(run_dir for *_, run_dir in done):
        print("\nRun the same command to try the unfinished runs again.")
    print("\nExport it with: uv run python ml/dataset.py "
          f"data/runs/{args.batch}/* --out data/datasets/{args.batch}")


if __name__ == "__main__":
    main()
