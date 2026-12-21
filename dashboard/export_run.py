"""Phase 6: export recorded runs for the replay site.

    uv run python dashboard/export_run.py data/runs/demo-seed15-20261221-101500
    uv run python dashboard/export_run.py data/runs/demo-seed16-* --title "Demo with no defense"

For each run folder it writes dashboard/web/public/runs/<run>.json with what the page plays back:
the controller's rows from data/telemetry.sqlite (each switch's features and port rates, the
detector's verdicts and the blocks) from 5 s before the run to 30 s after it, the settings the
controller ran under, the ground truth (run.json's scenario and labels.csv) and how many of the
normal clients' requests were answered each second. Times are seconds from the run's start.

runs/index.json lists the exported runs in the order they were first exported, and the page
opens the first. Exporting a run again replaces it in place.
"""
import argparse
import csv
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from dashboard.api.detector import model_info  # noqa: E402
from dashboard.api.lab import host_name, lab_map  # noqa: E402
from dashboard.api.rows import Reader, has_rows  # noqa: E402
from dashboard.api.run_log import kind_of, logs_of  # noqa: E402

BEFORE_S, AFTER_S = 5, 30  # rows kept from before the run starts and after it ends
OUT = REPO / "dashboard" / "web" / "public" / "runs"
FORMAT = 1  # bump when the file's layout changes, so the page can tell


def read_stretches(run):
    """labels.csv as [{"start", "end", "label", "tag"}], seconds from the start."""
    with open(run / "labels.csv", newline="") as f:
        return [{"start": float(r["start_s"]), "end": float(r["end_s"]), "label": r["label"], "tag": r["tag"]}
                for r in csv.DictReader(f)]


def request_bins(run, t0, duration):
    """For web and udp: [answered, sent] for each second of the run, from the normal clients' logs."""
    seconds = math.ceil(duration) + AFTER_S
    bins = {"web": [[0, 0] for _ in range(seconds)], "udp": [[0, 0] for _ in range(seconds)]}
    for log in logs_of(run):
        with open(log, newline="") as f:
            for row in csv.DictReader(f):
                try:
                    second = math.floor(float(row["time"]) - t0)
                except (TypeError, ValueError):
                    continue
                if 0 <= second < seconds:
                    count = bins[kind_of(log)][second]
                    count[0] += row["outcome"] == "ok"
                    count[1] += 1
    while seconds > math.ceil(duration) and not any(b[seconds - 1][1] for b in bins.values()):
        seconds -= 1  # no request was sent after this
    return {kind: counts[:seconds] for kind, counts in bins.items()}


def defense_of(settings):
    """What the controller did, in words: a short name and the details."""
    if settings is None:
        return "Defense not recorded", "This run is older than the controller's record of its settings."
    respond, poll = settings.get("respond") or "", settings.get("poll") or 2.0
    name = {"targeted": "Detector and targeted blocking", "block": "Detector and blocking everything a host sends"
            }.get(respond, "Detector only, no blocking" if settings.get("model") else "No defense")
    details = [f"Polls the switches every {poll:g} s."]
    if respond:
        usual = f" over the last {settings['usual_polls'] * poll:g} s" if settings.get("usual_polls") else ""
        details.append(f"Blocks a host sending {settings['rise']:g} packets/s more than its usual rate{usual}.")
        if settings.get("protect"):
            details.append(f"Never blocks {' or '.join(host_name(ip) for ip in settings['protect'].split(','))}.")
    if settings.get("packet_in_cap"):
        details.append(f"Caps packet-ins at {settings['packet_in_cap']:g}/s per switch.")
    return name, " ".join(details)


def export(run, reader, out, title=None):
    """Writes the run's file; returns its index entry, or why it can't be exported."""
    for name in ("run.json", "labels.csv"):
        if not (run / name).exists():
            return f"no {name} (was the run stopped early?)"
    meta = json.loads((run / "run.json").read_text())
    scenario, t0 = meta["scenario"], meta["start_time"]
    duration = meta["end_time"] - t0
    rows, settings = reader.between(t0 - BEFORE_S, t0 + duration + AFTER_S, shift=-t0)
    if not has_rows({t: rows[t] for t in ("features", "ports")}):
        return "the database has no rows from it (was the controller running, with this database?)"
    defense, detail = defense_of(settings)
    title = title or f"{scenario['name'].capitalize()}, seed {scenario['seed']}: {defense[0].lower()}{defense[1:]}"
    data = {"format": FORMAT, "name": run.name, "title": title, "scenario": scenario, "start_time": t0,
            "duration": duration, "git": meta.get("git"), "failed_processes": meta.get("failed_processes") or [],
            "settings": settings, "defense": defense, "defense_detail": detail,
            "model": model_info(settings["model"]) if settings and settings.get("model") else None,
            "topology": lab_map(), "tables": rows, "stretches": read_stretches(run),
            "requests": request_bins(run, t0, duration)}
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{run.name}.json"
    path.write_text(json.dumps(data, separators=(",", ":"), allow_nan=False))
    recorded = datetime.fromtimestamp(t0, timezone.utc).isoformat(timespec="seconds")
    return {"file": path.name, "name": run.name, "title": title, "scenario": scenario["name"],
            "seed": scenario["seed"], "duration": duration, "defense": defense, "recorded": recorded,
            "bytes": path.stat().st_size}


def update_index(out, entries):
    """Adds the entries to runs/index.json, replacing any with the same file."""
    path = out / "index.json"
    runs = json.loads(path.read_text())["runs"] if path.exists() else []
    for entry in entries:
        at = next((i for i, r in enumerate(runs) if r["file"] == entry["file"]), None)
        if at is None:
            runs.append(entry)
        else:
            runs[at] = entry
    path.write_text(json.dumps({"runs": runs}, indent=1) + "\n")
    return runs


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("runs", type=Path, nargs="+", help="run folders (data/runs/<run>)")
    parser.add_argument("--db", type=Path, default=REPO / "data" / "telemetry.sqlite")
    parser.add_argument("--out", type=Path, default=OUT, help="where the page's runs live (default %(default)s)")
    parser.add_argument("--title", help="the run's name in the page's run picker (one run only)")
    args = parser.parse_args()
    if args.title and len(args.runs) > 1:
        parser.error("--title names one run: export the others separately")
    reader = Reader(args.db)
    if not reader.open():
        sys.exit(f"No database at {args.db}")
    entries = []
    for run in args.runs:
        found = export(run, reader, args.out, args.title)
        if isinstance(found, str):
            print(f"skipped {run.name}: {found}")
            continue
        entries.append(found)
        print(f"{found['file']}: {found['title']} ({found['bytes'] / 1024:,.0f} KB)")
    if not entries:
        sys.exit("Nothing exported.")
    runs = update_index(args.out, entries)
    print(f"\n{args.out / 'index.json'} lists {len(runs)} run{'s' * (len(runs) != 1)}; the page opens "
          f"'{runs[0]['title']}' first.")


if __name__ == "__main__":
    main()
