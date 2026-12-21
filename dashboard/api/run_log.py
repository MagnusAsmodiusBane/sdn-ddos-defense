"""The scenario run going on, read as it goes, so the live page can show its ground truth and how
many of its requests get answered.

topology/scenario.py writes each run to data/runs/<run>/, or data/runs/<batch>/<run>/ when
topology/batch.py runs it. As the run starts, started.json gets the scenario and its start time,
and each normal client adds a line per request to normal/http_<host>.csv or
normal/udp_<host>.csv: time,outcome,latency_ms. run.json appears when the run ends, so the run
going on is a folder without it whose logs changed lately.
"""
import json
import time
from pathlib import Path

FRESH_S = 30  # logs untouched for longer belong to a run that has stopped
KINDS = {"http": "web", "udp": "udp"}  # log name prefix -> the service its requests went to


def kind_of(log):
    return KINDS.get(log.name.split("_", 1)[0])


def logs_of(run):
    return sorted(p for p in (run / "normal").glob("*.csv") if kind_of(p))


class RunTail:
    def __init__(self, runs_dir, look_every_s=2.0):
        self.runs_dir = Path(runs_dir)
        self.look_every_s = look_every_s
        self.run = None       # the run folder being read
        self.started = None   # its started.json, once read
        self.offsets = {}     # log -> bytes of it read so far
        self.looked = float("-inf")

    def going_on(self, now):
        """The run folder whose logs changed most lately, if within FRESH_S and it has no run.json."""
        newest, newest_time = None, now - FRESH_S
        for normal in [*self.runs_dir.glob("*/normal"), *self.runs_dir.glob("*/*/normal")]:
            run = normal.parent
            if (run / "run.json").exists():
                continue
            for log in logs_of(run):
                try:
                    changed = log.stat().st_mtime
                except OSError:
                    continue
                if changed > newest_time:
                    newest, newest_time = run, changed
        return newest

    def read(self, now=None):
        """What's new: {"run": the run's name or None, "started": its started.json if newly read
        (else None), "changed": whether the run is a different one than before, "rows": its new
        requests as [time, "web" or "udp", 1 if answered else 0]}."""
        now = time.time() if now is None else now
        changed = False
        if now - self.looked >= self.look_every_s:
            self.looked = now
            run = self.going_on(now)
            if run != self.run:
                self.run, self.started, self.offsets, changed = run, None, {}, True
        started = None
        if self.run and self.started is None:
            try:
                started = self.started = json.loads((self.run / "started.json").read_text())
            except (OSError, ValueError):
                pass  # from code older than started.json, or not written yet
        rows = []
        for log in logs_of(self.run) if self.run else []:
            rows += self.read_log(log)
        rows.sort(key=lambda row: row[0])
        return {"run": self.run.name if self.run else None, "started": started, "changed": changed, "rows": rows}

    def read_log(self, log):
        """The log's complete lines past what was read before; a line still being written waits."""
        start = self.offsets.get(log, 0)
        try:
            with open(log, "rb") as f:
                f.seek(start)
                data = f.read()
        except OSError:
            return []
        end = data.rfind(b"\n") + 1
        self.offsets[log] = start + end
        rows, kind = [], kind_of(log)
        for line in data[:end].decode(errors="replace").splitlines():
            parts = line.split(",")
            try:
                rows.append([round(float(parts[0]), 3), kind, int(parts[1] == "ok")])
            except (ValueError, IndexError):
                continue  # the header, or a broken line
        return rows
