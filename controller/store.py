"""Save feature rows, per-port rates and live detections to SQLite while the controller runs.

Rows are kept by time, so a scenario's rows are the ones between its start and
end times (in its run.json). Labels are joined on later.
"""
import sqlite3
import threading
from pathlib import Path

from controller.features import COLUMNS, PORT_COUNTERS

FEATURE_COLUMNS = ["time", "dpid", "interval", "controller_cpu", *COLUMNS]
PORT_COLUMNS = ["time", "dpid", "port", *PORT_COUNTERS]
# A live verdict on one feature row (detection.py), with the same time and dpid as the row
DETECTION_COLUMNS = ["time", "dpid", "flag", "forest_proba", "score", "alarm"]


class Store:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        # Write-ahead logging without a disk sync on every commit: a commit takes
        # microseconds instead of milliseconds. A crash can lose the last rows.
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.lock = threading.Lock()
        self.create("features", FEATURE_COLUMNS)
        self.create("ports", PORT_COLUMNS)
        self.create("detections", DETECTION_COLUMNS)

    def create(self, table, columns):
        self.db.execute(f"CREATE TABLE IF NOT EXISTS {table} ({', '.join(f'{c} REAL' for c in columns)})")
        self.db.execute(f"CREATE INDEX IF NOT EXISTS {table}_time ON {table} (time)")
        existing = [row[1] for row in self.db.execute(f"PRAGMA table_info({table})")]
        if existing != columns:
            raise SystemExit(f"{table} in the database has other columns than this code expects. "
                             "Move the old database aside, or pass --db with a new file name.")

    def add(self, features, ports):
        """features: one dict with FEATURE_COLUMNS; ports: a list of dicts with PORT_COLUMNS."""
        with self.lock:
            self.db.execute(f"INSERT INTO features VALUES ({', '.join('?' * len(FEATURE_COLUMNS))})",
                            [features[c] for c in FEATURE_COLUMNS])
            self.db.executemany(f"INSERT INTO ports VALUES ({', '.join('?' * len(PORT_COLUMNS))})",
                                [[p[c] for c in PORT_COLUMNS] for p in ports])
            self.db.commit()

    def add_detection(self, detection):
        """detection: one dict with DETECTION_COLUMNS."""
        with self.lock:
            self.db.execute(f"INSERT INTO detections VALUES ({', '.join('?' * len(DETECTION_COLUMNS))})",
                            [detection[c] for c in DETECTION_COLUMNS])
            self.db.commit()
