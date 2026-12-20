"""Save feature rows, per-port rates, live detections, blocks and the controller's settings to SQLite.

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
# A block put on or lifted (mitigation.py): action is "block" or "unblock"; rate and baseline
# are the host's packets/s then and its usual packets/s before the block; what is what it drops
ACTION_COLUMNS = ["time", "dpid", "port", "mac", "ip", "action", "rate", "baseline", "what"]
# The controller's settings each time it starts (telemetry.py), so a run can be matched with the
# defense it ran under: the detector's model and switch, the response, the packet-in cap, and how
# many calm polls a host's usual rate comes from (empty in sessions from before it was recorded)
SESSION_COLUMNS = ["time", "poll", "model", "switch", "respond", "rise", "protect", "packet_in_cap", "usual_polls"]
TEXT_COLUMNS = {"mac", "ip", "action", "what", "model", "respond", "protect"}
ADDED_LATER = {"what", "usual_polls"}  # columns added after their table first shipped: an older table gets them, empty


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
        self.create("actions", ACTION_COLUMNS)
        self.create("sessions", SESSION_COLUMNS)

    def create(self, table, columns):
        types = ", ".join(f"{c} {'TEXT' if c in TEXT_COLUMNS else 'REAL'}" for c in columns)
        self.db.execute(f"CREATE TABLE IF NOT EXISTS {table} ({types})")
        self.db.execute(f"CREATE INDEX IF NOT EXISTS {table}_time ON {table} (time)")
        existing = [row[1] for row in self.db.execute(f"PRAGMA table_info({table})")]
        newer = columns[len(existing):]
        if existing == columns[:len(existing)] and set(newer) <= ADDED_LATER:  # a table from older code
            for column in newer:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {column} "
                                f"{'TEXT' if column in TEXT_COLUMNS else 'REAL'}")
            existing = columns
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
        self.insert("detections", DETECTION_COLUMNS, detection)

    def add_action(self, action):
        """action: one dict with ACTION_COLUMNS."""
        self.insert("actions", ACTION_COLUMNS, action)

    def add_session(self, session):
        """session: one dict with SESSION_COLUMNS."""
        self.insert("sessions", SESSION_COLUMNS, session)

    def insert(self, table, columns, row):
        with self.lock:
            self.db.execute(f"INSERT INTO {table} VALUES ({', '.join('?' * len(columns))})", [row[c] for c in columns])
            self.db.commit()
