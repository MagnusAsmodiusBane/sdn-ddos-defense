"""Read the controller's SQLite rows for the dashboard: a stretch of time for a recorded run, and
the rows added since the last read for the live page.

The controller keeps writing data/telemetry.sqlite while this reads it. In WAL mode a reader sees
everything committed so far and doesn't hold up the writer. Rows are never deleted, so each
table's rowid only grows, and the live page asks for the rows past the last one it got.
"""
import math
import os
import sqlite3
from pathlib import Path

from controller.mitigation import HOLD_S
from controller.store import ACTION_COLUMNS, DETECTION_COLUMNS, SESSION_COLUMNS

# The columns the page uses from each table, with the decimals each is rounded to (None: text)
TABLES = {
    "features": {"time": 3, "dpid": 0, "interval": 3, "pkts_per_s": 1, "bytes_per_s": 0, "active_flows": 0,
                 "new_flows_per_s": 1, "packet_ins_per_s": 1, "controller_cpu": 3},
    "ports": {"time": 3, "dpid": 0, "port": 0, "rx_packets": 1, "tx_packets": 1},
    "detections": {"time": 3, "dpid": 0, "flag": 0, "forest_proba": 4, "score": 4, "alarm": 0},
    "actions": {"time": 3, "dpid": 0, "port": 0, "mac": None, "ip": None, "action": None, "rate": 1,
                "baseline": 1, "what": None},
    "sessions": {"time": 3, "poll": 3, "model": None, "switch": 0, "respond": None, "rise": 1, "protect": None,
                 "packet_in_cap": 1, "usual_polls": 0},
}
assert list(TABLES["detections"]) == DETECTION_COLUMNS and list(TABLES["actions"]) == ACTION_COLUMNS
assert list(TABLES["sessions"]) == SESSION_COLUMNS
MOST_ROWS = 20_000  # per table and read: a page far behind catches up over several reads


def rounded(value, decimals):
    if decimals is None or value is None or isinstance(value, str):
        return value
    if isinstance(value, float) and not math.isfinite(value):
        return None  # JSON has no NaN
    return int(round(value)) if decimals == 0 else round(value, decimals)


def encode_cursor(cursor):
    """A cursor ({table: last rowid read}) as text, for a server-sent event's id."""
    return ";".join(f"{table}:{cursor.get(table, 0)}" for table in TABLES)


def decode_cursor(text):
    """The cursor an event id carried, or None if it isn't one."""
    try:
        cursor = {table: int(rowid) for table, rowid in (part.split(":") for part in (text or "").split(";"))}
    except ValueError:
        return None
    return cursor if set(cursor) == set(TABLES) and min(cursor.values()) >= 0 else None


class Reader:
    def __init__(self, path):
        self.path = Path(path)
        self.db = None
        self.file = None  # (device, inode) of the file opened, to notice a new database in its place

    def open(self):
        """Opens the database if it exists. Returns whether a new file was opened: the first time,
        and when the file was replaced (say, the old one moved aside), so rows read before are gone."""
        try:
            stat = os.stat(self.path)
        except OSError:
            self.close()
            return False
        if self.db is not None and (stat.st_dev, stat.st_ino) == self.file:
            return False
        self.close()
        self.db = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, check_same_thread=False)
        self.file = (stat.st_dev, stat.st_ino)
        return True

    def close(self):
        if self.db is not None:
            self.db.close()
        self.db, self.file = None, None

    def present(self, table):
        """The page's columns this database's table has: none if the table isn't there yet, fewer in
        a table from older code. Looked up on every read, as the controller may add them later."""
        have = {row[1] for row in self.db.execute(f"PRAGMA table_info({table})")}
        return [c for c in TABLES[table] if c in have]

    def select(self, table, where, args, shift=0.0, with_rowid=False, limit=None):
        """{"columns": the page's columns, "rows": [...]}, rows in rowid order, at most limit of them;
        a column the table lacks is None. Times are shifted by shift seconds. With with_rowid, also
        the last rowid read."""
        columns, present = list(TABLES[table]), self.present(table)
        found = []
        if present:
            query = f"SELECT rowid, {', '.join(present)} FROM {table} WHERE {where} ORDER BY rowid"
            found = self.db.execute(query + (f" LIMIT {int(limit)}" if limit else ""), args).fetchall()
        rows = []
        for record in found:
            values = dict(zip(present, record[1:]))
            if values.get("time") is not None:
                values["time"] += shift
            rows.append([rounded(values.get(c), TABLES[table][c]) for c in columns])
        table_rows = {"columns": columns, "rows": rows}
        return (table_rows, found[-1][0] if found else None) if with_rowid else table_rows

    def between(self, start, end, shift=0.0):
        """Every table's rows from start to end (seconds since the epoch), times shifted by shift,
        and the controller's settings in force at start, if it recorded them."""
        batch = {table: self.select(table, "time >= ? AND time <= ?", (start, end), shift) for table in TABLES}
        return batch, self.settings_at(start)

    def settings_at(self, when):
        """The session in force at a time (the controller's last start before it) as a dict, or None."""
        present = self.present("sessions")
        row = self.db.execute(f"SELECT {', '.join(present)} FROM sessions WHERE time <= ? ORDER BY time DESC "
                              "LIMIT 1", (when,)).fetchone() if present else None
        if row is None:
            return None
        values = dict(zip(present, row))
        return {c: rounded(values.get(c), d) for c, d in TABLES["sessions"].items()}

    def last_rowids(self):
        cursor = {}
        for table in TABLES:
            if self.present(table):
                cursor[table] = self.db.execute(f"SELECT COALESCE(MAX(rowid), 0) FROM {table}").fetchone()[0]
            else:
                cursor[table] = 0
        return cursor

    def since(self, start):
        """The rows from start on, and the cursor to read on from. Sessions also include the one in
        force at start, and actions the blocks that may still be on then (a block lasts at most
        HOLD_S), so the page knows the controller's settings and every block in force."""
        cursor = self.last_rowids()  # read first: a row added meanwhile comes with the next read
        batch = {}
        for table in TABLES:
            if table == "sessions":
                where, args = ("rowid <= ? AND time >= COALESCE((SELECT MAX(time) FROM sessions WHERE time <= ?), ?)",
                               (cursor[table], start, start))
            else:
                since = start - HOLD_S if table == "actions" else start
                where, args = "rowid <= ? AND time >= ?", (cursor[table], since)
            batch[table] = self.select(table, where, args)
        return batch, cursor

    def after(self, cursor):
        """The rows added since the cursor, at most MOST_ROWS per table, and the cursor after them.
        A table whose rowids went backwards (the file was emptied in place) is read from its start."""
        batch, moved = {}, dict(cursor)
        for table in TABLES:
            last = cursor.get(table, 0)
            if self.present(table):
                newest = self.db.execute(f"SELECT COALESCE(MAX(rowid), 0) FROM {table}").fetchone()[0]
                if newest < last:
                    last = 0
            batch[table], read = self.select(table, "rowid > ?", (last,), with_rowid=True, limit=MOST_ROWS)
            moved[table] = read if read is not None else last
        return batch, moved


def has_rows(batch):
    return any(table["rows"] for table in batch.values())
