"""Phase 5: live detection.

With --model, the controller judges each poll of one switch (s1, the core, by
default) with a detector that ml/train.py saved, the way the experiments judged
recorded windows: a window is flagged when the forest says attack or its anomaly
score is above the cutoff, and an alarm needs two flagged windows in a row, so
one odd window can't set it off. It learns nothing while it runs, since nobody
supplies labels live.

It judges only windows like the ones it learned from. Every training window came
from a network with its clients running, so a window quieter than the quietest
of them, such as an idle network before a run starts or after it ends, gets no
verdict. A window like that, or the switch connecting or disconnecting, also
makes it start afresh: the window after has no previous one, and any alarm going
on ends.

Each verdict goes to SQLite beside its feature row, and an alarm starting or
ending goes to the log. os-ken stays out of this file too, so tests can feed it
feature rows.
"""
import logging

from controller.store import DETECTION_COLUMNS
from ml.detectors import window_inputs
from ml.train import load_model


class LiveDetector:
    def __init__(self, path=None, switch=1, log=None, quietest=0.0):
        """path: a model ml/train.py saved. Without one, each window's verdict has to come with it, as
        for an experiment replaying a detector's verdicts (experiments/e3_collateral.py), and quietest
        is the floor."""
        self.detector, self.about = load_model(path) if path else (None, {"quietest_pkts_per_s": quietest})
        self.cutoff = getattr(self.detector, "cutoff", float("nan"))  # the anomaly score's, for the log
        self.switch = switch
        self.quietest = self.about.get("quietest_pkts_per_s", 0.0)  # a model saved without it judges every window
        self.log = log or logging.getLogger("Detection")
        self.flagged = False      # whether the switch's previous window was flagged
        self.alarm_since = None   # when the alarm going on started, or None
        self.calm = False         # whether the switch's last window was judged and not flagged

    def judge(self, row, judged=None):
        """A verdict on a feature row from telemetry.py, as a dict with DETECTION_COLUMNS, or
        None if the row is from another switch or too quiet to judge. judged: the row's (flag,
        forest probability, anomaly score) if already worked out; otherwise the model works them out."""
        if row["dpid"] != self.switch:
            return None
        if row["pkts_per_s"] < self.quietest:
            self.start_afresh("too little traffic to judge", row["time"])
            return None
        flag, proba, score = judged if judged is not None else self.detector.flag_one(window_inputs(row))
        alarm, self.flagged, self.calm = flag and self.flagged, flag, not flag
        if alarm and self.alarm_since is None:
            self.alarm_since = row["time"]
            self.log.warning("ALARM at s%d: attack suspected (forest %.2f, anomaly score %.2f, cutoff %.2f)",
                             self.switch, proba, score, self.cutoff)
        elif not alarm and self.alarm_since is not None:
            self.log.warning("alarm at s%d over after %.0f s", self.switch, row["time"] - self.alarm_since)
            self.alarm_since = None
        verdict = {"time": row["time"], "dpid": row["dpid"], "flag": flag, "forest_proba": proba,
                   "score": score, "alarm": alarm}
        return {c: verdict[c] for c in DETECTION_COLUMNS}

    def start_afresh(self, why, now):
        """Forget the previous window, so the next one can't make an alarm with it, and end any
        alarm going on, saying why."""
        if self.alarm_since is not None:
            self.log.warning("alarm at s%d over after %.0f s: %s", self.switch, now - self.alarm_since, why)
        self.flagged, self.alarm_since, self.calm = False, None, False
