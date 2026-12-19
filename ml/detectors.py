"""The four detectors E1 compares. They read the same windows (one row per poll of a switch)
and say, window by window, whether each looks like an attack.

    threshold   packets/s above a level tuned on the training windows
    entropy     source entropy more than 3 standard deviations above calm training windows,
                or destination entropy more than 3 below
    forest      a scikit-learn random forest, trained once
    online      river's adaptive random forest (10 trees, each with its own ADWIN drift
                detector), which keeps learning from the labels it is given while it runs,
                optionally with a Half-Space Trees anomaly score that learns what normal
                traffic looks like and flags what doesn't: anything scoring above 99% of the
                normal training windows, leaving out the 10 s after each attack

Each has fit(train), on a table of training windows, and predict(test), which takes windows
in time order and returns True for each one that looks like an attack. The alarm rule (two
such windows in a row) is applied afterwards, in ml/scoring.py.
"""
import random
import sys
from collections import deque
from pathlib import Path

import numpy as np
import pandas as pd
from river import anomaly, drift
from river import forest as river_forest
from sklearn.ensemble import RandomForestClassifier

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from controller.features import COLUMNS  # noqa: E402

FEATURES = [c for c in COLUMNS if c != "busiest_port"]  # a port number names a port; its size means nothing
HEAVY_TAILED = ["pkts_per_s", "bytes_per_s", "drops_per_s", "active_flows", "new_flows_per_s",
                "packet_ins_per_s", "median_pkts_per_flow"]


def model_inputs(rows):
    """The features as the models see them: heavy-tailed counts and rates on a log scale."""
    x = rows[FEATURES].astype(float)
    x[HEAVY_TAILED] = np.log1p(x[HEAVY_TAILED])
    return x


def window_inputs(row):
    """model_inputs for one window, a dict such as a feature row the controller makes."""
    return model_inputs(pd.DataFrame([row])).to_dict("records")[0]


def clearly_labelled(rows):
    """Windows wholly inside an attack or wholly outside one; the ones that straddle are ambiguous."""
    return rows[(rows["attack_share"] == 0) | (rows["attack_share"] == 1)]


class Threshold:
    name = "threshold"

    def fit(self, train):
        """Pick the packets/s level that gives the best F1 score on the training windows."""
        rows = clearly_labelled(train)
        x, y = rows["pkts_per_s"].to_numpy(), (rows["attack_share"] == 1).to_numpy()
        best = -1.0
        for level in np.unique(np.quantile(x, np.linspace(0, 1, 201))):
            alarm = x > level
            hits = (alarm & y).sum()
            f1 = 2 * hits / (alarm.sum() + y.sum()) if hits else 0.0
            if f1 > best:
                best, self.level = f1, level
        return self

    def predict(self, test):
        return (test["pkts_per_s"] > self.level).to_numpy()


class Entropy:
    name = "entropy"
    SIGMAS = 3

    def fit(self, train):
        """Mean and spread of both entropies in calm training windows: no attack, no flash crowd."""
        calm = train[(train["attack_share"] == 0) & ~train["flash_crowd"]]
        self.normal = {c: (calm[c].mean(), max(calm[c].std(), 1e-6)) for c in ("src_entropy", "dst_entropy")}
        return self

    def predict(self, test):
        (src_mean, src_sd), (dst_mean, dst_sd) = self.normal["src_entropy"], self.normal["dst_entropy"]
        rises = (test["src_entropy"] - src_mean) / src_sd > self.SIGMAS
        falls = (dst_mean - test["dst_entropy"]) / dst_sd > self.SIGMAS
        return (rises | falls).to_numpy()


class Forest:
    name = "forest"

    def __init__(self, seed=0):
        self.model = RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=-1)

    def fit(self, train):
        rows = clearly_labelled(train)
        self.model.fit(model_inputs(rows), rows["attack_share"] == 1)
        return self

    def predict(self, test):
        attack_column = list(self.model.classes_).index(True)
        return self.model.predict_proba(model_inputs(test))[:, attack_column] >= 0.5


class Online:
    """Learns from all training labels first, then keeps learning while it runs, from a share of
    the labels released some time late, as an analyst confirming alerts would provide them.
    Test-then-train: each window is predicted before anything is learned from it.

    Each of the forest's trees has two ADWIN detectors watching its error rate: a warning starts
    a background tree, and a confirmed drift swaps it in. With drift_detection=False the trees get
    no detectors, so none is ever replaced and they can only keep growing (E6 compares the two)."""

    def __init__(self, seed=0, label_delay=30.0, label_share=0.2, anomaly_score=True, drift_detection=True):
        self.name = "online + anomaly" if anomaly_score else "online"
        if not drift_detection:
            self.name += ", drift detection off"
        self.seed, self.label_delay, self.label_share = seed, label_delay, label_share
        self.anomaly_score = anomaly_score
        if drift_detection:
            detectors = {"drift_detector": drift.ADWIN(delta=0.001), "warning_detector": drift.ADWIN(delta=0.01)}
        else:
            detectors = {"drift_detector": drift.NoDrift(), "warning_detector": drift.NoDrift()}
        self.forest = river_forest.ARFClassifier(n_models=10, seed=seed, **detectors)
        self.normal = anomaly.HalfSpaceTrees(n_trees=25, height=8, window_size=250, seed=seed)

    def scaled(self, x):
        """Features squeezed into [0, 1] by the training windows' range, as Half-Space Trees needs."""
        return {c: min(max((v - self.low[c]) / self.span[c], 0.0), 1.0) for c, v in x.items()}

    def learn(self, x, attack):
        self.forest.learn_one(x, attack)
        if not attack:
            self.normal.learn_one(self.scaled(x))  # it models normal traffic only

    def fit(self, train):
        """Learns the training windows in time order, then sets the anomaly score's cutoff. Keeps
        the scores of the normal windows in self.normal_scores, by row of train, including those
        the cutoff leaves out, so other cutoffs can be tried (experiments/e2_cutoffs.py)."""
        rows = train.sort_values("time")
        inputs = model_inputs(rows)
        self.low = inputs.min().to_dict()
        self.span = {c: (inputs[c].max() - self.low[c]) or 1.0 for c in FEATURES}
        scores, scored_rows, normal_seen = [], [], 0
        for row, x, share in zip(rows.index, inputs.to_dict("records"), rows["attack_share"]):
            if share == 0:
                # Score each normal window (calm, flash crowd or just after an attack) before learning
                # it, as a new window would be scored. Skip the first ones: until it has seen two
                # windows' worth, the score means little.
                if normal_seen >= 2 * self.normal.window_size:
                    scores.append(self.normal.score_one(self.scaled(x)))
                    scored_rows.append(row)
                normal_seen += 1
            if share in (0, 1):
                self.learn(x, bool(share == 1))
        self.normal_scores = pd.Series(scores, index=scored_rows, dtype=float)
        # An anomaly score above what 99% of normal windows got counts as an attack. The windows in
        # the 10 s after an attack (kind "aftermath", see ml/scoring.py) are left out: the attack's
        # leftover rules are still in the tables, so they score high and would push the cutoff up.
        if "kind" in rows:
            after_attack = rows.loc[self.normal_scores.index, "kind"].eq("aftermath").to_numpy()
            calibration = self.normal_scores[~after_attack]
        else:
            calibration = self.normal_scores
        self.cutoff = np.quantile(calibration, 0.99) if len(calibration) else 1.0
        return self

    def predict(self, test):
        """Also keeps, for the windows just predicted, each one's anomaly score (self.scores, NaN
        without the anomaly score) and the positions in test at which the forest's ADWIN drift
        detectors fired (self.drifts, one entry per detection)."""
        rng = random.Random(self.seed)
        pending = deque()  # labels on their way: (time they arrive, features, attack?)
        flags, self.scores, self.drifts = [], [], []
        drifts_seen = self.forest.n_drifts_detected()
        windows = zip(model_inputs(test).to_dict("records"), test["time"], test["attack_share"])
        for position, (x, now, share) in enumerate(windows):
            while pending and pending[0][0] <= now:
                _, old_x, attack = pending.popleft()
                self.learn(old_x, attack)
            drifts = self.forest.n_drifts_detected()
            self.drifts += [position] * (drifts - drifts_seen)
            drifts_seen = drifts
            attack, _, score = self.flag_one(x)
            flags.append(attack)
            self.scores.append(score)
            if share in (0, 1) and rng.random() < self.label_share:
                pending.append((now + self.label_delay, x, bool(share == 1)))
        return np.array(flags)

    def flag_one(self, x):
        """Judges one window (a dict of model inputs) and learns nothing from it: whether it looks
        like an attack, the forest's probability that it is one, and its anomaly score (NaN
        without the anomaly score). The forest's say-so or a score above the cutoff flags it."""
        proba = self.forest.predict_proba_one(x).get(True, 0.0)
        score = self.normal.score_one(self.scaled(x)) if self.anomaly_score else np.nan
        return bool(proba >= 0.5 or score > self.cutoff), proba, score


def make_detectors(seed=0):
    return [Threshold(), Entropy(), Forest(seed), Online(seed, anomaly_score=False), Online(seed)]
