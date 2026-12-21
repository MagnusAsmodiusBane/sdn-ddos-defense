"""What the page needs to know about the detector a run used: its anomaly score's cutoff, for
the line the detector chart draws, and the note ml/train.py saved with it."""
import math
from functools import lru_cache
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


@lru_cache(maxsize=8)
def model_info(path):
    """{"path", "cutoff", "about"} for a model file (relative to the repo, as the controller was
    given it), with cutoff and about None if it can't be read. Loading it takes a second or two."""
    found = {"path": path, "cutoff": None, "about": None}
    full = Path(path) if Path(path).is_absolute() else REPO / path
    try:
        from ml.train import load_model  # loads river and scikit-learn, so only when needed
        detector, about = load_model(full)
    except Exception:  # a missing, moved or unreadable file: the chart just goes without the line
        return found
    cutoff = getattr(detector, "cutoff", None)
    if cutoff is not None and math.isfinite(float(cutoff)):
        found["cutoff"] = round(float(cutoff), 4)
    found["about"] = {k: v for k, v in (about or {}).items()  # what JSON can carry
                      if isinstance(v, (str, int, bool)) or (isinstance(v, float) and math.isfinite(v))}
    return found
