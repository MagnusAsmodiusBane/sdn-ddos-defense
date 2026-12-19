"""Train the detector the controller runs live, and save it to a file.

    uv run python ml/train.py data/datasets/v1          # writes data/models/v1.pkl

Live there are no labels, so the controller runs online + anomaly the way E6 found it works
without them: the forest as trained, and the anomaly score for what the forest has never seen.
It trains on every window of the dataset at one switch (s1, the core, by default), from every
scenario and seed, as each of E1's folds did but with nothing held out. Start the controller
with --model and the file (see run_controller.py), then check its alarms with ml/live_check.py.

A model file is a Python pickle, and loading one can run any code in it: load only your own.
"""
import argparse
import pickle
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from ml.detectors import Online  # noqa: E402
from ml.scoring import load_windows  # noqa: E402


def train(rows, seed=0):
    """online + anomaly, fitted on these windows (a table as load_windows gives it)."""
    return Online(seed=seed, label_share=0.0, anomaly_score=True).fit(rows)


def note(rows, dataset, switch):
    """What a model was trained on. quietest_pkts_per_s: the fewest packets/s in any training
    window. Every one came from a network with its clients running, so the controller doesn't
    judge a quieter window, such as an idle network before a run starts or after it ends."""
    return {"dataset": dataset, "switch": switch, "runs": int(rows["run"].nunique()), "windows": len(rows),
            "seeds": sorted(int(s) for s in rows["seed"].unique()),
            "quietest_pkts_per_s": float(rows["pkts_per_s"].min()), "trained": time.strftime("%Y-%m-%d %H:%M")}


def save_model(detector, path, about):
    """Write the detector and a note of what it was trained on (a dict) to a file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        pickle.dump({"detector": detector, "about": about}, f)


def load_model(path):
    """The detector and its note, from a file save_model wrote."""
    with open(path, "rb") as f:
        saved = pickle.load(f)
    return saved["detector"], saved["about"]


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset", type=Path, help="a folder of Parquet files from ml/dataset.py")
    parser.add_argument("--switch", type=int, default=1, help="the switch whose windows to train on (default 1)")
    parser.add_argument("--out", type=Path, help="where to write the model (default data/models/<dataset>.pkl)")
    args = parser.parse_args()
    if not any(args.dataset.glob("*.parquet")):
        sys.exit(f"No Parquet files in {args.dataset}. Make them with ml/dataset.py first.")
    out = args.out or REPO / "data" / "models" / f"{args.dataset.name}.pkl"

    rows, periods = load_windows(args.dataset, args.switch)
    began = time.time()
    detector = train(rows)
    about = note(rows, args.dataset.name, args.switch)
    save_model(detector, out, about)

    kinds = rows["kind"].value_counts()
    seeds = ", ".join(str(s) for s in about["seeds"])
    print(f"Trained online + anomaly on {len(rows):,} windows at s{args.switch} from {len(periods)} runs "
          f"(seeds {seeds}) in {time.time() - began:.1f} s.")
    print("Windows by kind: " + ", ".join(f"{kind} {n:,}" for kind, n in kinds.items()))
    print(f"Anomaly cutoff: {detector.cutoff:.3f}, above 99% of the normal training windows, "
          "leaving out the 10 s after each attack.")
    print(f"The quietest training window carried {about['quietest_pkts_per_s']:.0f} packets/s: the controller "
          "won't judge a quieter one.")
    shown = out.relative_to(REPO) if out.is_absolute() and out.is_relative_to(REPO) else out
    print(f"Wrote {shown} ({out.stat().st_size / 1e6:.1f} MB). Start the controller with it:")
    print(f"    uv run python run_controller.py --model {shown}")


if __name__ == "__main__":
    main()
