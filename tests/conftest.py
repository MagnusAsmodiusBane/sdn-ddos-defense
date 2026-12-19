"""Test data shared by several test files."""
import numpy as np
import pandas as pd
import pytest

from ml.detectors import FEATURES


@pytest.fixture(scope="module")
def obvious():
    """Calm windows, then floods that change packets/s and the entropies a lot, twice over:
    (train, test), each 200 calm windows, 100 of a flood and 100 calm again."""
    rng = np.random.default_rng(1)

    def make(n, start_time, attack):
        rows = pd.DataFrame({c: rng.normal(1.0, 0.05, n) for c in FEATURES})
        rows["pkts_per_s"] = rng.normal(5000 if attack else 400, 50, n)
        rows["src_entropy"] = rng.normal(1.9, 0.05, n)
        rows["dst_entropy"] = rng.normal(0.2 if attack else 1.5, 0.05, n)
        rows["busiest_port"] = 1
        rows["time"] = start_time + 2.0 * np.arange(n)
        rows["attack_share"] = 1.0 if attack else 0.0
        rows["flash_crowd"] = False
        return rows

    def part(start):
        return pd.concat([make(200, start, False), make(100, start + 400, True), make(100, start + 600, False)],
                         ignore_index=True)

    return part(0.0), part(10_000.0)
