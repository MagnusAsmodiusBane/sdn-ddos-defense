"""Tests for E5's summary (experiments/e5_polling.py): three made-up runs alike but for how often
the controller polled, measured as E4 measures them (tests/test_e4.py makes them)."""
import json
import sqlite3

import pytest
from test_e4 import SETTINGS, T0, fill_database, make_run

from experiments import e5_polling as e5
from experiments.e4_mitigation import measure_all


@pytest.fixture
def parts(tmp_path):
    runs = []
    for i, poll in enumerate((5.0, 1.0, 2.0)):  # in no particular order
        start = T0 + 1000 * i
        run = make_run(tmp_path / f"e5-poll{poll:g}", f"demo-seed12-2026122{i}-200000", start)
        fill_database(tmp_path / "telemetry.sqlite", start, {**SETTINGS, "poll": poll}, every=poll)
        runs.append((run, json.loads((run / "run.json").read_text())))
    return measure_all(runs, sqlite3.connect(tmp_path / "telemetry.sqlite"))


def test_one_row_per_poll_interval(parts):
    table = e5.summary(parts)
    assert table["poll"].tolist() == [1.0, 2.0, 5.0] and table["runs"].tolist() == [1, 1, 1]
    assert table["quiet_alarm_s"].tolist() == [1.0, 2.0, 5.0]  # the same calm alarm window, 1, 2 or 5 s long
    assert table["alarm_after_s"].tolist() == pytest.approx([(2.4 + 2.4 + 2.0) / 3] * 3)
    assert table["block_after_s"].tolist() == pytest.approx([(2.4 + 2.4 + 1.0) / 3] * 3)
    assert table["web_ok"].tolist() == pytest.approx([(0.75 + 1.0 + 0.55) / 3] * 3)
    assert set(table["worst_attack"]) == {"udp 85-95 s"} and table["worst_web_ok"].tolist() == pytest.approx([0.55] * 3)
    assert table["calm_cpu_pct"].tolist() == pytest.approx([2.0] * 3)
    assert table["busiest_attack"].tolist() == ["udp 70-80 s", "udp 70-80 s", "syn"]  # 5 s polls missed the peak
    assert table["busiest_cpu_pct"].tolist() == pytest.approx([6.8, 11.6, 2.0])  # 50% for 1 s, 2 s, or never
    assert table["most_rules"].tolist() == [1030, 1030, 1030]


def test_each_table_prints_a_line_per_poll_interval(parts, capsys):
    e5.print_summary(e5.summary(parts))
    lines = [line.split() for line in capsys.readouterr().out.splitlines()]
    assert ["1", "s", "1", "2.3", "1.9", "77%", "udp", "85-95", "s:", "55%"] in lines
    assert ["2", "s", "2.0", "2", "12", "(udp", "70-80", "s)", "1,030"] in lines
    assert ["5", "s", "5.0", "2", "2", "(syn)", "1,030"] in lines
