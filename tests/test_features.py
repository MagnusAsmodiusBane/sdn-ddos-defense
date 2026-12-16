"""Unit tests for controller/features.py and controller/store.py on small hand-made polls,
where the right answer is known exactly. Run them with: uv run pytest
"""
import sqlite3

import pytest

from controller import features
from controller.features import FORWARD_PRIORITY, ICMP, IPV4, TABLE_MISS_PRIORITY, TCP, UDP
from controller.store import FEATURE_COLUMNS, Store

WEB = "10.0.0.100"


def rule(src, dst, proto, packets, duration=5.0):
    """An IPv4 forwarding rule as controller/app.py installs it and telemetry.py records it."""
    return {"priority": FORWARD_PRIORITY,
            "match": {"eth_type": IPV4, "ipv4_src": src, "ipv4_dst": dst, "ip_proto": proto},
            "packets": packets, "bytes": 100 * packets, "duration": duration}


def table_miss(packets):
    return {"priority": TABLE_MISS_PRIORITY, "match": {}, "packets": packets, "bytes": 100 * packets,
            "duration": 60.0}


def port(number, rx_packets=0, rx_bytes=0, rx_dropped=0, tx_dropped=0):
    return {"port": number, "rx_packets": rx_packets, "tx_packets": 0, "rx_bytes": rx_bytes,
            "tx_bytes": 0, "rx_dropped": rx_dropped, "tx_dropped": tx_dropped}


def poll(time, flows=(), ports=()):
    return {"time": time, "dpid": 1, "flows": list(flows), "ports": list(ports)}


def test_traffic_rates_come_from_the_port_counters():
    prev = poll(100.0, ports=[port(1, 1000, 100_000), port(2, 500, 25_000)])
    curr = poll(102.0, ports=[port(1, 1400, 140_000, rx_dropped=6), port(2, 600, 30_000, tx_dropped=4)])
    row = features.compute(prev, curr)
    assert row["pkts_per_s"] == 250        # 400 + 100 packets in 2 s
    assert row["bytes_per_s"] == 22_500
    assert row["avg_pkt_size"] == 90
    assert row["drops_per_s"] == 5         # 6 + 4 drops in 2 s
    assert row["busiest_port"] == 1
    assert row["busiest_port_share"] == 0.8


def test_packet_ins_are_counted_by_the_table_miss_rule():
    prev = poll(0.0, [table_miss(1000)])
    curr = poll(2.0, [table_miss(1600)])
    assert features.compute(prev, curr)["packet_ins_per_s"] == 300


def test_counters_that_go_down_give_zero_not_a_negative_rate():
    """A switch that restarts starts its counters from zero."""
    prev = poll(10.0, [table_miss(5000)], [port(1, 9000, 900_000)])
    curr = poll(12.0, [table_miss(40)], [port(1, 30, 3000)])
    row = features.compute(prev, curr)
    assert row["packet_ins_per_s"] == 0
    assert row["pkts_per_s"] == 0


def test_a_rule_is_new_if_the_last_poll_did_not_have_it():
    a, b, c = (("10.0.0.1", WEB, TCP), ("10.0.0.2", WEB, TCP), ("10.0.0.3", WEB, TCP))
    prev = poll(0.0, [rule(*a, 50, duration=8.0), rule(*b, 80, duration=8.0)])
    curr = poll(2.0, [
        rule(*a, 70, duration=0.1),  # sent again by the controller: age reset, count kept, so not new
        rule(*b, 5, duration=1.0),   # expired and came back: its count went down, so new
        rule(*c, 7, duration=1.5),   # not there before, so new
    ])
    window, new = features.flow_packets(prev, curr)
    assert window == {a: 20, b: 5, c: 7}
    assert sorted(new) == [b, c]
    row = features.compute(prev, curr)
    assert row["active_flows"] == 3
    assert row["new_flows_per_s"] == 1


def test_only_ipv4_forwarding_rules_count_as_flows():
    arp = {"priority": FORWARD_PRIORITY, "packets": 9, "bytes": 540, "duration": 3.0,
           "match": {"in_port": 1, "eth_type": 0x0806, "eth_src": "00:00:00:00:00:01",
                     "eth_dst": "00:00:00:00:00:64"}}
    flows = [table_miss(10), arp, rule("10.0.0.1", WEB, TCP, 4)]
    assert [features.flow_key(f) for f in flows] == [None, None, ("10.0.0.1", WEB, TCP)]
    assert features.compute(poll(0.0, flows), poll(1.0, flows))["active_flows"] == 1


def test_entropy():
    assert features.entropy({}) == 0
    assert features.entropy({"a": 7}) == 0
    assert features.entropy({"a": 4, "b": 0}) == 0  # values seen zero times don't count
    assert features.entropy({"a": 1, "b": 1}) == 1
    assert features.entropy({f"10.0.0.{i}": 5 for i in range(8)}) == pytest.approx(3)
    assert features.entropy({"a": 3, "b": 1}) == pytest.approx(0.8113, abs=1e-4)


def test_a_spoofed_flood_shows_in_new_rule_entropy_and_not_in_packet_counts():
    """Each fake source's packet goes to the controller, which installs a rule that never
    matches again. Those rules carry no packets, so packet-weighted features miss the
    flood; counting each new rule once finds it."""
    talk = [("10.0.0.1", WEB, TCP), (WEB, "10.0.0.1", TCP)]
    prev = poll(0.0, [rule(*talk[0], 1000), rule(*talk[1], 900)])
    spoofed = [rule(f"77.0.0.{i}", WEB, ICMP, 0, duration=1.0) for i in range(256)]
    curr = poll(2.0, [rule(*talk[0], 1200), rule(*talk[1], 1080), *spoofed])
    row = features.compute(prev, curr)
    assert row["new_flows_per_s"] == 128
    assert row["new_src_entropy"] == pytest.approx(8)  # 256 sources, one new rule each
    assert row["new_dst_entropy"] == 0                 # one victim
    assert row["src_entropy"] == pytest.approx(features.entropy({"10.0.0.1": 200, WEB: 180}))
    assert row["icmp_share"] == 0                      # no flood packet went through a rule
    assert row["median_pkts_per_flow"] == 0


def test_two_way_share_counts_packets_on_rules_whose_reverse_is_busy():
    ab, ba = ("10.0.0.1", "10.0.0.2", TCP), ("10.0.0.2", "10.0.0.1", TCP)
    cb, bc = ("10.0.0.3", "10.0.0.2", UDP), ("10.0.0.2", "10.0.0.3", UDP)
    prev = poll(0.0, [rule(*ab, 0), rule(*ba, 0), rule(*cb, 0), rule(*bc, 7)])
    curr = poll(1.0, [rule(*ab, 100), rule(*ba, 50), rule(*cb, 50), rule(*bc, 7)])  # bc: there, but idle
    assert features.compute(prev, curr)["two_way_share"] == 0.75  # (100 + 50) of 200


def test_protocol_and_top_sender_shares():
    keys = [("10.0.0.1", WEB, TCP), ("10.0.0.1", "10.0.0.101", UDP), ("10.0.0.2", WEB, ICMP)]
    prev = poll(0.0, [rule(*k, 0) for k in keys])
    curr = poll(1.0, [rule(*k, n) for k, n in zip(keys, [60, 30, 10])])
    row = features.compute(prev, curr)
    assert (row["tcp_share"], row["udp_share"], row["icmp_share"]) == (0.6, 0.3, 0.1)
    assert row["top_src_share"] == 0.9  # 10.0.0.1 sent 60 + 30 of 100


def test_no_traffic_gives_zeros_not_errors():
    quiet = [rule("10.0.0.1", WEB, TCP, 5)]
    row = features.compute(poll(0.0, quiet, [port(1, 10, 1000)]), poll(2.0, quiet, [port(1, 10, 1000)]))
    assert row["pkts_per_s"] == row["avg_pkt_size"] == row["busiest_port"] == row["busiest_port_share"] == 0
    assert row["two_way_share"] == row["top_src_share"] == row["tcp_share"] == row["src_entropy"] == 0


def test_polls_out_of_order_are_refused():
    with pytest.raises(ValueError):
        features.compute(poll(2.0), poll(2.0))


def test_a_port_new_since_the_last_poll_waits_for_the_next_one():
    rates = features.port_rates(poll(0.0, ports=[port(1, 10)]), poll(2.0, ports=[port(1, 30), port(2, 99)]))
    assert list(rates) == [1]
    assert rates[1]["rx_packets"] == 10


def test_compute_gives_every_column_the_store_expects():
    row = features.compute(poll(0.0), poll(1.0))
    assert set(row) == set(features.COLUMNS)
    assert set(FEATURE_COLUMNS) == {"time", "dpid", "interval", "controller_cpu", *features.COLUMNS}


def test_store_saves_feature_rows_and_port_rates(tmp_path):
    store = Store(tmp_path / "telemetry.sqlite")
    row = {**dict.fromkeys(FEATURE_COLUMNS, 1.5), "time": 100.0, "dpid": 1}
    store.add(row, [{"time": 100.0, "dpid": 1, "port": 2, **dict.fromkeys(features.PORT_COUNTERS, 3.0)}])
    assert store.db.execute("SELECT * FROM features").fetchall() == [tuple(row[c] for c in FEATURE_COLUMNS)]
    assert store.db.execute("SELECT COUNT(*) FROM ports").fetchone() == (1,)


def test_store_refuses_a_database_with_other_columns(tmp_path):
    path = tmp_path / "old.sqlite"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE features (time REAL, dpid REAL)")
    db.close()
    with pytest.raises(SystemExit):
        Store(path)
