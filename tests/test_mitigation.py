"""Tests for blocking at the entry port (controller/mitigation.py), the blocks' record in SQLite
(controller/store.py) and the live check's list of blocks (ml/live_check.py)."""
import sqlite3

import pytest
from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

from controller.mitigation import (BLOCK_COOKIE, BLOCK_PRIORITY, HOLD_S, QUIET_POLLS, RECENT_S, USUAL_POLLS, Blocker,
                                   Hosts, block_rule, ready, unblock_rule, usual_polls_for, what)
from controller.store import ACTION_COLUMNS, Store
from ml.live_check import blocks, host_ip


def hosts(*entries):
    """Hosts from (dpid, port, mac, ip) entries."""
    found = Hosts()
    for dpid, port, mac, ip in entries:
        found.saw(dpid, port, mac, ip)
    return found


def polls(blocker, dpid, rates, start=0.0, every=2.0, calm=True):
    """Feed a switch's polls: rates is a list of {port: packets/s} per poll, and calm whether the
    detector judged the network normal at the time. Returns what each poll ended."""
    return [blocker.observe(dpid, start + every * i, {p: {"rx_packets": r} for p, r in poll.items()}, calm)
            for i, poll in enumerate(rates)]


def test_a_host_s_port_is_where_its_mac_was_first_seen_and_its_ip_comes_from_arp():
    found = Hosts()
    found.saw(3, 2, "00:00:00:00:00:05")              # its first packet, at its own access switch
    found.saw(1, 3, "00:00:00:00:00:05", "10.0.0.5")  # the same packet at the core: an ARP request
    found.saw(5, 2, "00:00:00:00:00:64", "10.0.0.100")
    assert found.ports == {"00:00:00:00:00:05": (3, 2), "00:00:00:00:00:64": (5, 2)}
    assert found.ips == {"00:00:00:00:00:05": "10.0.0.5", "00:00:00:00:00:64": "10.0.0.100"}
    found.forget(3)  # s3 reconnected: a new network
    assert found.ports == {"00:00:00:00:00:64": (5, 2)} and "00:00:00:00:00:05" not in found.ips


def test_a_host_sending_far_more_than_usual_is_a_suspect():
    blocker = Blocker(rise=100)
    polls(blocker, 3, [{2: 5, 3: 160, 4: 20}] * 12 + [{2: 950, 3: 170, 4: 110}])  # h5 floods; h7 rises by 90
    known = hosts((3, 2, "m5", "10.0.0.5"), (3, 3, "m6", "10.0.0.6"), (3, 4, "m7", "10.0.0.7"))
    found = blocker.suspects(known, now=24.0)
    assert [(s["key"], s["ip"], s["rate"], s["baseline"]) for s in found] == [((3, 2), "10.0.0.5", 950, 5)]


def test_the_usual_rate_leaves_out_the_last_seconds():
    blocker = Blocker()
    polls(blocker, 3, [{2: 10}] * 10 + [{2: 900}] * 3)  # polls at 0-18 s, then the attack at 20-24 s
    assert blocker.baseline((3, 2), now=24.0) == 10  # the polls from 18 s on fall in the last 6 s
    assert blocker.baseline((3, 2), now=24.0 + RECENT_S) == 10  # the median holds against a few attack polls
    assert blocker.baseline((9, 9), now=24.0) is None  # never polled: nothing to say what it usually sends


def test_a_host_has_no_usual_rate_until_the_network_has_been_calm_for_a_few_polls():
    blocker = Blocker(rise=100)
    polls(blocker, 3, [{2: 0, 5: 0}] * 5, calm=False)                # an idle network, too quiet to judge
    polls(blocker, 3, [{2: 0, 5: 165}] * 3, start=10.0, calm=False)  # h8's transfer starts; the first windows
    known = hosts((3, 2, "m5", "10.0.0.5"), (3, 5, "m8", "10.0.0.8"))  # look like an attack and are flagged
    assert blocker.suspects(known, now=14.0) == [] and blocker.baseline((3, 5), now=14.0) is None
    polls(blocker, 3, [{2: 0, 5: 165}] * 3, start=16.0)              # calm from 16 s
    assert blocker.baseline((3, 5), now=24.0) is None                # 2 calm polls before the last 6 s: too few
    polls(blocker, 3, [{2: 900, 5: 165}] * 2, start=24.0, calm=False)  # h5 floods
    assert [(s["ip"], s["baseline"]) for s in blocker.suspects(known, now=26.0)] == [("10.0.0.5", 0)]


def test_polls_during_an_alarm_or_a_block_do_not_count_toward_the_usual_rate():
    blocker = Blocker(rise=100)
    polls(blocker, 3, [{2: 5, 5: 165}] * 8)                                 # calm, 0-14 s
    polls(blocker, 3, [{2: 2000, 5: 40}] * 10, start=16.0, calm=False)      # a flood squeezes h8's TCP flow
    known = hosts((3, 2, "m5", "10.0.0.5"), (3, 5, "m8", "10.0.0.8"))
    found = blocker.suspects(known, now=34.0)
    assert [s["ip"] for s in found] == ["10.0.0.5"] and blocker.baseline((3, 5), now=34.0) == 165
    blocker.block(found[0], now=34.0)
    polls(blocker, 3, [{2: 2000, 5: 165}] * 20, start=36.0)  # blocked, h5 still floods; calm again, h8 recovers
    assert blocker.baseline((3, 2), now=74.0) == 5            # the flood it sends while blocked isn't usual
    assert blocker.suspects(known, now=74.0) == []             # h8, back at its usual rate, is no suspect
    ended = blocker.observe(3, 34.0 + HOLD_S, {2: {"rx_packets": 2000}, 5: {"rx_packets": 165}}, True)
    assert [block["ip"] for block, _ in ended] == ["10.0.0.5"]
    assert [s["ip"] for s in blocker.suspects(known, now=34.0 + HOLD_S)] == ["10.0.0.5"]  # still flooding


def test_a_shorter_memory_follows_a_host_that_stepped_up_and_a_flood_flagged_late_alike():
    crowd, flood = hosts((2, 4, "m3", "10.0.0.3")), hosts((3, 2, "m5", "10.0.0.5"))
    long, short, usual = Blocker(rise=100, usual_polls=15), Blocker(rise=100, usual_polls=5), Blocker(rise=100)
    for blocker in (long, short, usual):
        polls(blocker, 2, [{4: 3}] * 15 + [{4: 150}] * 8)               # h3 joins a crowd at 30 s, all calm
        polls(blocker, 3, [{2: 5}] * 10 + [{2: 900}] * 4, start=50.0)  # h5 floods from 70 s, judged normal
        polls(blocker, 3, [{2: 900}] * 2, start=78.0, calm=False)      # until 78 s
    assert long.baseline((2, 4), now=46.0) == 3 and [s["ip"] for s in long.suspects(crowd, now=46.0)] == ["10.0.0.3"]
    assert short.baseline((2, 4), now=46.0) == 150 and short.suspects(crowd, now=46.0) == []
    assert long.baseline((3, 2), now=80.0) == 5 and [s["ip"] for s in long.suspects(flood, now=80.0)] == ["10.0.0.5"]
    assert short.baseline((3, 2), now=80.0) == 900 and short.suspects(flood, now=80.0) == []
    assert usual.usual_polls == USUAL_POLLS == 7 and usual.suspects(crowd, now=46.0) == []  # spares h3, yet
    assert [s["ip"] for s in usual.suspects(flood, now=80.0)] == ["10.0.0.5"]  # still holds a flood flagged 8 s in


def test_the_memory_is_kept_in_seconds_so_any_poll_interval_still_finds_a_usual_rate():
    assert [usual_polls_for(p) for p in (1.0, 2.0, 5.0)] == [14, 7, 4]  # 14 s, 14 s, and 20 s, one poll to spare
    assert usual_polls_for(1.0, usual_s=5) == 8 and usual_polls_for(2.0, usual_s=30) == 15
    flood = hosts((3, 2, "m5", "10.0.0.5"))
    for every in (1.0, 5.0):  # h5 sends 5 packets/s for a minute, then floods, flagged from its second poll
        blocker, calm = Blocker(rise=100, usual_polls=usual_polls_for(every)), int(60 / every)
        polls(blocker, 3, [{2: 5}] * calm + [{2: 900}], every=every)
        polls(blocker, 3, [{2: 900}] * 2, start=(calm + 1) * every, every=every, calm=False)
        now = (calm + 2) * every
        assert blocker.baseline((3, 2), now) == 5
        assert [s["ip"] for s in blocker.suspects(flood, now, every)] == ["10.0.0.5"]
    few = Blocker(rise=100, usual_polls=5)  # 5 polls at 1 s: once the last 6 s are left out, too few remain
    polls(few, 3, [{2: 5}] * 60 + [{2: 900}], every=1.0)
    polls(few, 3, [{2: 900}] * 2, start=61.0, every=1.0, calm=False)
    assert few.baseline((3, 2), 62.0) is None and few.suspects(flood, 62.0, 1.0) == []


def test_a_host_is_judged_over_about_its_last_2_s_so_a_one_second_burst_is_not_a_rise():
    both = hosts((2, 2, "m1", "10.0.0.1"), (4, 5, "m12", "10.0.0.12"))
    blocker = Blocker(rise=100, usual_polls=usual_polls_for(1.0))  # polled every second
    polls(blocker, 2, [{2: 113}] * 30, every=1.0)                        # h1, a busy crowd client
    polls(blocker, 2, [{2: 238}], start=30.0, every=1.0, calm=False)    # bursts for one second, in an alarm
    polls(blocker, 4, [{5: 0}] * 29, every=1.0)                          # h12, quiet
    polls(blocker, 4, [{5: 300}] * 2, start=29.0, every=1.0, calm=False)  # floods from 29 s
    assert blocker.rate((2, 2), 1.0) == pytest.approx((113 + 238) / 2) and blocker.rate((4, 5), 1.0) == 300
    assert [(s["ip"], s["rate"]) for s in blocker.suspects(both, 30.0, 1.0)] == [("10.0.0.12", 300)]
    assert [s["ip"] for s in blocker.suspects(both, 30.0, 2.0)] == ["10.0.0.12", "10.0.0.1"]  # a 2 s poll: one


def test_protected_unnamed_blocked_and_unpolled_hosts_are_never_suspects():
    blocker = Blocker(rise=100, protect=["10.0.0.100"])
    polls(blocker, 5, [{2: 0, 3: 0}] * 5 + [{2: 3000, 3: 3000}])
    polls(blocker, 3, [{2: 0}] * 5 + [{2: 3000}])
    known = hosts((5, 2, "web", "10.0.0.100"), (5, 3, "unnamed", None), (3, 2, "m5", "10.0.0.5"))
    assert [s["ip"] for s in blocker.suspects(known, now=10.0)] == ["10.0.0.5"]
    assert blocker.suspects(known, now=10.0 + 3 * 2.0) == []  # s3 not polled since: no fresh rate to judge
    blocker.block(blocker.suspects(known, now=10.0)[0], now=10.0)
    assert blocker.suspects(known, now=10.0) == []  # already blocked


def test_suspects_come_biggest_rise_first():
    blocker = Blocker(rise=100)
    polls(blocker, 4, [{2: 0, 3: 400, 4: 0}] * 5 + [{2: 600, 3: 1700, 4: 2000}])
    known = hosts((4, 2, "m9", "10.0.0.9"), (4, 3, "m10", "10.0.0.10"), (4, 4, "m11", "10.0.0.11"))
    assert [s["ip"] for s in blocker.suspects(known, now=10.0)] == ["10.0.0.11", "10.0.0.10", "10.0.0.9"]


def test_a_block_lasts_until_the_host_is_quiet_for_two_polls_in_a_row():
    blocker = Blocker(rise=100)
    polls(blocker, 3, [{2: 5}] * 5 + [{2: 950}])
    suspect = blocker.suspects(hosts((3, 2, "m5", "10.0.0.5")), now=10.0)[0]
    blocker.block(suspect, now=10.0)
    ended = polls(blocker, 3, [{2: 900}, {2: 50}, {2: 900}, {2: 60}, {2: 40}, {2: 30}], start=12.0)
    assert QUIET_POLLS == 2 and [len(e) for e in ended] == [0, 0, 0, 0, 1, 0]  # a busy poll starts the count again
    (block, rate), = ended[4]
    assert block["ip"] == "10.0.0.5" and block["since"] == 10.0 and rate == 40 and not blocker.blocked


def test_a_block_ends_at_its_hard_timeout_even_if_the_host_keeps_sending():
    blocker = Blocker(rise=100)
    polls(blocker, 3, [{2: 5}] * 5 + [{2: 950}])
    blocker.block(blocker.suspects(hosts((3, 2, "m5", "10.0.0.5")), now=10.0)[0], now=10.0)
    assert blocker.observe(3, 10.0 + HOLD_S - 1, {2: {"rx_packets": 950}}, True) == []
    assert len(blocker.observe(3, 10.0 + HOLD_S, {2: {"rx_packets": 950}}, True)) == 1


def test_a_switch_that_goes_takes_its_blocks_and_history_with_it():
    blocker = Blocker(rise=100)
    polls(blocker, 3, [{2: 5}] * 5 + [{2: 950}])
    polls(blocker, 4, [{2: 5}] * 6)
    blocker.block(blocker.suspects(hosts((3, 2, "m5", "10.0.0.5")), now=10.0)[0], now=10.0)
    assert [b["ip"] for b in blocker.forget(3)] == ["10.0.0.5"]
    assert not blocker.blocked and set(blocker.latest) == set(blocker.usual) == {(4, 2)}


class Datapath:
    """Enough of an os-ken datapath to build and serialize messages for an OpenFlow 1.3 switch."""
    ofproto, ofproto_parser, id = ofproto_v1_3, ofproto_v1_3_parser, 3


def built(msg):
    msg.set_xid(1)
    msg.serialize()
    assert len(msg.buf) == msg.msg_len > 0
    return msg


def a_block(targeted, target=None):
    blocker = Blocker(rise=100, targeted=targeted)
    return blocker.block({"key": (3, 2), "mac": "m5", "ip": "10.0.0.5", "rate": 950, "baseline": 5}, 10.0, target)


def test_a_block_rule_drops_everything_on_the_port_and_times_out():
    rule = built(block_rule(Datapath(), a_block(targeted=False, target=(17, "10.0.0.101"))))
    assert rule.command == ofproto_v1_3.OFPFC_ADD and rule.priority == BLOCK_PRIORITY and rule.instructions == []
    assert dict(rule.match.items()) == {"in_port": 2}  # block v1 ignores a target: the whole port
    assert a_block(targeted=False, target=(17, "10.0.0.101"))["target"] is None
    assert rule.cookie == BLOCK_COOKIE and rule.hard_timeout == HOLD_S and rule.idle_timeout == 0


def test_a_targeted_block_drops_only_the_attack_s_ipv4_traffic():
    rule = built(block_rule(Datapath(), a_block(targeted=True, target=(17, "10.0.0.101"))))
    assert dict(rule.match.items()) == {"in_port": 2, "eth_type": 0x0800, "ip_proto": 17, "ipv4_dst": "10.0.0.101"}
    untold = built(block_rule(Datapath(), a_block(targeted=True)))
    assert dict(untold.match.items()) == {"in_port": 2, "eth_type": 0x0800}  # all its IPv4, but never its ARP
    assert [what(a_block(False)), what(a_block(True)), what(a_block(True, (17, "10.0.0.101"))),
            what(a_block(True, (1, "10.0.0.100"))), what(a_block(True, (47, "10.0.0.100")))] == [
        "everything", "ipv4", "udp to 10.0.0.101", "icmp to 10.0.0.100", "protocol 47 to 10.0.0.100"]


def test_lifting_a_block_removes_only_that_rule():
    rule = built(unblock_rule(Datapath(), a_block(targeted=False)))
    assert rule.command == ofproto_v1_3.OFPFC_DELETE_STRICT and rule.priority == BLOCK_PRIORITY
    assert dict(rule.match.items()) == {"in_port": 2} and rule.cookie == BLOCK_COOKIE
    assert rule.cookie_mask == 2 ** 64 - 1
    targeted = built(unblock_rule(Datapath(), a_block(targeted=True, target=(6, "10.0.0.100"))))
    assert dict(targeted.match.items()) == {"in_port": 2, "eth_type": 0x0800, "ip_proto": 6, "ipv4_dst": "10.0.0.100"}


def suspect_on(blocker, ip="10.0.0.1", rate=600.0, baseline=20.0):
    return {"key": (2, 2), "mac": "m1", "ip": ip, "rate": rate, "baseline": baseline}


def lab_hosts():
    return hosts((2, 2, "m1", "10.0.0.1"), (2, 3, "m2", "10.0.0.2"), (5, 2, "web", "10.0.0.100"))


def test_a_flood_from_the_host_s_own_address_is_its_busiest_flow():
    blocker = Blocker(targeted=True)
    blocker.observe_flows(2, {("10.0.0.1", "10.0.0.100", 6): 20.0,     # its web requests
                              ("10.0.0.1", "10.0.0.101", 17): 560.0,   # its flood
                              ("10.0.0.2", "10.0.0.101", 17): 900.0})  # another host's
    assert blocker.target(suspect_on(blocker), lab_hosts(), now=50.0) == (17, "10.0.0.101")


def test_a_flood_from_fake_addresses_shows_in_the_flows_its_port_started():
    blocker, known = Blocker(targeted=True), lab_hosts()
    for i in range(30):  # every spoofed packet the cap let through started a new flow on port 2
        known.start(2, 2, 48.5 + i / 20, "10.0.0.100", 1)
    known.start(2, 3, 49.0, "10.0.0.101", 17)  # another port's
    for _ in range(40):
        known.start(2, 2, 40.0, "10.0.0.101", 17)  # this port, but too long ago
    blocker.observe_flows(2, {("10.0.0.1", "10.0.0.100", 6): 20.0})  # its own flows carry too little of the rise
    assert blocker.target(suspect_on(blocker, rate=300), known, now=50.0) == (1, "10.0.0.100")


def test_a_flood_from_one_fake_address_shows_in_the_rules_of_unknown_sources():
    blocker = Blocker(targeted=True)
    blocker.observe_flows(2, {("10.0.0.250", "10.0.0.100", 6): 950.0, ("10.0.0.2", "10.0.0.100", 6): 30.0})
    assert blocker.target(suspect_on(blocker, rate=950, baseline=0), lab_hosts(), now=50.0) == (6, "10.0.0.100")
    blocker.observe_flows(2, {("10.0.0.250", "10.0.0.100", 6): 300.0,  # under half its rise: no answer
                              ("10.0.0.2", "10.0.0.100", 6): 900.0})   # a known host's traffic is no fake source
    assert blocker.target(suspect_on(blocker, rate=950, baseline=0), lab_hosts(), now=50.0) is None
    assert Blocker(targeted=True).target(suspect_on(blocker), lab_hosts(), now=50.0) is None  # nothing seen


def test_a_switch_that_goes_takes_the_flows_its_ports_started():
    known = lab_hosts()
    known.start(2, 2, 1.0, "10.0.0.100", 1)
    known.start(5, 2, 1.0, "10.0.0.1", 6)
    known.forget(2)
    assert list(known.started) == [(5, 2)]


def test_blocks_wait_a_window_when_only_the_anomaly_score_flagged_the_alarm():
    first = {"time": 290.0, "forest_proba": 0.02}
    assert not ready(first, alarm_since=290.0, targeted=True)  # the flash crowd's alarm in E4
    assert ready({**first, "time": 292.0}, alarm_since=290.0, targeted=True)  # it lasted: block now
    assert ready({"time": 84.0, "forest_proba": 0.77}, alarm_since=84.0, targeted=True)  # a known attack
    assert ready(first, alarm_since=290.0, targeted=False)  # block v1 never waits


def test_the_store_keeps_blocks_with_their_host_s_addresses(tmp_path):
    store = Store(tmp_path / "telemetry.sqlite")
    action = {"time": 5.0, "dpid": 3, "port": 2, "mac": "00:00:00:00:00:05", "ip": "10.0.0.5", "action": "block",
              "rate": 950.0, "baseline": 5.0, "what": "udp to 10.0.0.101"}
    store.add_action(action)
    assert store.db.execute("SELECT * FROM actions").fetchall() == [tuple(action[c] for c in ACTION_COLUMNS)]


def test_an_actions_table_from_before_gets_the_what_column(tmp_path):
    path = tmp_path / "telemetry.sqlite"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE actions (time REAL, dpid REAL, port REAL, mac TEXT, ip TEXT, action TEXT, rate REAL, "
               "baseline REAL)")
    db.execute("INSERT INTO actions VALUES (1005.0, 3, 2, 'm5', '10.0.0.5', 'block', 950, 0)")
    db.commit()
    store = Store(path)
    assert [row[1] for row in store.db.execute("PRAGMA table_info(actions)")] == ACTION_COLUMNS
    found = blocks(store.db, 1000.0, 120, {"events": [{"start": 0, "end": 10, "attack": "syn", "from": ["h5"]}]})
    assert found["what"].tolist() == ["everything"]  # block v1 took the whole port


def test_lab_host_names_give_their_addresses():
    assert [host_ip(h) for h in ("h5", "h12", "web", "udpsvc")] == ["10.0.0.5", "10.0.0.12", "10.0.0.100",
                                                                     "10.0.0.101"]


def test_the_check_pairs_each_block_with_its_lift_and_says_who_was_blocked(tmp_path):
    store = Store(tmp_path / "telemetry.sqlite")
    start = 1000.0
    for at, dpid, port, ip, action in ((4.0, 3, 5, "10.0.0.8", "block"), (9.0, 3, 5, "10.0.0.8", "unblock"),
                                       (23.0, 3, 2, "10.0.0.5", "block"), (44.0, 3, 2, "10.0.0.5", "unblock"),
                                       (103.0, 4, 2, "10.0.0.9", "block"), (112.0, 4, 5, "10.0.0.12", "block"),
                                       (260.0, 4, 3, "10.0.0.10", "block")):
        store.add_action({"time": start + at, "dpid": dpid, "port": port, "mac": "m", "ip": ip, "action": action,
                          "rate": 900.0, "baseline": 0.0, "what": "udp to 10.0.0.101" if ip == "10.0.0.12" else "ipv4"})
    scenario = {"events": [{"start": 20, "end": 40, "attack": "syn", "from": ["h5"]},
                           {"start": 75, "end": 90, "flash_crowd": {"hosts": ["h1"]}},
                           {"start": 100, "end": 110, "attack": "icmp", "from": ["h9", "h12"]}]}
    found = blocks(store.db, start, 120, scenario)
    assert found["ip"].tolist() == ["10.0.0.8", "10.0.0.5", "10.0.0.9", "10.0.0.12"]  # 260 s: after the run
    assert found["at"].tolist() == [4.0, 23.0, 103.0, 112.0] and found["lifted"].tolist()[:2] == [9.0, 44.0]
    assert found["lifted"].isna().tolist() == [False, False, True, True]  # still on when the network stopped
    assert found["who"].tolist() == ["bystander", "attacker: syn 20-40", "attacker: icmp 100-110",
                                     "attacker: icmp 100-110"]  # 2 s into the attack's aftermath
    assert found["what"].tolist() == ["ipv4", "ipv4", "ipv4", "udp to 10.0.0.101"]
