"""Tests for blocking at the entry port (controller/mitigation.py), the blocks' record in SQLite
(controller/store.py) and the live check's list of blocks (ml/live_check.py)."""
from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

from controller.mitigation import (BLOCK_COOKIE, BLOCK_PRIORITY, HOLD_S, QUIET_POLLS, RECENT_S, Blocker, Hosts,
                                   block_rule, unblock_rule)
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


def test_a_block_rule_drops_everything_on_the_port_and_times_out():
    rule = built(block_rule(Datapath(), 2))
    assert rule.command == ofproto_v1_3.OFPFC_ADD and rule.priority == BLOCK_PRIORITY and rule.instructions == []
    assert dict(rule.match.items()) == {"in_port": 2}
    assert rule.cookie == BLOCK_COOKIE and rule.hard_timeout == HOLD_S and rule.idle_timeout == 0


def test_lifting_a_block_removes_only_that_rule():
    rule = built(unblock_rule(Datapath(), 2))
    assert rule.command == ofproto_v1_3.OFPFC_DELETE_STRICT and rule.priority == BLOCK_PRIORITY
    assert dict(rule.match.items()) == {"in_port": 2} and rule.cookie == BLOCK_COOKIE
    assert rule.cookie_mask == 2 ** 64 - 1


def test_the_store_keeps_blocks_with_their_host_s_addresses(tmp_path):
    store = Store(tmp_path / "telemetry.sqlite")
    action = {"time": 5.0, "dpid": 3, "port": 2, "mac": "00:00:00:00:00:05", "ip": "10.0.0.5", "action": "block",
              "rate": 950.0, "baseline": 5.0}
    store.add_action(action)
    assert store.db.execute("SELECT * FROM actions").fetchall() == [tuple(action[c] for c in ACTION_COLUMNS)]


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
                          "rate": 900.0, "baseline": 0.0})
    scenario = {"events": [{"start": 20, "end": 40, "attack": "syn", "from": ["h5"]},
                           {"start": 75, "end": 90, "flash_crowd": {"hosts": ["h1"]}},
                           {"start": 100, "end": 110, "attack": "icmp", "from": ["h9", "h12"]}]}
    found = blocks(store.db, start, 120, scenario)
    assert found["ip"].tolist() == ["10.0.0.8", "10.0.0.5", "10.0.0.9", "10.0.0.12"]  # 260 s: after the run
    assert found["at"].tolist() == [4.0, 23.0, 103.0, 112.0] and found["lifted"].tolist()[:2] == [9.0, 44.0]
    assert found["lifted"].isna().tolist() == [False, False, True, True]  # still on when the network stopped
    assert found["who"].tolist() == ["bystander", "attacker: syn 20-40", "attacker: icmp 100-110",
                                     "attacker: icmp 100-110"]  # 2 s into the attack's aftermath
