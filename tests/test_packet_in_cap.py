"""Tests for the cap on packet-ins (controller/packet_in_cap.py)."""
from os_ken.ofproto import ofproto_v1_3 as ofp
from os_ken.ofproto import ofproto_v1_3_parser as parser

from controller import features, packet_in_cap
from controller.telemetry import flow_entry


class Datapath:
    """Enough of an os-ken datapath to build and serialize messages for an OpenFlow 1.3 switch."""
    ofproto, ofproto_parser, id = ofp, parser, 4


def built(msg):
    msg.set_xid(1)
    msg.serialize()
    assert len(msg.buf) == msg.msg_len > 0
    return msg


def meter_features(**changes):
    """Meter features as Open vSwitch reports them for a datapath with meters."""
    return parser.OFPMeterFeaturesStats(**{"max_meter": 200000, "band_types": 1 << ofp.OFPMBT_DROP,
                                           "capabilities": ofp.OFPMF_KBPS | ofp.OFPMF_PKTPS | ofp.OFPMF_BURST
                                           | ofp.OFPMF_STATS, "max_bands": 1, "max_color": 0, **changes})


def test_only_a_switch_that_can_drop_above_a_packet_rate_gets_the_cap():
    assert packet_in_cap.meters_ok(meter_features(), ofp)
    assert not packet_in_cap.meters_ok(meter_features(max_meter=0), ofp)  # a datapath without meters
    assert not packet_in_cap.meters_ok(meter_features(band_types=1 << ofp.OFPMBT_DSCP_REMARK), ofp)
    assert not packet_in_cap.meters_ok(meter_features(capabilities=ofp.OFPMF_KBPS), ofp)  # bits/s only


def test_the_meter_lets_the_cap_through_each_second_after_a_one_second_burst():
    meter = built(packet_in_cap.add_meter(Datapath(), 100))
    assert meter.command == ofp.OFPMC_ADD and meter.meter_id == packet_in_cap.PACKET_IN_METER
    assert meter.flags == ofp.OFPMF_PKTPS | ofp.OFPMF_BURST
    (band,) = meter.bands
    assert band.type == ofp.OFPMBT_DROP and band.rate == 100 and band.burst_size == 100
    assert built(packet_in_cap.add_meter(Datapath(), 0.2)).bands[0].rate == 1  # never a meter that passes nothing


def test_the_table_miss_rule_goes_through_the_meter_and_keeps_its_counters():
    rule = built(packet_in_cap.capped_table_miss(Datapath()))
    assert rule.command == ofp.OFPFC_MODIFY_STRICT and rule.priority == features.TABLE_MISS_PRIORITY
    assert dict(rule.match.items()) == {} and not rule.flags & ofp.OFPFF_RESET_COUNTS
    meter, apply = rule.instructions
    assert meter.type == ofp.OFPIT_METER and meter.meter_id == packet_in_cap.PACKET_IN_METER
    assert apply.type == ofp.OFPIT_APPLY_ACTIONS
    (output,) = apply.actions
    assert output.port == ofp.OFPP_CONTROLLER and output.max_len == ofp.OFPCML_NO_BUFFER


def test_a_restarted_controller_clears_the_switch_s_old_meters_and_asks_what_it_can_meter():
    clear = built(packet_in_cap.delete_meters(Datapath()))
    assert clear.command == ofp.OFPMC_DELETE and clear.meter_id == ofp.OFPM_ALL
    assert built(packet_in_cap.features_request(Datapath())).type == ofp.OFPMP_METER_FEATURES
    stats = built(packet_in_cap.stats_request(Datapath()))
    assert stats.type == ofp.OFPMP_METER and stats.meter_id == packet_in_cap.PACKET_IN_METER


def test_the_drops_are_the_packets_the_meter_s_band_turned_away():
    stats = parser.OFPMeterStats(meter_id=1, flow_count=1, packet_in_count=2900, byte_in_count=290000,
                                 duration_sec=12, duration_nsec=0,
                                 band_stats=[parser.OFPMeterBandStats(2400, 240000)])
    assert packet_in_cap.dropped(stats) == 2400


def test_a_metered_table_miss_rule_still_counts_every_miss():
    rule = packet_in_cap.capped_table_miss(Datapath())
    stat = parser.OFPFlowStats(table_id=0, duration_sec=30, duration_nsec=0, priority=rule.priority, idle_timeout=0,
                               hard_timeout=0, flags=0, cookie=0, packet_count=2900, byte_count=290000,
                               match=rule.match, instructions=rule.instructions)
    assert features.table_misses({"flows": [flow_entry(stat)]}) == 2900
