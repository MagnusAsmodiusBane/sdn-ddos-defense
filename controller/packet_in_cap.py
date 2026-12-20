"""Phase 5: a cap on the packets each switch hands the controller.

Every packet that matches no rule goes to the controller as a packet-in, and a
flood from random source addresses makes every packet a new flow. In smoke,
the spoofed ICMP flood made about 8,900 rules in 5 s, and the controller fell
so far behind that its block came a poll late. With --packet-in-cap N, each
switch's table-miss rule sends its packets through an OpenFlow meter: a token
bucket that lets at most N a second through, so the switch drops the rest.

The cap is per switch: a flood uses up its own switch's share, and other hosts
on that switch then wait longer to start new flows. The table-miss rule still
counts every packet it matches, metered or not, so the packet_ins_per_s
feature, which reads that counter, stays a count of table misses. The features
built from rules do change, since a spoofed flood now makes fewer of them.

A switch that can't meter packets per second keeps its table-miss rule as it
is, and the controller says so. The message classes come from the datapath,
as in mitigation.py, so tests can build these messages with a stand-in.
"""
from controller.features import TABLE_MISS_PRIORITY

PACKET_IN_METER = 1  # the meter's id on every switch


def meters_ok(features, ofp):
    """Whether a switch's meter features (one OFPMeterFeaturesStats) let it drop above a packets/s rate."""
    return bool(features.max_meter >= 1 and features.band_types & (1 << ofp.OFPMBT_DROP)
                and features.capabilities & ofp.OFPMF_PKTPS)


def features_request(dp):
    return dp.ofproto_parser.OFPMeterFeaturesStatsRequest(dp)


def delete_meters(dp):
    """Remove every meter: a switch reconnecting to a restarted controller keeps its old ones."""
    parser, ofp = dp.ofproto_parser, dp.ofproto
    return parser.OFPMeterMod(dp, command=ofp.OFPMC_DELETE, flags=0, meter_id=ofp.OFPM_ALL)


def add_meter(dp, cap):
    """The meter: drop whatever comes faster than cap packets a second, after a burst of one second's worth."""
    parser, ofp = dp.ofproto_parser, dp.ofproto
    rate = max(1, round(cap))
    return parser.OFPMeterMod(dp, command=ofp.OFPMC_ADD, flags=ofp.OFPMF_PKTPS | ofp.OFPMF_BURST,
                              meter_id=PACKET_IN_METER, bands=[parser.OFPMeterBandDrop(rate=rate, burst_size=rate)])


def capped_table_miss(dp):
    """The table-miss rule, now through the meter. Modifying the rule, rather than adding it again,
    keeps its counters, which telemetry reads every poll."""
    parser, ofp = dp.ofproto_parser, dp.ofproto
    actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
    return parser.OFPFlowMod(datapath=dp, command=ofp.OFPFC_MODIFY_STRICT, priority=TABLE_MISS_PRIORITY,
                             match=parser.OFPMatch(),
                             instructions=[parser.OFPInstructionMeter(PACKET_IN_METER, ofp.OFPIT_METER),
                                           parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)])


def stats_request(dp):
    return dp.ofproto_parser.OFPMeterStatsRequest(dp, 0, PACKET_IN_METER)


def dropped(stats):
    """The packets a meter has dropped so far, from its OFPMeterStats."""
    return sum(band.packet_band_count for band in stats.band_stats)
