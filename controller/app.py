"""Phase 1: a learning switch for OpenFlow 1.3.

- Packets no rule matches go to the controller (the table-miss rule).
- The controller learns which switch port each MAC address sits behind.
- IPv4 traffic gets one rule per (source IP, destination IP, protocol).
- Other traffic, such as ARP, gets a rule per (in port, EtherType, source MAC,
  destination MAC). Matching the EtherType stops an ARP rule from also
  catching IPv4 packets between the same two hosts.
- Forwarding rules disappear after 10 idle seconds.
- A switch that connects starts from an empty table: one reconnecting to a
  restarted controller keeps rules this controller knows nothing about.
- Phase 5: it also notes where each host joins the network and its IP address,
  for blocking (controller/mitigation.py), and with --packet-in-cap it caps the
  packet-ins each switch sends (controller/packet_in_cap.py).
"""
import os
import time

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib.packet import arp, ether_types, ethernet, ipv4
from os_ken.ofproto import ofproto_v1_3

from controller import packet_in_cap
from controller.mitigation import Hosts

PRIORITY_TABLE_MISS = 0
PRIORITY_FORWARD = 10
IDLE_TIMEOUT_S = 10


class LearningSwitch(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port: dict[int, dict[str, int]] = {}
        self.errors: dict[tuple[int, int], int] = {}
        self.hosts = Hosts()
        self.cap = float(os.environ.get("PACKET_IN_CAP") or 0)  # packet-ins a second per switch; 0 for no cap
        self.capped = set()  # the switches whose table-miss rule goes through the packet-in meter

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def on_switch_features(self, ev):
        dp = ev.msg.datapath
        parser, ofp = dp.ofproto_parser, dp.ofproto
        self.hosts.forget(dp.id)
        self.capped.discard(dp.id)
        # Empty the table, so each host's first packet comes to the controller from its own switch.
        dp.send_msg(parser.OFPFlowMod(datapath=dp, table_id=ofp.OFPTT_ALL, command=ofp.OFPFC_DELETE,
                                      out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY, match=parser.OFPMatch()))
        # Table-miss rule: send the whole packet to the controller.
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, PRIORITY_TABLE_MISS, parser.OFPMatch(), actions, idle_timeout=0)
        if self.cap:
            dp.send_msg(packet_in_cap.features_request(dp))  # the cap goes on once the switch says it can meter
        self.logger.info("switch %016x connected", dp.id)

    @set_ev_cls(ofp_event.EventOFPMeterFeaturesStatsReply, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def on_meter_features(self, ev):
        dp = ev.msg.datapath
        features = ev.msg.body[0] if ev.msg.body else None
        if not (self.cap and features):
            return
        if not packet_in_cap.meters_ok(features, dp.ofproto):
            self.logger.warning("s%d can't meter packets per second (max_meter %d, band types %#x, capabilities %#x), "
                                "so its packet-ins aren't capped", dp.id, features.max_meter, features.band_types,
                                features.capabilities)
            return
        for msg in (packet_in_cap.delete_meters(dp), packet_in_cap.add_meter(dp, self.cap),
                    packet_in_cap.capped_table_miss(dp)):
            dp.send_msg(msg)
        self.capped.add(dp.id)
        self.logger.info("s%d sends the controller at most %.0f packet-ins/s", dp.id, self.cap)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def on_packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        parser, ofp = dp.ofproto_parser, dp.ofproto
        in_port = msg.match["in_port"]

        # Read only the Ethernet and IPv4 headers. os-ken's full decoder also
        # guesses what a UDP payload is from its port, and a flood's payload
        # sent to port 4789 or 6081 fails as a broken VXLAN or GENEVE header.
        try:
            eth, _, rest = ethernet.ethernet.parser(msg.data)
            ip = ipv4.ipv4.parser(rest)[0] if eth.ethertype == ether_types.ETH_TYPE_IP else None
            sender = arp.arp.parser(rest)[0].src_ip if eth.ethertype == ether_types.ETH_TYPE_ARP else None
        except Exception:  # too short or too broken to read
            return
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        self.hosts.saw(dp.id, in_port, eth.src, sender)
        if ip is not None:
            self.hosts.start(dp.id, in_port, time.time(), ip.dst, ip.proto)

        # Learn where the sender lives, then look up the receiver.
        ports = self.mac_to_port.setdefault(dp.id, {})
        ports[eth.src] = in_port
        out_port = ports.get(eth.dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        # Once the receiver's port is known, install a rule so the switch
        # forwards the rest of this conversation without asking again.
        if out_port != ofp.OFPP_FLOOD:
            if ip is not None:
                match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                        ipv4_src=ip.src, ipv4_dst=ip.dst,
                                        ip_proto=ip.proto)
            else:
                match = parser.OFPMatch(in_port=in_port, eth_type=eth.ethertype,
                                        eth_src=eth.src, eth_dst=eth.dst)
            self.add_flow(dp, PRIORITY_FORWARD, match, actions, idle_timeout=IDLE_TIMEOUT_S)

        # The rule only covers later packets, so send this one on by hand.
        dp.send_msg(parser.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
                                        in_port=in_port, actions=actions, data=msg.data))

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def on_error(self, ev):
        """A switch refused a message, such as a rule. os-ken only logs these at DEBUG."""
        msg = ev.msg
        ofp = msg.datapath.ofproto
        key = (msg.type, msg.code)
        self.errors[key] = count = self.errors.get(key, 0) + 1
        if count == 1 or count % 100 == 0:  # the first one, then every 100th
            refused = ofp.ofp_msg_type_to_str(msg.data[1]) if len(msg.data) > 1 else "a message"
            self.logger.warning("switch %016x refused %s: %s, %s (%d so far)", msg.datapath.id, refused,
                                ofp.ofp_error_type_to_str(msg.type),
                                ofp.ofp_error_code_to_str(msg.type, msg.code), count)

    @staticmethod
    def add_flow(dp, priority, match, actions, idle_timeout):
        parser, ofp = dp.ofproto_parser, dp.ofproto
        instructions = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=priority, match=match,
                                      instructions=instructions, idle_timeout=idle_timeout))
