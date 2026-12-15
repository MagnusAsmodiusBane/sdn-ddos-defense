"""Phase 1: a learning switch for OpenFlow 1.3.

- Packets no rule matches go to the controller (the table-miss rule).
- The controller learns which switch port each MAC address sits behind.
- IPv4 traffic gets one rule per (source IP, destination IP, protocol).
- Other traffic, such as ARP, gets a rule per (in port, EtherType, source MAC,
  destination MAC). Matching the EtherType stops an ARP rule from also
  catching IPv4 packets between the same two hosts.
- Forwarding rules disappear after 10 idle seconds.
"""
from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib.packet import ether_types, ethernet, ipv4, packet
from os_ken.ofproto import ofproto_v1_3

PRIORITY_TABLE_MISS = 0
PRIORITY_FORWARD = 10
IDLE_TIMEOUT_S = 10


class LearningSwitch(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port: dict[int, dict[str, int]] = {}

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def on_switch_features(self, ev):
        dp = ev.msg.datapath
        parser, ofp = dp.ofproto_parser, dp.ofproto
        # Table-miss rule: send the whole packet to the controller.
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, PRIORITY_TABLE_MISS, parser.OFPMatch(), actions, idle_timeout=0)
        self.logger.info("switch %016x connected", dp.id)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def on_packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        parser, ofp = dp.ofproto_parser, dp.ofproto
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        # Learn where the sender lives, then look up the receiver.
        ports = self.mac_to_port.setdefault(dp.id, {})
        ports[eth.src] = in_port
        out_port = ports.get(eth.dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        # Once the receiver's port is known, install a rule so the switch
        # forwards the rest of this conversation without asking again.
        if out_port != ofp.OFPP_FLOOD:
            ip = pkt.get_protocol(ipv4.ipv4)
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

    @staticmethod
    def add_flow(dp, priority, match, actions, idle_timeout):
        parser, ofp = dp.ofproto_parser, dp.ofproto
        instructions = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=priority, match=match,
                                      instructions=instructions, idle_timeout=idle_timeout))
