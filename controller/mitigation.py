"""Phase 5: blocking an attack where it enters the network.

With --respond block, while the alarm is on, the controller looks at what each
host sends: the packets/s arriving on the host's own switch port. A host now
sending --rise packets/s (100 by default) or more above its usual rate is
blocked with a drop rule on that port of its access switch. Its packets then go
no further than the first switch, whatever source address they claim, so
spoofing doesn't hide it. The servers the network exists for (--protect) are
never blocked, nor is a host whose IP address the controller hasn't learned.

A host's usual rate is the median of its last polls taken while the detector
judged the network normal: busy enough to judge, and its last window not
flagged. Polls during an alarm, or while the host is blocked, tell of the
attack, not of the host. Until a host has a few such polls it has no usual
rate, and it isn't blocked: when the traffic has only just started, every host
that started sending would look as if it rose. The usual rate comes from the
polls of about the last 14 s (--usual-s): 14 polls at 1 s, 7 at 2 s. With 30 s, a client
that had joined a flash crowd 15 s before still looked quiet, so an attack hidden
in the crowd got it blocked with the attacker; replayed over dataset v1 (E3), 14 s
spared every such client and lost no attack. It is kept in seconds, so polling
faster or slower (E5) doesn't change how far back it looks. For the same reason a
host's rate now is its mean over about the last 2 s: polling every second, a busy
crowd client's one-second burst got it blocked during an attack in the crowd.

A block lasts as long as the host keeps it up: the port still counts what
arrives, and once the host is back under its usual rate plus --rise for two
polls in a row, the rule goes. A blocked TCP client backs off within seconds;
a flood keeps coming. The rule also has a hard timeout, so it goes even if the
controller stops.

Each host's port is where the controller first saw its MAC address: every
switch starts from an empty table, so a host's first packet comes to the
controller from its own switch. Its IP address comes from its ARP packets,
which an IP-spoofing flood doesn't fake (controller/app.py records both).
os-ken stays out of this file, so tests can drive it.

--respond targeted (block v2) changes three things, each from what E4 showed:
  - The rule drops only IPv4, so a blocked host's ARP still works. Blocking ARP
    too made an attacker's own kernel stop sending once its cached address for
    the target ran out: the port went quiet, the block came off, and the flood
    came back until the next alarm.
  - It drops only the attack's traffic, its protocol to its destination, when
    that can be told: from the host's busiest flows, or for a flood from fake
    addresses, from the new flows its port has been starting. A blocked host
    keeps its other traffic, such as its web requests while it floods a UDP
    service. Without a clear answer, the rule drops all its IPv4.
  - When only the anomaly score flagged the alarm's first window, the block
    waits for the next window. In E4, every attack's first alarm window had
    the forest's probability at 0.77 or more; the flash crowd's single false
    alarm window had it at 0.02, and blocked 3 or 4 crowd hosts.
"""
import math
import statistics
from collections import Counter, deque

BLOCK_PRIORITY = 30          # above the forwarding rules (10) and the table-miss rule (0)
BLOCK_COOKIE = 0xB10C        # marks the block rules, so removing one can't touch another rule
HOLD_S = 300                 # a block's hard timeout: how long it can outlive the controller
USUAL_S = 14                 # a host's usual rate is the median of its calm polls of about these last seconds,
MIN_POLLS = 3                # and it needs at least this many of them
RECENT_S = 6                 # leaving out the last seconds, which an attack not yet flagged may fill
QUIET_POLLS = 2              # polls in a row back under the rise that lift a block
RATE_S = 2                   # a host's rate now is its mean over about these last seconds of polls
STARTED_KEPT = 256           # the new flows remembered per port, for telling what a spoofed flood is
KNOWN_ATTACK = 0.5           # the forest's probability at which it flags a window itself (ml/detectors.py)


def usual_polls_for(poll_s, usual_s=USUAL_S):
    """How many calm polls a host's usual rate comes from when polling every poll_s: usual_s worth,
    but never so few that leaving out the last RECENT_S could leave it under MIN_POLLS (one to spare)."""
    return max(round(usual_s / poll_s), MIN_POLLS + math.ceil(RECENT_S / poll_s) - 1)


USUAL_POLLS = usual_polls_for(2.0)  # 7, at the 2 s polls of dataset v1 that E3 replays
IPV4 = 0x0800
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp"}


class Hosts:
    """Where each host joins the network, and its IP address."""

    def __init__(self):
        self.ports = {}    # MAC -> (dpid, port) where it was first seen
        self.ips = {}      # MAC -> IPv4 address, from its ARP packets
        self.started = {}  # (dpid, port) -> (time, destination, protocol) of the IPv4 flows its packets started

    def saw(self, dpid, port, mac, arp_ip=None):
        self.ports.setdefault(mac, (dpid, port))
        if arp_ip:
            self.ips[mac] = arp_ip

    def start(self, dpid, port, now, dst, proto):
        """An IPv4 packet that matched no rule came in on a port: the first of a new flow."""
        self.started.setdefault((dpid, port), deque(maxlen=STARTED_KEPT)).append((now, dst, proto))

    def forget(self, dpid):
        """A switch that (re)connects is part of a new network: learn its hosts again."""
        for mac in [m for m, (d, _) in self.ports.items() if d == dpid]:
            del self.ports[mac]
            self.ips.pop(mac, None)
        for key in [k for k in self.started if k[0] == dpid]:
            del self.started[key]


class Blocker:
    def __init__(self, rise=100.0, protect=(), targeted=False, usual_polls=USUAL_POLLS):
        """usual_polls: how many of a host's last calm polls its usual rate comes from. Fewer follow a
        host whose sending stepped up sooner, and also an attack the detector is slow to flag. Under 5,
        too few may be left once the last RECENT_S seconds are left out. E3 compares a few."""
        self.rise, self.protect, self.targeted = rise, {ip for ip in protect if ip}, targeted
        self.usual_polls = usual_polls
        self.latest = {}   # (dpid, port) -> (time, packets/s arriving) at its switch's last poll
        self.recent = {}   # (dpid, port) -> packets/s arriving at its switch's last few polls
        self.usual = {}    # (dpid, port) -> its last usual_polls calm polls: (time, packets/s arriving)
        self.blocked = {}  # (dpid, port) -> the suspect it blocked, with since and quiet
        self.flows = {}    # dpid -> {(source, destination, protocol): packets/s} of its IPv4 rules, last poll

    def observe(self, dpid, now, rates, calm):
        """One poll of a switch's port rates ({port: {"rx_packets": ..., ...}}, per second), calm
        saying whether the detector's last window was judged and not flagged. Returns the blocks
        that have ended: (block, packets/s now) for each."""
        ended = []
        for port, rate in rates.items():
            key, arriving = (dpid, port), rate["rx_packets"]
            self.latest[key] = (now, arriving)
            self.recent.setdefault(key, deque(maxlen=8)).append(arriving)
            block = self.blocked.get(key)
            if block is None:
                if calm:
                    self.usual.setdefault(key, deque(maxlen=self.usual_polls)).append((now, arriving))
                continue
            block["quiet"] = block["quiet"] + 1 if arriving < block["baseline"] + self.rise else 0
            if block["quiet"] >= QUIET_POLLS or now - block["since"] >= HOLD_S:
                ended.append((self.blocked.pop(key), arriving))
        return ended

    def observe_flows(self, dpid, rates):
        """One poll of a switch's IPv4 rules: {(source, destination, protocol): packets/s}."""
        self.flows[dpid] = rates

    def target(self, suspect, hosts, now, poll_s=2.0):
        """What the suspect is flooding, as (protocol, destination), or None if that can't be told.
        First its own flows on its switch, if one carries at least half its rise; then the flows its
        port started lately, since a flood from fake addresses starts one with nearly every packet;
        then the busiest flows from addresses no host has, such as one fake source."""
        dpid, port = suspect["key"]
        enough = (suspect["rate"] - suspect["baseline"]) / 2
        own, unknown, known = Counter(), Counter(), set(hosts.ips.values())
        for (src, dst, proto), rate in self.flows.get(dpid, {}).items():
            if src == suspect["ip"]:
                own[(proto, dst)] += rate
            elif src not in known:
                unknown[(proto, dst)] += rate
        if own and own.most_common(1)[0][1] >= enough:
            return own.most_common(1)[0][0]
        started = Counter((proto, dst) for t, dst, proto in hosts.started.get((dpid, port), ()) if t >= now - 2 * poll_s)
        if started:
            return started.most_common(1)[0][0]
        if unknown and unknown.most_common(1)[0][1] >= enough:
            return unknown.most_common(1)[0][0]
        return None

    def rate(self, key, poll_s=2.0):
        """A port's packets/s now: the mean of its last polls that make about RATE_S seconds, at
        least one. Over a single 1 s poll, a busy host's bursts would look like a rise."""
        polls = max(1, round(RATE_S / poll_s))
        return statistics.fmean(list(self.recent[key])[-polls:])

    def baseline(self, key, now):
        """A port's usual packets/s, the median of its calm polls before the last few seconds, or
        None while it has fewer than MIN_POLLS of them."""
        before = [arriving for t, arriving in self.usual.get(key, ()) if t <= now - RECENT_S]
        return statistics.median(before) if len(before) >= MIN_POLLS else None

    def suspects(self, hosts, now, poll_s=2.0):
        """The hosts to block now, the alarm being on: dicts of key (dpid, port), mac, ip,
        rate and baseline (packets/s), the biggest rise first."""
        found = []
        for mac, key in hosts.ports.items():
            ip = hosts.ips.get(mac)
            if ip is None or ip in self.protect or key in self.blocked or key not in self.latest:
                continue
            t, baseline = self.latest[key][0], self.baseline(key, now)
            if now - t > 2 * poll_s or baseline is None:
                continue  # no fresh rate to judge, or no usual rate to judge it against
            arriving = self.rate(key, poll_s)
            if arriving >= baseline + self.rise:
                found.append({"key": key, "mac": mac, "ip": ip, "rate": arriving, "baseline": baseline})
        return sorted(found, key=lambda s: s["rate"] - s["baseline"], reverse=True)

    def block(self, suspect, now, target=None):
        """Note a block put on; returns it. In targeted mode it holds only IPv4, to target if one is given."""
        block = {**suspect, "since": now, "quiet": 0, "ipv4_only": self.targeted,
                 "target": target if self.targeted else None}
        self.blocked[suspect["key"]] = block
        return block

    def forget(self, dpid):
        """A switch that disconnects takes its rules with it. Returns the blocks that went."""
        for key in [k for k in self.latest if k[0] == dpid]:
            self.latest.pop(key)
            self.usual.pop(key, None)
        return [self.blocked.pop(key) for key in [k for k in self.blocked if k[0] == dpid]]


def ready(verdict, alarm_since, targeted):
    """Whether to block on this alarm window. In targeted mode, an alarm's first window flagged only by
    the anomaly score waits for the next one."""
    return not targeted or not verdict["forest_proba"] < KNOWN_ATTACK or alarm_since < verdict["time"]


def what(block):
    """What a block drops, in words: 'udp to 10.0.0.101', 'ipv4' or 'everything'."""
    if not block.get("ipv4_only"):
        return "everything"
    if block.get("target"):
        proto, dst = block["target"]
        return f"{PROTOCOLS.get(proto, f'protocol {proto}')} to {dst}"
    return "ipv4"


def match_of(parser, block):
    """The block rule's match: the port, and in targeted mode IPv4, and its protocol and destination."""
    fields = {"in_port": block["key"][1]}
    if block.get("ipv4_only"):
        fields["eth_type"] = IPV4
        if block.get("target"):
            fields["ip_proto"], fields["ipv4_dst"] = block["target"]
    return parser.OFPMatch(**fields)


def block_rule(dp, block):
    """Drop what the block covers: a rule with no actions."""
    parser, ofp = dp.ofproto_parser, dp.ofproto
    return parser.OFPFlowMod(datapath=dp, cookie=BLOCK_COOKIE, command=ofp.OFPFC_ADD, hard_timeout=HOLD_S,
                             priority=BLOCK_PRIORITY, match=match_of(parser, block), instructions=[])


def unblock_rule(dp, block):
    """Remove exactly that block rule."""
    parser, ofp = dp.ofproto_parser, dp.ofproto
    return parser.OFPFlowMod(datapath=dp, cookie=BLOCK_COOKIE, cookie_mask=0xFFFFFFFFFFFFFFFF,
                             command=ofp.OFPFC_DELETE_STRICT, priority=BLOCK_PRIORITY,
                             match=match_of(parser, block), out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY)
