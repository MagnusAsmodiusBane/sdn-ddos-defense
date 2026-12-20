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
that started sending would look as if it rose.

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
"""
import statistics
from collections import deque

BLOCK_PRIORITY = 30          # above the forwarding rules (10) and the table-miss rule (0)
BLOCK_COOKIE = 0xB10C        # marks the block rules, so removing one can't touch another rule
HOLD_S = 300                 # a block's hard timeout: how long it can outlive the controller
USUAL_POLLS = 15             # a host's usual rate is the median of this many of its last calm polls,
MIN_POLLS = 3                # and it needs at least this many of them
RECENT_S = 6                 # leaving out the last seconds, which an attack not yet flagged may fill
QUIET_POLLS = 2              # polls in a row back under the rise that lift a block


class Hosts:
    """Where each host joins the network, and its IP address."""

    def __init__(self):
        self.ports = {}  # MAC -> (dpid, port) where it was first seen
        self.ips = {}    # MAC -> IPv4 address, from its ARP packets

    def saw(self, dpid, port, mac, arp_ip=None):
        self.ports.setdefault(mac, (dpid, port))
        if arp_ip:
            self.ips[mac] = arp_ip

    def forget(self, dpid):
        """A switch that (re)connects is part of a new network: learn its hosts again."""
        for mac in [m for m, (d, _) in self.ports.items() if d == dpid]:
            del self.ports[mac]
            self.ips.pop(mac, None)


class Blocker:
    def __init__(self, rise=100.0, protect=()):
        self.rise, self.protect = rise, {ip for ip in protect if ip}
        self.latest = {}   # (dpid, port) -> (time, packets/s arriving) at its switch's last poll
        self.usual = {}    # (dpid, port) -> its last USUAL_POLLS calm polls: (time, packets/s arriving)
        self.blocked = {}  # (dpid, port) -> the suspect it blocked, with since and quiet

    def observe(self, dpid, now, rates, calm):
        """One poll of a switch's port rates ({port: {"rx_packets": ..., ...}}, per second), calm
        saying whether the detector's last window was judged and not flagged. Returns the blocks
        that have ended: (block, packets/s now) for each."""
        ended = []
        for port, rate in rates.items():
            key, arriving = (dpid, port), rate["rx_packets"]
            self.latest[key] = (now, arriving)
            block = self.blocked.get(key)
            if block is None:
                if calm:
                    self.usual.setdefault(key, deque(maxlen=USUAL_POLLS)).append((now, arriving))
                continue
            block["quiet"] = block["quiet"] + 1 if arriving < block["baseline"] + self.rise else 0
            if block["quiet"] >= QUIET_POLLS or now - block["since"] >= HOLD_S:
                ended.append((self.blocked.pop(key), arriving))
        return ended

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
            t, arriving = self.latest[key]
            baseline = self.baseline(key, now)
            if now - t > 2 * poll_s or baseline is None:
                continue  # no fresh rate to judge, or no usual rate to judge it against
            if arriving >= baseline + self.rise:
                found.append({"key": key, "mac": mac, "ip": ip, "rate": arriving, "baseline": baseline})
        return sorted(found, key=lambda s: s["rate"] - s["baseline"], reverse=True)

    def block(self, suspect, now):
        self.blocked[suspect["key"]] = {**suspect, "since": now, "quiet": 0}

    def forget(self, dpid):
        """A switch that disconnects takes its rules with it. Returns the blocks that went."""
        for key in [k for k in self.latest if k[0] == dpid]:
            self.latest.pop(key)
            self.usual.pop(key, None)
        return [self.blocked.pop(key) for key in [k for k in self.blocked if k[0] == dpid]]


def block_rule(dp, port):
    """Drop everything arriving on a port: a rule with no actions."""
    parser, ofp = dp.ofproto_parser, dp.ofproto
    return parser.OFPFlowMod(datapath=dp, cookie=BLOCK_COOKIE, command=ofp.OFPFC_ADD, hard_timeout=HOLD_S,
                             priority=BLOCK_PRIORITY, match=parser.OFPMatch(in_port=port), instructions=[])


def unblock_rule(dp, port):
    """Remove exactly the block rule on a port."""
    parser, ofp = dp.ofproto_parser, dp.ofproto
    return parser.OFPFlowMod(datapath=dp, cookie=BLOCK_COOKIE, cookie_mask=0xFFFFFFFFFFFFFFFF,
                             command=ofp.OFPFC_DELETE_STRICT, priority=BLOCK_PRIORITY,
                             match=parser.OFPMatch(in_port=port), out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY)
