"""Turn two polls of one switch's counters into one row of features.

A snapshot is one poll of one switch as plain data (telemetry.py builds it):
    {"time": 1797336000.12, "dpid": 1,
     "flows": [{"priority": 10, "match": {"eth_type": 2048, "ipv4_src": "10.0.0.1",
                "ipv4_dst": "10.0.0.100", "ip_proto": 6},
                "packets": 12, "bytes": 3456, "duration": 4.52}, ...],
     "ports": [{"port": 1, "rx_packets": 10, "tx_packets": 9, "rx_bytes": 900,
                "tx_bytes": 800, "rx_dropped": 0, "tx_dropped": 0}, ...]}
os-ken stays out of this file, so unit tests can feed it recorded snapshots.
"""
import math
import statistics
from collections import Counter

TABLE_MISS_PRIORITY = 0  # the rule that sends unmatched packets to the controller
FORWARD_PRIORITY = 10  # the forwarding rules controller/app.py installs
IPV4 = 0x0800
TCP, UDP, ICMP = 6, 17, 1
PORT_COUNTERS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_dropped", "tx_dropped")

COLUMNS = [
    "pkts_per_s",            # packets received on all ports, per second
    "bytes_per_s",
    "avg_pkt_size",          # bytes per packet: floods often use one size
    "drops_per_s",           # packets the switch's ports dropped
    "busiest_port",          # the port receiving most packets: where traffic enters
    "busiest_port_share",
    "active_flows",          # IPv4 forwarding rules on the switch
    "new_flows_per_s",       # rules installed since the last poll: spoofed floods make many
    "packet_ins_per_s",      # packets matching no rule, sent to the controller unless a cap drops them
    "median_pkts_per_flow",  # spoofed floods give 1 or 2 packets per rule
    "two_way_share",         # share of packets on rules whose reverse rule is also busy
    "src_entropy",           # how spread out the senders' packets are, in bits
    "dst_entropy",           # low when many senders aim at one victim
    "new_src_entropy",       # the same over rules new since the last poll, one count each:
    "new_dst_entropy",       # a spoofed flood's packets go to the controller, not through rules
    "top_src_share",         # share of the biggest single sender
    "tcp_share",
    "udp_share",
    "icmp_share",
]


def flow_key(flow):
    """(source IP, destination IP, protocol) of an IPv4 forwarding rule, or None."""
    match = flow["match"]
    if flow["priority"] != FORWARD_PRIORITY or match.get("eth_type") != IPV4 or "ipv4_src" not in match:
        return None
    return match["ipv4_src"], match["ipv4_dst"], match.get("ip_proto", 0)


def table_misses(snapshot):
    """Packets that matched no rule, as counted by the switch's table-miss rule.

    Each goes to the controller, unless --packet-in-cap has the switch drop it;
    the rule counts it either way (controller/packet_in_cap.py). Counting at the
    switch is right even when the controller falls behind, which a count of the
    packet-ins the controller has handled is not.
    """
    return sum(f["packets"] for f in snapshot["flows"] if f["priority"] == TABLE_MISS_PRIORITY)


def entropy(counts):
    """Shannon entropy, in bits, of a {value: count} distribution."""
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    return -sum(c / total * math.log2(c / total) for c in counts.values() if c > 0) + 0.0


def port_rates(prev, curr):
    """Per-second counter changes of each port between two polls: {port: {counter: rate}}."""
    dt = curr["time"] - prev["time"]
    before = {p["port"]: p for p in prev["ports"]}
    rates = {}
    for port in curr["ports"]:
        old = before.get(port["port"])
        if old is not None:
            rates[port["port"]] = {c: max(port[c] - old[c], 0) / dt for c in PORT_COUNTERS}
    return rates


def flow_packets(prev, curr):
    """Packets each IPv4 rule matched since the last poll, and the rules that are new.

    A rule is new if the last poll didn't have it, or if its count went down
    because it expired and came back. A rule's age can't tell: each repeat of
    the same rule from the controller resets the age but keeps the count.
    """
    before = {}
    for flow in prev["flows"]:
        if key := flow_key(flow):
            before[key] = flow["packets"]
    window, new = {}, []
    for flow in curr["flows"]:
        key = flow_key(flow)
        if key is None:
            continue
        old = before.get(key)
        if old is None or flow["packets"] < old:
            new.append(key)
            window[key] = flow["packets"]
        else:
            window[key] = flow["packets"] - old
    return window, new


def compute(prev, curr):
    """The features of one switch for the time between two of its polls."""
    dt = curr["time"] - prev["time"]
    if dt <= 0:
        raise ValueError("the polls are out of order")

    ports = port_rates(prev, curr)
    rx = {port: r["rx_packets"] for port, r in ports.items()}
    pkts = sum(rx.values())
    byts = sum(r["rx_bytes"] for r in ports.values())
    busiest = max(rx, key=rx.get) if pkts > 0 else 0

    window, new = flow_packets(prev, curr)
    total = sum(window.values())
    by_src, by_dst, by_proto = Counter(), Counter(), Counter()
    for (src, dst, proto), n in window.items():
        by_src[src] += n
        by_dst[dst] += n
        by_proto[proto] += n
    two_way = sum(n for (src, dst, proto), n in window.items() if window.get((dst, src, proto), 0) > 0)
    lifetime = [f["packets"] for f in curr["flows"] if flow_key(f)]

    def share(n):
        return n / total if total else 0.0

    return {
        "pkts_per_s": pkts,
        "bytes_per_s": byts,
        "avg_pkt_size": byts / pkts if pkts else 0.0,
        "drops_per_s": sum(r["rx_dropped"] + r["tx_dropped"] for r in ports.values()),
        "busiest_port": busiest,
        "busiest_port_share": rx[busiest] / pkts if pkts else 0.0,
        "active_flows": len(window),
        "new_flows_per_s": len(new) / dt,
        "packet_ins_per_s": max(table_misses(curr) - table_misses(prev), 0) / dt,
        "median_pkts_per_flow": statistics.median(lifetime) if lifetime else 0.0,
        "two_way_share": share(two_way),
        "src_entropy": entropy(by_src),
        "dst_entropy": entropy(by_dst),
        "new_src_entropy": entropy(Counter(src for src, _, _ in new)),
        "new_dst_entropy": entropy(Counter(dst for _, dst, _ in new)),
        "top_src_share": share(max(by_src.values())) if total else 0.0,
        "tcp_share": share(by_proto[TCP]),
        "udp_share": share(by_proto[UDP]),
        "icmp_share": share(by_proto[ICMP]),
    }
