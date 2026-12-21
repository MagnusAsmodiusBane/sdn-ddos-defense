"""The lab network as the dashboard draws it: topology/lab.py's switches, hosts and servers, and
the switch port that counts each link's packets.

Mininet numbers a switch's ports from 1, in the order its links were added. s1 links to s5
first, so that is port 1 on both. Each access switch then links to s1 (its port 1, and s1's
ports 2 to 4), then to its four hosts (ports 2 to 5). web and udpsvc are s5's ports 2 and 3.
topology/lab.py needs Mininet to import, so this mirrors it instead, and
tests/test_dashboard.py builds LabTopo to check the two agree.
"""
CORE, SERVER_SWITCH = 1, 5
ACCESS = {2: [1, 2, 3, 4], 3: [5, 6, 7, 8], 4: [9, 10, 11, 12]}  # access switch -> its hosts' numbers
SERVERS = {"web": 100, "udpsvc": 101}  # name -> last byte of its IP address, as in topology/lab.py
BOTTLENECK_MBPS = 20


def host_ip(name):
    """A lab host's IP address: h5 is 10.0.0.5, web 10.0.0.100."""
    return f"10.0.0.{SERVERS.get(name) or int(name.removeprefix('h'))}"


def host_name(ip):
    """A lab host's name from its IP address, or the address itself for one the lab doesn't have."""
    last = ip.rsplit(".", 1)[-1]
    if not ip.startswith("10.0.0.") or not last.isdigit():
        return ip
    names = {v: k for k, v in SERVERS.items()} | {n: f"h{n}" for hosts in ACCESS.values() for n in hosts}
    return names.get(int(last), ip)


def lab_map():
    """The nodes and links to draw. Each link names the switch port whose counters give its
    packets: rx is what goes into the switch there, tx what comes out."""
    nodes = [{"id": "s1", "kind": "switch", "dpid": CORE, "role": "core"},
             {"id": "s5", "kind": "switch", "dpid": SERVER_SWITCH, "role": "servers"}]
    links = [{"id": "s1-s5", "a": "s1", "b": "s5", "dpid": SERVER_SWITCH, "port": 1, "mbps": BOTTLENECK_MBPS}]
    for dpid, hosts in ACCESS.items():
        switch = f"s{dpid}"
        nodes.append({"id": switch, "kind": "switch", "dpid": dpid, "role": "access"})
        links.append({"id": f"{switch}-s1", "a": switch, "b": "s1", "dpid": dpid, "port": 1})
        for port, n in enumerate(hosts, start=2):
            nodes.append({"id": f"h{n}", "kind": "host", "ip": host_ip(f"h{n}"), "switch": switch, "port": port})
            links.append({"id": f"h{n}-{switch}", "a": f"h{n}", "b": switch, "dpid": dpid, "port": port})
    for port, name in enumerate(SERVERS, start=2):
        nodes.append({"id": name, "kind": "server", "ip": host_ip(name), "switch": "s5", "port": port})
        links.append({"id": f"s5-{name}", "a": "s5", "b": name, "dpid": SERVER_SWITCH, "port": port})
    return {"nodes": nodes, "links": links}
