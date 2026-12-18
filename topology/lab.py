r"""The lab network: 5 Open vSwitch switches, 12 hosts and 2 servers.

    s2 (h1-h4)  --\
    s3 (h5-h8)  ---- s1 (core) ==20 Mbps== s5 (web, udpsvc)
    s4 (h9-h12) --/

Every other link runs at 100 Mbps, so the s1-s5 link is the bottleneck
a flood can saturate. IPv6 is switched off inside the hosts, so the
controller only sees the IPv4 traffic the project studies, and so is
segmentation offload, so the switches count the packets a real wire
would carry (see prepare_hosts).

Start the controller first, then run with sudo:
    sudo python3 topology/lab.py          # opens the Mininet prompt
    sudo python3 topology/lab.py --check  # ping test + bandwidth test, then exits
"""
import argparse
import json
import shutil
import sys
import time
from functools import partial

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import Topo

LINK_MBPS = 100
BOTTLENECK_MBPS = 20
SERVERS = {"web": 100, "udpsvc": 101}  # name -> last byte of its IP address
OFFLOAD_OFF = ["tso", "off", "gso", "off", "gro", "off"]


def host_params(last_byte):
    return {"ip": f"10.0.0.{last_byte}/24", "mac": f"00:00:00:00:00:{last_byte:02x}"}


class LabTopo(Topo):
    def build(self):
        core = self.addSwitch("s1")
        server_switch = self.addSwitch("s5")
        self.addLink(core, server_switch, bw=BOTTLENECK_MBPS)

        for i, name in enumerate(["s2", "s3", "s4"]):
            access = self.addSwitch(name)
            self.addLink(access, core, bw=LINK_MBPS)
            for n in range(4 * i + 1, 4 * i + 5):
                host = self.addHost(f"h{n}", **host_params(n))
                self.addLink(host, access, bw=LINK_MBPS)

        for name, last_byte in SERVERS.items():
            server = self.addHost(name, **host_params(last_byte))
            self.addLink(server, server_switch, bw=LINK_MBPS)


def prepare_hosts(net):
    """Switch off IPv6 and segmentation offload inside every host.

    With offload on, a host's kernel hands its virtual link up to 64 KB of TCP
    segments as one packet, and the switches count it as one. A 2 Mbit/s
    transfer showed up as 17.5 packets/s of 14,546 bytes instead of about 175
    of 1,514. With it off, each segment goes out, and is counted, on its own.
    """
    for host in net.hosts:
        host.cmd("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
        for intf in host.intfNames():
            _, err, code = host.pexec(["ethtool", "-K", intf, *OFFLOAD_OFF])
            if code != 0:
                raise RuntimeError(f"ethtool could not switch off offload on {intf}: {err.strip()}")


def throughput_mbps(client, server, seconds=5):
    """Measure TCP throughput from client to server with iperf3.

    Mininet's built-in iperf test can hang with newer iperf versions,
    so this runs iperf3 directly and reads its JSON report instead.
    """
    iperf_server = server.popen(["iperf3", "-s", "-1"])  # serves one test, then exits
    try:
        time.sleep(1)  # give the server a moment to start listening
        out = client.cmd(f"iperf3 -c {server.IP()} -t {seconds} -J")
        report = json.loads(out[out.find("{"):out.rfind("}") + 1])
        if "error" in report:
            raise RuntimeError(f"iperf3 failed: {report['error']}")
        return report["end"]["sum_received"]["bits_per_second"] / 1e6
    finally:
        iperf_server.terminate()
        iperf_server.wait()


def check(net):
    net.pingAll()
    h1, h2, web = net.get("h1", "h2", "web")
    info(f"*** h1 -> h2, same access switch: {throughput_mbps(h1, h2):.1f} Mbps "
         "(expect about 95)\n")
    info(f"*** h1 -> web, across the {BOTTLENECK_MBPS} Mbps link: "
         f"{throughput_mbps(h1, web):.1f} Mbps (expect about 19)\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true",
                        help="run a ping test and a bandwidth test, then exit")
    args = parser.parse_args()
    if shutil.which("ethtool") is None:
        sys.exit("Install ethtool first: sudo apt install -y ethtool")

    setLogLevel("info")
    net = Mininet(topo=LabTopo(), switch=partial(OVSSwitch, protocols="OpenFlow13"),
                  link=TCLink, controller=None)
    net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
    net.start()
    try:
        prepare_hosts(net)
        if args.check:
            check(net)
        else:
            CLI(net)
    finally:
        net.stop()


if __name__ == "__main__":
    main()
