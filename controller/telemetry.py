"""Phase 3: read every switch's counters, turn them into features and store them.

Every few seconds (--poll, 2 by default) the controller asks each switch for
its flow statistics and port statistics. When both replies are in, the
features of the time since the previous poll go to SQLite (store.py), one row
per switch. Every 10 s a summary line shows that telemetry is running. With a
detector (--model), each row of one switch is also judged live (detection.py).

This app doesn't listen for packet-ins: each switch's table-miss rule already
counts them. An app that listens is handed every packet-in, and when it is busy
with a large stats reply, its full event queue holds up forwarding.
"""
import json
import os
import threading
import time
from pathlib import Path

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib import hub
from os_ken.ofproto import ofproto_v1_3

from controller import features
from controller.store import Store

SUMMARY_EVERY_S = 10


def flow_entry(stat):
    """One rule from a flow-stats reply, as plain data for features.py."""
    return {"priority": stat.priority, "match": dict(stat.match.items()),
            "packets": stat.packet_count, "bytes": stat.byte_count,
            "duration": stat.duration_sec + stat.duration_nsec / 1e9}


def port_entry(stat):
    """One port from a port-stats reply, as plain data for features.py."""
    return {"port": stat.port_no, **{c: getattr(stat, c) for c in features.PORT_COUNTERS}}


class Telemetry(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.poll_s = float(os.environ.get("POLL_S", "2"))
        self.store = Store(os.environ.get("TELEMETRY_DB", "data/telemetry.sqlite"))
        self.record = None
        if path := os.environ.get("RECORD"):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            self.record = open(path, "a")
        self.lock = threading.Lock()
        self.datapaths = {}   # dpid -> datapath of each connected switch
        self.pending = {}     # dpid -> the poll still waiting for replies
        self.previous = {}    # dpid -> the last complete snapshot
        self.latest = {}      # dpid -> the last feature row, for the summary line
        self.cpu = 0.0        # the controller's CPU use, as a share of one core
        self.detector = None
        if path := os.environ.get("DETECTOR_MODEL"):
            from controller.detection import LiveDetector  # loads pandas, river and scikit-learn
            self.detector = LiveDetector(path, int(os.environ.get("DETECT_SWITCH", "1")))
            about = self.detector.about
            self.logger.info("judging s%d live with %s (trained on %s windows from %d runs of dataset %s, %s); "
                             "windows under %.0f packets/s go unjudged", self.detector.switch, path,
                             f"{about['windows']:,}", about["runs"], about["dataset"], about["trained"],
                             self.detector.quietest)
            if "quietest_pkts_per_s" not in about:
                self.logger.warning("%s doesn't say how quiet its training windows got, so idle windows get judged "
                                    "too. Train it again: uv run python ml/train.py data/datasets/%s",
                                    path, about["dataset"])
        hub.spawn(self.poll_loop)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def on_state_change(self, ev):
        dp = ev.datapath
        if dp.id is None:
            return
        with self.lock:
            if ev.state == MAIN_DISPATCHER:
                self.datapaths[dp.id] = dp
            elif self.datapaths.get(dp.id) is dp:
                del self.datapaths[dp.id]
            # A switch that (re)connects starts its counters from zero.
            for table in (self.pending, self.previous, self.latest):
                table.pop(dp.id, None)
        if self.detector and dp.id == self.detector.switch:
            what = "connected" if ev.state == MAIN_DISPATCHER else "disconnected"
            self.detector.start_afresh(f"s{dp.id} {what}", time.time())

    def poll_loop(self):
        wall, cpu = time.time(), time.process_time()
        last_summary = wall
        while True:
            hub.sleep(self.poll_s)
            now, now_cpu = time.time(), time.process_time()
            self.cpu, wall, cpu = (now_cpu - cpu) / (now - wall), now, now_cpu
            with self.lock:
                datapaths = list(self.datapaths.values())
            for dp in datapaths:
                self.request_stats(dp)
            if now - last_summary >= SUMMARY_EVERY_S:
                last_summary = now
                self.log_summary()

    def request_stats(self, dp):
        parser, ofp = dp.ofproto_parser, dp.ofproto
        flows = parser.OFPFlowStatsRequest(dp, 0, ofp.OFPTT_ALL, ofp.OFPP_ANY, ofp.OFPG_ANY,
                                           0, 0, parser.OFPMatch())
        ports = parser.OFPPortStatsRequest(dp, 0, ofp.OFPP_ANY)
        dp.set_xid(flows)
        dp.set_xid(ports)
        with self.lock:
            waiting = self.pending.get(dp.id)
            if waiting and time.time() - waiting["sent"] < 3 * self.poll_s:
                return  # the last poll isn't answered yet; try again next time
            self.pending[dp.id] = {"sent": time.time(), "xids": {flows.xid: "flows", ports.xid: "ports"},
                                   "flows": [], "ports": [], "done": set()}
        dp.send_msg(flows)
        dp.send_msg(ports)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def on_flow_stats(self, ev):
        self.collect(ev.msg, [flow_entry(s) for s in ev.msg.body])

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def on_port_stats(self, ev):
        highest = ev.msg.datapath.ofproto.OFPP_MAX  # leaves out the switch's internal LOCAL port
        self.collect(ev.msg, [port_entry(s) for s in ev.msg.body if s.port_no <= highest])

    def collect(self, msg, entries):
        """Add one reply (or one part of a long reply) to the switch's poll."""
        dp = msg.datapath
        with self.lock:
            poll = self.pending.get(dp.id)
            kind = poll["xids"].get(msg.xid) if poll else None
            if kind is None:
                return  # a reply to a poll that was given up
            poll[kind] += entries
            if msg.flags & dp.ofproto.OFPMPF_REPLY_MORE:
                return  # a long reply comes in parts; wait for the last one
            poll["done"].add(kind)
            if len(poll["done"]) < 2:
                return
            del self.pending[dp.id]
            snapshot = {"time": time.time(), "dpid": dp.id, "flows": poll["flows"], "ports": poll["ports"]}
            prev, self.previous[dp.id] = self.previous.get(dp.id), snapshot
        self.save(prev, snapshot)

    def save(self, prev, snapshot):
        if self.record:
            self.record.write(json.dumps(snapshot) + "\n")
            self.record.flush()
        if prev is None:
            return  # the first poll after a switch connects is only a starting point
        row = features.compute(prev, snapshot)
        row.update(time=snapshot["time"], dpid=snapshot["dpid"],
                   interval=snapshot["time"] - prev["time"], controller_cpu=self.cpu)
        ports = [{"time": snapshot["time"], "dpid": snapshot["dpid"], "port": port, **rates}
                 for port, rates in features.port_rates(prev, snapshot).items()]
        self.store.add(row, ports)
        if self.detector and (verdict := self.detector.judge(row)):
            self.store.add_detection(verdict)
        with self.lock:
            self.latest[snapshot["dpid"]] = row

    def log_summary(self):
        with self.lock:
            rows = dict(self.latest)
        if not rows:
            return
        rules = sum(r["active_flows"] for r in rows.values())
        new = sum(r["new_flows_per_s"] for r in rows.values())
        packet_ins = sum(r["packet_ins_per_s"] for r in rows.values())
        rates = ", ".join(f"s{dpid} {r['pkts_per_s']:.0f}" for dpid, r in sorted(rows.items()))
        alarm = ""
        if self.detector and self.detector.alarm_since is not None:
            alarm = f" | ALARM at s{self.detector.switch} for {time.time() - self.detector.alarm_since:.0f} s"
        self.logger.info("%d rules (%.1f new/s), %.0f packet-ins/s, CPU %.0f%% | packets/s: %s%s",
                         rules, new, packet_ins, 100 * self.cpu, rates, alarm)
