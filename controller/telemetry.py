"""Phase 3: read every switch's counters, turn them into features and store them.

Every few seconds (--poll, 2 by default) the controller asks each switch for
its flow statistics and port statistics. When both replies are in, the
features of the time since the previous poll go to SQLite (store.py), one row
per switch. Every 10 s a summary line shows that telemetry is running. With a
detector (--model), each row of one switch is also judged live (detection.py),
and with --respond block or targeted, the hosts behind an alarm are blocked where
they join the network (mitigation.py).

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

from controller import features, packet_in_cap
from controller.mitigation import USUAL_S, Blocker, block_rule, ready, unblock_rule, usual_polls_for, what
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
        self.poll_s = float(os.environ.get("POLL_S", "1"))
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
        self.meter_drops = {}  # dpid -> (time, packets its packet-in meter has dropped so far), with a cap
        self.drops_seen = {}   # dpid -> the same, as of the last summary line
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
        self.blocker = None
        respond = os.environ.get("RESPOND", "")
        if respond in ("block", "targeted"):
            self.blocker = Blocker(float(os.environ.get("RISE", "100")), os.environ.get("PROTECT", "").split(","),
                                   targeted=respond == "targeted",
                                   usual_polls=usual_polls_for(self.poll_s, float(os.environ.get("USUAL_S", USUAL_S))))
            self.logger.info("while the alarm is on, blocking %s at its own port any host sending %.0f packets/s or "
                             "more over its usual rate (from its last %d calm polls, %.0f s)%s; never %s",
                             "the attack's IPv4 traffic" if self.blocker.targeted else "everything",
                             self.blocker.rise, self.blocker.usual_polls, self.blocker.usual_polls * self.poll_s,
                             ", a window later if only the anomaly score flagged the alarm"
                             if self.blocker.targeted else "", ", ".join(sorted(self.blocker.protect)) or "no host")
        self.store.add_session({  # so each run can be matched with the defense it ran under
            "time": time.time(), "poll": self.poll_s, "model": os.environ.get("DETECTOR_MODEL", ""),
            "switch": self.detector.switch if self.detector else 0, "respond": respond if self.blocker else "",
            "rise": self.blocker.rise if self.blocker else 0.0,
            "protect": ",".join(sorted(self.blocker.protect)) if self.blocker else "",
            "packet_in_cap": float(os.environ.get("PACKET_IN_CAP") or 0),
            "usual_polls": self.blocker.usual_polls if self.blocker else 0})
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
            for table in (self.pending, self.previous, self.latest, self.meter_drops, self.drops_seen):
                table.pop(dp.id, None)
        what = "connected" if ev.state == MAIN_DISPATCHER else "disconnected"
        if self.detector and dp.id == self.detector.switch:
            self.detector.start_afresh(f"s{dp.id} {what}", time.time())
        if self.blocker:
            for block in self.blocker.forget(dp.id):
                self.logger.warning("block on %s at s%d port %d gone: s%d %s", block["ip"], *block["key"], dp.id, what)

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
        switch = app_manager.lookup_service_brick("LearningSwitch")
        if switch and dp.id in switch.capped:
            dp.send_msg(packet_in_cap.stats_request(dp))

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def on_flow_stats(self, ev):
        self.collect(ev.msg, [flow_entry(s) for s in ev.msg.body])

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def on_port_stats(self, ev):
        highest = ev.msg.datapath.ofproto.OFPP_MAX  # leaves out the switch's internal LOCAL port
        self.collect(ev.msg, [port_entry(s) for s in ev.msg.body if s.port_no <= highest])

    @set_ev_cls(ofp_event.EventOFPMeterStatsReply, MAIN_DISPATCHER)
    def on_meter_stats(self, ev):
        for stats in ev.msg.body:
            if stats.meter_id == packet_in_cap.PACKET_IN_METER:
                with self.lock:
                    self.meter_drops[ev.msg.datapath.id] = (time.time(), packet_in_cap.dropped(stats))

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
        port_rates = features.port_rates(prev, snapshot)
        ports = [{"time": snapshot["time"], "dpid": snapshot["dpid"], "port": port, **rates}
                 for port, rates in port_rates.items()]
        self.store.add(row, ports)
        verdict = self.detector.judge(row) if self.detector else None
        if verdict:
            self.store.add_detection(verdict)
        if self.blocker:
            if self.blocker.targeted:  # what each switch's IPv4 rules carried, for telling what a flood is
                window, _ = features.flow_packets(prev, snapshot)
                self.blocker.observe_flows(snapshot["dpid"], {k: n / row["interval"] for k, n in window.items()})
            self.respond(snapshot["dpid"], snapshot["time"], port_rates, verdict)
        with self.lock:
            self.latest[snapshot["dpid"]] = row

    def respond(self, dpid, now, port_rates, verdict):
        """Lift the blocks whose hosts have gone quiet; while the alarm is on, block the hosts behind it."""
        for block, rate in self.blocker.observe(dpid, now, port_rates, self.detector.calm):
            self.send_rule(block, unblock_rule)
            self.note(now, block, "unblock", rate)
            self.logger.warning("unblocked %s at s%d port %d after %.0f s: %.0f packets/s now", block["ip"],
                                *block["key"], now - block["since"], rate)
        if not (verdict and verdict["alarm"]):
            return
        if not ready(verdict, self.detector.alarm_since, self.blocker.targeted):
            self.logger.info("the alarm's first window was flagged by the anomaly score alone: blocking waits for "
                             "the next one")
            return
        switch = app_manager.lookup_service_brick("LearningSwitch")
        for suspect in self.blocker.suspects(switch.hosts, now, self.poll_s) if switch else []:
            target = self.blocker.target(suspect, switch.hosts, now, self.poll_s) if self.blocker.targeted else None
            block = self.blocker.block(suspect, now, target)
            if not self.send_rule(block, block_rule):
                del self.blocker.blocked[block["key"]]  # its switch has gone
                continue
            self.note(now, block, "block", block["rate"])
            self.logger.warning("BLOCK %s at s%d port %d, %s: %.0f packets/s, up from %.0f", block["ip"],
                                *block["key"], what(block), block["rate"], block["baseline"])

    def send_rule(self, block, make):
        with self.lock:
            dp = self.datapaths.get(block["key"][0])
        if dp is None:
            return False
        dp.send_msg(make(dp, block))
        return True

    def note(self, now, block, action, rate):
        dpid, port = block["key"]
        self.store.add_action({"time": now, "dpid": dpid, "port": port, "mac": block["mac"], "ip": block["ip"],
                               "action": action, "rate": rate, "baseline": block["baseline"], "what": what(block)})

    def log_summary(self):
        with self.lock:
            rows = dict(self.latest)
            drops = dict(self.meter_drops)
        if not rows:
            return
        rules = sum(r["active_flows"] for r in rows.values())
        new = sum(r["new_flows_per_s"] for r in rows.values())
        packet_ins = sum(r["packet_ins_per_s"] for r in rows.values())
        rates = ", ".join(f"s{dpid} {r['pkts_per_s']:.0f}" for dpid, r in sorted(rows.items()))
        alarm = ""
        if self.detector and self.detector.alarm_since is not None:
            alarm = f" | ALARM at s{self.detector.switch} for {time.time() - self.detector.alarm_since:.0f} s"
        if self.blocker and self.blocker.blocked:
            alarm += " | blocking " + ", ".join(sorted(block["ip"] for block in self.blocker.blocked.values()))
        cut = []
        for dpid, (t, dropped) in sorted(drops.items()):
            seen, self.drops_seen[dpid] = self.drops_seen.get(dpid), (t, dropped)
            if seen and dropped > seen[1] and t > seen[0]:
                cut.append(f"s{dpid} {(dropped - seen[1]) / (t - seen[0]):.0f}")
        if cut:
            alarm += " | packet-ins dropped/s: " + ", ".join(cut)
        self.logger.info("%d rules (%.1f new/s), %.0f packet-ins/s, CPU %.0f%% | packets/s: %s%s",
                         rules, new, packet_ins, 100 * self.cpu, rates, alarm)
