"""Start the controller apps.

os-ken 4.0 removed the osken-manager command, so this script does its job:
it reads command-line options, sets up logging and runs the apps in APPS.
Set LOG_LEVEL=DEBUG to see every OpenFlow event. Stop it with Ctrl+C.

Telemetry options (any others go to os-ken):
    --poll SECONDS   how often to read every switch's counters (default 1; 2 until E5 found that every
                     second blocks attacks twice as fast, for 1-3 more points of a CPU core)
    --db PATH        where feature rows go (default data/telemetry.sqlite)
    --record PATH    also save each poll's raw counters, one JSON line per poll

Detection options:
    --model PATH     judge each poll of one switch live with this detector, made by ml/train.py
    --detect-switch N  the switch it judges (default 1, the core)

Response options (need --model):
    --respond block  while the alarm is on, block everything from the hosts behind it, at their own port
    --respond targeted
                     block v2: drop only the attack's IPv4 traffic (its protocol to its target) from those
                     hosts, and when only the anomaly score flagged the alarm, wait a window first
    --rise N         a host is behind the alarm if it sends N packets/s or more over its usual rate (default 100)
    --protect IPS    hosts never blocked, comma-separated (default 10.0.0.100,10.0.0.101: web and udpsvc)
    --usual-s S      a host's usual rate is the median of its polls judged calm over about the last S
                     seconds (default 14; 30 before E3), and of at least enough polls to leave 3 of them
                     older than 6 s

Protection options:
    --packet-in-cap N  each switch sends the controller at most N packet-ins a second and drops the rest
                       (default 0: no cap)
"""
import argparse
import logging
import os
import signal
from pathlib import Path

from os_ken import cfg
from os_ken.base.app_manager import AppManager

from controller.mitigation import USUAL_S

APPS = ["controller.app", "controller.telemetry"]
log = logging.getLogger("controller")


def stop(signum, frame):
    # os-ken's worker threads can't be interrupted, so exit straight away.
    log.info("controller stopped")
    os._exit(0)


def main() -> None:
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument("--poll", type=float, default=1.0)
    options.add_argument("--db", default=str(Path(__file__).parent / "data" / "telemetry.sqlite"))
    options.add_argument("--record")
    options.add_argument("--model")
    options.add_argument("--detect-switch", type=int, default=1)
    options.add_argument("--respond", choices=["block", "targeted"])
    options.add_argument("--rise", type=float, default=100.0)
    options.add_argument("--protect", default="10.0.0.100,10.0.0.101")
    options.add_argument("--usual-s", type=float, default=USUAL_S)
    options.add_argument("--packet-in-cap", type=float, default=0.0)
    mine, rest = options.parse_known_args()
    if mine.respond and not mine.model:
        raise SystemExit("--respond needs --model: blocks follow the detector's alarms")
    if mine.usual_s <= 0 or mine.poll <= 0:
        raise SystemExit("--usual-s and --poll need to be above 0")
    os.environ["POLL_S"] = str(mine.poll)  # controller/telemetry.py reads these
    os.environ["TELEMETRY_DB"] = mine.db
    if mine.record:
        os.environ["RECORD"] = mine.record
    os.environ.pop("DETECTOR_MODEL", None)
    if mine.model:
        if not Path(mine.model).is_file():
            raise SystemExit(f"No model at {mine.model}. Train one with: uv run python ml/train.py data/datasets/v1")
        os.environ["DETECTOR_MODEL"] = mine.model
        os.environ["DETECT_SWITCH"] = str(mine.detect_switch)
    os.environ.pop("RESPOND", None)
    os.environ["PACKET_IN_CAP"] = str(max(mine.packet_in_cap, 0.0))  # controller/app.py reads it
    if mine.respond:
        os.environ.update(RESPOND=mine.respond, RISE=str(mine.rise), PROTECT=mine.protect,
                          USUAL_S=str(mine.usual_s))

    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)-5s %(name)s: %(message)s",
    )
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    cfg.CONF(args=rest, project="os_ken")
    AppManager.run_apps(APPS)


if __name__ == "__main__":
    main()
