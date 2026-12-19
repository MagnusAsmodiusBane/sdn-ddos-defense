"""Start the controller apps.

os-ken 4.0 removed the osken-manager command, so this script does its job:
it reads command-line options, sets up logging and runs the apps in APPS.
Set LOG_LEVEL=DEBUG to see every OpenFlow event. Stop it with Ctrl+C.

Telemetry options (any others go to os-ken):
    --poll SECONDS   how often to read every switch's counters (default 2)
    --db PATH        where feature rows go (default data/telemetry.sqlite)
    --record PATH    also save each poll's raw counters, one JSON line per poll

Detection options:
    --model PATH     judge each poll of one switch live with this detector, made by ml/train.py
    --detect-switch N  the switch it judges (default 1, the core)
"""
import argparse
import logging
import os
import signal
from pathlib import Path

from os_ken import cfg
from os_ken.base.app_manager import AppManager

APPS = ["controller.app", "controller.telemetry"]
log = logging.getLogger("controller")


def stop(signum, frame):
    # os-ken's worker threads can't be interrupted, so exit straight away.
    log.info("controller stopped")
    os._exit(0)


def main() -> None:
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument("--poll", type=float, default=2.0)
    options.add_argument("--db", default=str(Path(__file__).parent / "data" / "telemetry.sqlite"))
    options.add_argument("--record")
    options.add_argument("--model")
    options.add_argument("--detect-switch", type=int, default=1)
    mine, rest = options.parse_known_args()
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
