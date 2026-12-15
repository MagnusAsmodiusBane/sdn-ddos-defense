"""Start the controller apps.

os-ken 4.0 removed the osken-manager command, so this script does its job:
it reads command-line options, sets up logging and runs the apps in APPS.
Set LOG_LEVEL=DEBUG to see every OpenFlow event. Stop it with Ctrl+C.
"""
import logging
import os
import signal
import sys

from os_ken import cfg
from os_ken.base.app_manager import AppManager

APPS = ["controller.app"]
log = logging.getLogger("controller")


def stop(signum, frame):
    # os-ken's worker threads can't be interrupted, so exit straight away.
    log.info("controller stopped")
    os._exit(0)


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)-5s %(name)s: %(message)s",
    )
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    cfg.CONF(args=sys.argv[1:], project="os_ken")
    AppManager.run_apps(APPS)


if __name__ == "__main__":
    main()
