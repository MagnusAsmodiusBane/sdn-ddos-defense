"""Phase 6: the live dashboard. Start it beside the controller, then open http://localhost:8000

    uv run python run_dashboard.py
    uv run python run_dashboard.py --db data/other.sqlite --port 8001

It reads the controller's database as the controller writes it, and the request logs of the
scenario run going on under data/runs. Build the page once first, and again after changing it:
    cd dashboard/web && npm ci && npm run build
"""
import argparse
from pathlib import Path

import uvicorn

from dashboard.api.main import BACKLOG_S, create_app

REPO = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", type=Path, default=REPO / "data" / "telemetry.sqlite",
                        help="the controller's database (default data/telemetry.sqlite)")
    parser.add_argument("--runs", type=Path, default=REPO / "data" / "runs",
                        help="where scenario runs are written (default data/runs)")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--host", default="127.0.0.1", help="the address to listen on (default: this machine only)")
    parser.add_argument("--backlog", type=float, default=BACKLOG_S,
                        help="seconds of rows a page gets when it opens (default %(default)g)")
    args = parser.parse_args()
    if args.backlog <= 0:
        parser.error("--backlog must be more than 0")
    print(f"Dashboard at http://localhost:{args.port}, reading {args.db} (Ctrl+C to stop)")
    uvicorn.run(create_app(args.db, args.runs, backlog_s=args.backlog), host=args.host, port=args.port,
                log_level="warning", timeout_graceful_shutdown=1)


if __name__ == "__main__":
    main()
