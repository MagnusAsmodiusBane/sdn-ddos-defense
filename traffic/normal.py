"""Normal (benign) traffic for the lab. Runs inside Mininet hosts with the system Python.

    python3 traffic/normal.py http --rate 2 --duration 60 --out data/test/web_h1.csv
    python3 traffic/normal.py udp --rate 5 --duration 60 --out data/test/udp_h5.csv
    python3 traffic/normal.py summary data/test/*.csv

Requests start at random (Poisson) moments averaging --rate per second, the way
independent users behave. Each request runs in its own thread, so a slow reply
never delays the next one. Every result is one CSV row:
time (Unix seconds), outcome (ok, timeout or error), latency_ms.
"""
import argparse
import csv
import random
import socket
import statistics
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

WEB_URL = "http://10.0.0.100/"
UDP_SERVICE = "10.0.0.101:9000"
TIMEOUT_S = 2.0


def web_request(url):
    try:
        with urllib.request.urlopen(url, timeout=TIMEOUT_S) as reply:
            reply.read()
        return "ok"
    except TimeoutError:  # the reply stalled
        return "timeout"
    except urllib.error.URLError as e:  # includes connection timeouts and HTTP errors
        return "timeout" if isinstance(e.reason, TimeoutError) else "error"
    except OSError:
        return "error"


def udp_request(service):
    host, port = service.rsplit(":", 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT_S)
        try:
            sock.sendto(b"hello", (host, int(port)))
            sock.recvfrom(2048)
            return "ok"
        except TimeoutError:
            return "timeout"
        except OSError:
            return "error"


def run(request, rate, duration, out_path, seed=None):
    rng = random.Random(seed)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    with out_path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["time", "outcome", "latency_ms"])

        def one_request():
            started = time.time()
            t0 = time.monotonic()
            outcome = request()
            latency_ms = (time.monotonic() - t0) * 1000
            with lock:
                writer.writerow([f"{started:.3f}", outcome, f"{latency_ms:.1f}"])
                f.flush()

        threads = []
        end = time.monotonic() + duration
        next_at = time.monotonic()
        while True:
            next_at += rng.expovariate(rate)  # random gap, averaging 1/rate seconds
            if next_at >= end:
                break
            time.sleep(max(0.0, next_at - time.monotonic()))
            thread = threading.Thread(target=one_request, daemon=True)
            thread.start()
            threads = [t for t in threads if t.is_alive()] + [thread]
        for thread in threads:
            thread.join(timeout=TIMEOUT_S + 1)


def summary(paths):
    for path in paths:
        with open(path, newline="") as f:
            rows = list(csv.DictReader(f))
        if not rows:
            print(f"{path}: no requests")
            continue
        ok = sorted(float(r["latency_ms"]) for r in rows if r["outcome"] == "ok")
        line = f"{path}: {len(rows)} requests, {100 * len(ok) / len(rows):.1f}% ok"
        if ok:
            p95 = ok[min(len(ok) - 1, int(0.95 * len(ok)))]
            line += f", median {statistics.median(ok):.1f} ms, 95th percentile {p95:.1f} ms"
        print(line)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="kind", required=True)
    for kind, target in [("http", WEB_URL), ("udp", UDP_SERVICE)]:
        p = sub.add_parser(kind, help=f"{kind} requests")
        p.add_argument("--rate", type=float, required=True, help="average requests per second")
        p.add_argument("--duration", type=float, required=True, help="seconds to run")
        p.add_argument("--out", required=True, help="CSV file to write")
        p.add_argument("--target", default=target, help=f"default: {target}")
        p.add_argument("--seed", type=int, help="random seed, for repeatable runs")
    p = sub.add_parser("summary", help="summarise CSV files written by http or udp")
    p.add_argument("paths", nargs="+")
    args = parser.parse_args()

    if args.kind == "summary":
        summary(args.paths)
    elif args.kind == "http":
        run(lambda: web_request(args.target), args.rate, args.duration, args.out, args.seed)
    else:
        run(lambda: udp_request(args.target), args.rate, args.duration, args.out, args.seed)


if __name__ == "__main__":
    main()
