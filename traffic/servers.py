"""Servers for the lab. They run inside Mininet hosts with the system Python.

    python3 traffic/servers.py http   # website on port 80 (run it on the web host)
    python3 traffic/servers.py udp    # UDP request-reply service on port 9000 (on udpsvc)

Standard library only, so nothing needs installing inside the hosts.
"""
import argparse
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"<!doctype html><title>lab</title><p>" + b"x" * 10_000 + b"</p>"  # about 10 KB


class PageHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, format, *args):
        pass  # one log line per request would flood the terminal


class WebServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128  # listen backlog: finished handshakes waiting to be accepted


def serve_web(port):
    with WebServer(("0.0.0.0", port), PageHandler) as server:
        print(f"web server listening on port {port}", flush=True)
        server.serve_forever()


def serve_udp(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", port))
        print(f"UDP service listening on port {port}", flush=True)
        while True:
            data, sender = sock.recvfrom(2048)
            try:
                sock.sendto(data, sender)  # reply with the same bytes
            except OSError:
                # Some senders can't be answered, such as source port 0, which hping3 reaches
                # once every 65,536 packets. Skip them, as a real service would.
                continue


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", choices=["http", "udp"])
    parser.add_argument("--port", type=int, help="default: 80 for http, 9000 for udp")
    args = parser.parse_args()
    try:
        if args.kind == "http":
            serve_web(args.port or 80)
        else:
            serve_udp(args.port or 9000)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
