#!/usr/bin/env python3
"""Lab-only HTTP responder playing every external service in the lab:

  * the web site browsed by the benign client,
  * the software-update service polled by the benign client,
  * the simulated C2 endpoint polled by the compromised host.

It listens on several ports at once (given on the command line by rc.local),
never leaves the lab network, executes no commands, and returns a fixed
response. Each request is logged with timestamp, source address, local port
and path so it can be cross-checked against the monitor's capture.
"""
import argparse
import http.server
import socketserver
import threading
from datetime import datetime, timezone

LOG_PATH = "/var/log/c2sim_requests.log"
log_lock = threading.Lock()


class Handler(http.server.BaseHTTPRequestHandler):
    def _respond(self):
        if self.path.startswith("/update"):
            body = b'{"latest":"1.4.2","update_available":false}'
        elif self.path.startswith("/poll"):
            body = b'{"task":"sleep"}'
        else:
            body = b"<html><body><h1>Example site</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "application/json" if body.startswith(b"{") else "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        ts = datetime.now(timezone.utc).isoformat()
        port = self.server.server_address[1]
        line = f"{ts} {self.client_address[0]} {port} {self.command} {self.path}\n"
        try:
            with log_lock, open(LOG_PATH, "a") as log:
                log.write(line)
        except OSError:
            pass

    def do_GET(self):
        self._respond()

    def log_message(self, format, *args):
        pass


class ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser(description="Lab-only multi-port HTTP responder")
    parser.add_argument("--ports", type=int, nargs="+", default=[80])
    args = parser.parse_args()

    servers = [ReusableTCPServer(("0.0.0.0", p), Handler) for p in args.ports]
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
    for t in threads:
        t.start()
    print(f"c2sim server listening on ports {args.ports}", flush=True)
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
