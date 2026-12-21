#!/usr/bin/env python3
"""Concurrent HTTP target for local, isolated Labtainers experiments."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    server_version = "SynfloodLab/1.0"

    def do_GET(self):
        if self.path not in ("/", "/health"):
            self.send_error(404, "Unknown endpoint")
            return
        payload = json.dumps({
            "service": "synflood-lab",
            "status": "ok",
            "peer": self.client_address[0],
        }).encode("utf-8") + b"\n"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    from pathlib import Path
    port = int(json.loads(Path("/etc/synflood-lab.json").read_text())["port"])
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.serve_forever()
