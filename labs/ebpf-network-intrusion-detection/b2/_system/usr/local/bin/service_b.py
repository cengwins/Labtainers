#!/usr/bin/env python3
"""Service B: answers GET /b/data."""
import json
import os
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NODE = socket.gethostname()
PORT = int(os.environ.get("PORT", "8080"))


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"node": NODE, "status": "ok"})
        elif self.path == "/b/data":
            self.reply(200, {"service": "b", "node": NODE, "data": "hello from b"})
        else:
            self.reply(404, {"error": "not found"})

    def reply(self, status, body):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
