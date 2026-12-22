#!/usr/bin/env python3
"""Orchestrator stand-in.

A real orchestrator would roll back a node that reports itself as compromised.
This one only records the reports: POST /report stores the JSON body, GET /reports
returns everything recorded so far.
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "9000"))
REPORT_LOG = os.environ.get("REPORT_LOG", "/var/log/orchestrator_reports.log")


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/report":
            self.reply(404, {"error": "not found"})
            return
        try:
            report = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        except ValueError:
            self.reply(400, {"error": "body must be JSON"})
            return
        entry = {"received": time.strftime("%Y-%m-%dT%H:%M:%S"), "from": self.client_address[0], "report": report}
        with open(REPORT_LOG, "a") as log:
            log.write(json.dumps(entry) + "\n")
        self.reply(200, {"status": "recorded"})

    def do_GET(self):
        if self.path != "/reports":
            self.reply(404, {"error": "not found"})
            return
        try:
            with open(REPORT_LOG) as log:
                reports = [json.loads(line) for line in log if line.strip()]
        except FileNotFoundError:
            reports = []
        self.reply(200, {"reports": reports})

    def reply(self, status, body):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
