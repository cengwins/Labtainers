#!/usr/bin/env python3
"""Service A: answers GET /a/work by calling service B through the load balancer."""
import json
import os
import re
import socket
import sys
import tempfile
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from exercise import Profile, SECOND

NODE = socket.gethostname()
PORT = int(os.environ.get("PORT", "8080"))
B_URL = os.environ.get("B_URL", "http://lb:8080/b/data")
EVIDENCE = os.environ.get("WORK_LOG", "/var/log/service_a_work.jsonl")
MARKER = Path(os.environ.get("RUN_MARKER", "/run/connection-exercise"))
current_run = None


def record(work, event, **fields):
    """Keep evaluator evidence separate from the service's ordinary access log."""
    row = dict(work, node=NODE, event=event, at_ns=time.monotonic_ns(), **fields)
    try:
        with open(EVIDENCE, "a") as out:
            out.write(json.dumps(row) + "\n")
    except OSError as err:
        # A logging failure invalidates the evidence, but must not stop work.
        print(f"Cannot record work evidence: {err}", file=sys.stderr)


def plan(headers):
    run = headers.get("X-Lab-Run", "")
    work = headers.get("X-Lab-Work", "")
    if re.fullmatch("[0-9a-f]{32}", run) and re.fullmatch("[1-9][0-9]{0,15}", work):
        context = dict(run=run, work=work)
        record(context, "plan", planned=1)
        return context
    return None


def consistency_check(work, headers):
    """Only tagged, time-bounded classroom work participates in the comparison."""
    global current_run
    origin = headers.get("X-Lab-Start", "")
    if not work or not re.fullmatch("[0-9]{1,20}", origin):
        return False
    start = int(origin)
    elapsed = time.monotonic_ns() - start
    if not 0 <= elapsed < 100 * SECOND:
        return False
    if current_run is None or current_run[:2] != (work["run"], start):
        if elapsed >= 5 * SECOND:
            return False
        profile = Profile.load()
        # Audit tags expire when this run ends, before ordinary traffic resumes.
        with tempfile.NamedTemporaryFile("w", dir=MARKER.parent, delete=False) as tmp:
            print(work["run"], start, start + profile.bounds("finish")[1] * SECOND, file=tmp)
        os.replace(tmp.name, MARKER)
        current_run = (work["run"], start, profile)
    return current_run[2].check_again(NODE, work["work"], elapsed)


def read_b(work, position):
    """A position identifies the intended read. Each execution has its own ID."""
    request = B_URL
    if work:
        attempt = uuid.uuid4().hex
        request = urllib.request.Request(B_URL, headers={
            "X-Lab-Run": work["run"], "X-Lab-Work": work["work"],
            "X-Lab-Position": str(position), "X-Lab-Attempt": attempt})
        record(work, "attempt", position=str(position), attempt=attempt)
    with urllib.request.urlopen(request, timeout=2) as resp:
        return json.load(resp)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"node": NODE, "status": "ok"})
        elif self.path == "/a/work":
            try:
                work = plan(self.headers)
                b = read_b(work, position=1)
                if consistency_check(work, self.headers):
                    # Check the immutable lab value once more. Both reads belong
                    # to the same planned position, with distinct audit IDs.
                    if read_b(work, position=1)["data"] != b["data"]:
                        raise ValueError("Inconsistent service B data")
                self.reply(200, {"service": "a", "node": NODE, "b": b})
            except (OSError, ValueError) as err:
                self.reply(502, {"service": "a", "node": NODE, "error": str(err)})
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
