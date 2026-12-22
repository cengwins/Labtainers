"""
app.py - the protected login service (Labtainers port, stdlib only).

Ported from Flask to Python's built-in http.server so the container image
builds with no pip dependencies. Behaviour is identical to the standalone
version: same attempts.log records, same HMAC cred_id, same expiring
blocklist, same 429-on-blocked logic.

Client IP resolution is unchanged on purpose: X-Forwarded-For if present,
otherwise the real socket peer. In the Labtainer the attacker and benign
clients send from real, distinct source IPs (so the peer address is the
truth); standalone on a laptop they can still fake sources via XFF.

Listen address/port come from env (HOST/PORT) so parameter.config can
override the port per student.
"""

import hashlib
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from threading import Lock


# ThreadingHTTPServer was only added in Python 3.7; the Labtainers base image
# ships Python 3.5, so define the equivalent (ThreadingMixIn + HTTPServer).
class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "attempts.log")
BLOCKLIST_FILE = os.path.join(BASE_DIR, "blocklist.json")
ACCOUNTS_FILE = os.path.join(BASE_DIR, "accounts.json")

def _pint(token, default):
    """Return int(token) if it is a number, else default. Lets parameter.config
    tokens (replaced per student at container start) coexist with standalone
    runs where the token is still its literal placeholder."""
    return int(token) if token.isdigit() else default


HOST = os.environ.get("APP_HOST", "0.0.0.0")
# PORTPARAM is replaced per student by parameter.config (RAND_REPLACE); APP_PORT
# env overrides it; falls back to 5000 when unparameterized (standalone testing).
PORT = int(os.environ["APP_PORT"]) if os.environ.get("APP_PORT") else _pint("PORTPARAM", 5000)
# FPKEYPARAM is replaced per student by parameter.config (HASH_REPLACE); FP_KEY
# env overrides it. Any string works, so no numeric fallback is needed.
FINGERPRINT_KEY = os.environ.get("FP_KEY", "FPKEYPARAM").encode()

log_lock = Lock()


def load_users():
    with open(ACCOUNTS_FILE, "r") as f:
        data = json.load(f)
    return {entry["username"]: entry["password"] for entry in data["accounts"]}


USERS = load_users()


def credential_fingerprint(username, password):
    msg = json.dumps([username, password]).encode()
    return hmac.new(FINGERPRINT_KEY, msg, hashlib.sha256).hexdigest()[:16]


def is_blocked(ip):
    """blocklist.json is {ip: expires_at_unix_ts}; a block is active only while
    now < expires_at, so even a stale (un-pruned) entry can't wrongly lock
    someone out."""
    if not os.path.exists(BLOCKLIST_FILE):
        return False
    try:
        with open(BLOCKLIST_FILE, "r") as f:
            blocked = json.load(f)
    except (json.JSONDecodeError, FileNotFoundError):
        return False
    expires_at = blocked.get(ip)
    if expires_at is None:
        return False
    return time.time() < expires_at


def log_attempt(ip, username, password, success, blocked, source_label):
    record = {
        "ts": time.time(),
        "ip": ip,
        "username": username,
        "cred_id": credential_fingerprint(username, password),
        "success": success,
        "blocked": blocked,
        # Ground-truth tag for analyze.py ONLY. detector.py must never read it.
        "source_label": source_label,
    }
    with log_lock:
        with open(LOG_FILE, "a") as f:
            f.write(json.dumps(record) + "\n")


class Handler(BaseHTTPRequestHandler):
    # quiet the default per-request stderr logging
    def log_message(self, fmt, *args):
        pass

    def _client_ip(self):
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            # first hop if a list was sent
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _send_json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"status": "up"})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/login":
            self._send_json(404, {"error": "not found"})
            return

        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            data = json.loads(raw.decode() or "{}")
            if not isinstance(data, dict):
                data = {}
        except (json.JSONDecodeError, UnicodeDecodeError):
            data = {}

        ip = self._client_ip()
        username = str(data.get("username", ""))
        password = str(data.get("password", ""))
        source_label = self.headers.get("X-Sim-Source", "unknown")

        if is_blocked(ip):
            log_attempt(ip, username, password, False, True, source_label)
            self._send_json(429, {"error": "too many failed attempts, try again later"})
            return

        success = USERS.get(username) == password
        log_attempt(ip, username, password, success, False, source_label)

        if success:
            self._send_json(200, {"status": "ok", "message": "welcome {}".format(username)})
        else:
            self._send_json(401, {"status": "fail", "message": "invalid credentials"})


def main():
    print("[app] logging attempts to {}".format(LOG_FILE))
    print("[app] reading blocklist from {}".format(BLOCKLIST_FILE))
    print("[app] listening on {}:{}".format(HOST, PORT))
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
