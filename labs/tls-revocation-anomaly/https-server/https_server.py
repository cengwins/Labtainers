#!/usr/bin/env python3
"""HTTPS server. Legit on 4433, rogue (revoked cert) on 4444."""
import http.server
import os
import socketserver
import ssl
import sys
import threading
import time
import urllib.request

PKI_URL = os.environ.get("LAB_PKI_URL", "http://172.20.20.20:8080")
CERT_DIR = os.environ.get("LAB_CERT_DIR", os.path.expanduser("~/certs"))
LOG_PATH = os.path.expanduser("~/logs/https_server.log")

LISTENERS = [
    ("legit", int(os.environ.get("LAB_LEGIT_PORT", "4433")), "legit"),
    ("rogue", int(os.environ.get("LAB_ROGUE_PORT", "4444")), "rogue"),
]


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class Page(http.server.BaseHTTPRequestHandler):
    server_label = "legit"

    def do_GET(self):
        body = ("shop.lab.test served by %s\n" % self.server_label).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a") as fh:
            fh.write("%s %s %s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"),
                                       self.server_label,
                                       self.client_address[0],
                                       fmt % args))


def wait_for_material():
    os.makedirs(CERT_DIR, exist_ok=True)
    needed = ["ca.crt", "legit.crt", "legit.key", "rogue.crt", "rogue.key"]
    while True:
        try:
            for name in needed:
                data = urllib.request.urlopen(PKI_URL + "/" + name, timeout=5).read()
                with open(os.path.join(CERT_DIR, name), "wb") as fh:
                    fh.write(data)
            return
        except OSError:
            time.sleep(3)


def serve(label, port, cert_name):
    handler = type("Page_" + label, (Page,), {"server_label": label})
    httpd = ThreadedHTTPServer(("0.0.0.0", port), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv23)
    ctx.load_cert_chain(os.path.join(CERT_DIR, cert_name + ".crt"),
                        os.path.join(CERT_DIR, cert_name + ".key"))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()


def main():
    wait_for_material()
    for label, port, cert_name in LISTENERS:
        threading.Thread(target=serve, args=(label, port, cert_name),
                         daemon=True).start()
    print("https-server listening on 4433 (legit) and 4444 (rogue)", flush=True)
    while True:
        time.sleep(60)


if __name__ == "__main__":
    sys.exit(main())
