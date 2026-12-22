#!/usr/bin/env python3
"""CRL publisher on TCP 8000. Serves each CRL after CRL_PUBLISH_DELAY and logs the exposure window."""
import argparse
import calendar
import http.server
import os
import socketserver
import subprocess
import threading
import time
import urllib.request

SOURCE_URL = os.environ.get("LAB_CRL_SOURCE", "http://172.20.20.20:8080/crl.pem")
LOG_PATH = os.path.expanduser("~/logs/crl_publisher.log")
PARAM_FILE = os.path.expanduser("~/lab_params.txt")


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def load_delay():
    value = None
    if os.path.exists(PARAM_FILE):
        with open(PARAM_FILE) as fh:
            for line in fh:
                if line.strip().startswith("CRL_PUBLISH_DELAY="):
                    value = line.strip().split("=", 1)[1]
    if value is None:
        value = os.environ.get("CRL_PUBLISH_DELAY", "0")
    if not value.isdigit():
        raise SystemExit("crl_publisher: CRL_PUBLISH_DELAY is not a number: %r" % value)
    return int(value)


def fetch(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.read()


def log(msg):
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, "a") as fh:
        fh.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), msg))


def crl_last_update(path):
    out = subprocess.check_output(["openssl", "crl", "-in", path, "-noout", "-lastupdate"],
                                  universal_newlines=True)
    stamp = out.strip().split("=", 1)[-1]
    return calendar.timegm(time.strptime(stamp, "%b %d %H:%M:%S %Y %Z"))


def iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def publisher(serve_dir, poll, delay):
    last = None
    pending = None
    while True:
        try:
            data = fetch(SOURCE_URL)
            if data != last and pending is None:
                pending = (time.time() + delay, data)
                log("new CRL fetched, publishing in %ds" % delay)
        except OSError as exc:
            log("CRL fetch failed: %s" % exc)
        if pending and time.time() >= pending[0]:
            tmp = os.path.join(serve_dir, "crl.pem.tmp")
            with open(tmp, "wb") as fh:
                fh.write(pending[1])
            issued = crl_last_update(tmp)
            now = time.time()
            os.replace(tmp, os.path.join(serve_dir, "crl.pem"))
            last = pending[1]
            log("PUBLISHED lastupdate=%s published=%s exposure_s=%d delay_s=%d"
                % (iso(issued), iso(now), int(now - issued), delay))
            pending = None
        time.sleep(poll)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", default=os.path.expanduser("~/crl-www"))
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--poll", type=float, default=5.0)
    args = parser.parse_args()
    delay = load_delay()
    os.makedirs(args.dir, exist_ok=True)
    os.chdir(args.dir)

    threading.Thread(target=publisher, args=(args.dir, args.poll, delay), daemon=True).start()
    httpd = ThreadedHTTPServer(("0.0.0.0", args.port), http.server.SimpleHTTPRequestHandler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
