#!/usr/bin/env python3
"""Compare backend load through the HAProxy frontend.

Run this on the haproxy container. It does not touch the graded victim.
The listen port and the backend list come from ~/haproxy.cfg, which
fixlocal.sh writes for this student's port and backend count.

Example:
    python3 ~/compare.py --label open
    bash ~/defend_on.sh
    python3 ~/compare.py --label edge
"""

from __future__ import print_function

import argparse
import os
import re
import socket
import urllib.request


def configured():
    path = os.path.expanduser("~/haproxy.cfg")
    if not os.path.isfile(path):
        raise SystemExit("missing %s; refusing to guess a port or backend list" % path)
    with open(path) as fh:
        text = fh.read()
    if "LISTEN_PORT" in text or "BACKEND_COUNT" in text or "BALANCE_ID" in text:
        raise SystemExit("%s still contains an unsubstituted Labtainers token" % path)
    match = re.search(r"bind \*:(\d+)", text)
    if not match:
        raise SystemExit("%s has no numeric bind port" % path)
    backends = [ip for ip in ("172.25.3.10", "172.25.3.11", "172.25.3.12") if ip in text]
    if not backends:
        raise SystemExit("%s does not name a backend on 172.25.3.0/24" % path)
    return int(match.group(1)), backends


def one_request(host, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        s.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host).encode())
        data = s.recv(64)
        return data.startswith(b"HTTP/1.") and b" 2" in data[:15]
    except socket.error:
        return False
    finally:
        s.close()


def probe(host, port, count, timeout):
    ok = 0
    for _ in range(count):
        if one_request(host, port, timeout):
            ok += 1
    return ok, count


def busy(ip, port):
    url = "http://%s:%d/server-status?auto" % (ip, port)
    try:
        text = urllib.request.urlopen(url, timeout=3).read().decode("utf-8", "replace")
    except Exception as exc:
        return "err:%s" % exc
    for line in text.splitlines():
        if line.startswith("BusyWorkers:"):
            return line.split(":", 1)[1].strip()
    return "?"


def main():
    cfg_port, backends = configured()
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=cfg_port)
    ap.add_argument("--label", default="open")
    ap.add_argument("--count", type=int, default=20)
    args = ap.parse_args()
    ok, total = probe(args.target, args.port, args.count, timeout=4)
    print("COMPARE label=%s success=%d/%d" % (args.label, ok, total))
    for ip in backends:
        print("COMPARE label=%s backend=%s busy=%s" % (args.label, ip, busy(ip, args.port)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
