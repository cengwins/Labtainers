#!/usr/bin/env python3
"""Benign east-west traffic generator.

One generator runs on each ordinary host and continuously produces the normal
internal traffic that host would make, so the detector can learn a baseline
before any attack.  The role is passed as an argument by the benign.service unit
(falling back to the hostname).  Only connection metadata matters to the sensor,
so each "request" is a short TCP connect to the relevant service port.

Roles:
  ws1, ws2  peer-to-peer file share between the two workstations (HTTP 8081)
  web       application API call to the app tier            (HTTP 8080)
  app       database query to the db tier                   (SQL  5432)
  admin     helpdesk SSH to the hosts it manages (TCP 22), plus a periodic
            monitoring sweep that touches every host on several ports.  The
            sweep deliberately looks like a scan -- it is the false-positive
            case the student silences with the detector's allowlist.
"""
import os
import random
import socket
import sys
import time

# Normal, expected east-west destinations for each role: (host, port, label).
NORMAL = {
    "ws1":   [("10.1.1.12", 8081, "peer-share")],
    "ws2":   [("10.1.1.11", 8081, "peer-share")],
    "web":   [("10.2.2.11", 8080, "app-api")],
    "app":   [("10.2.3.11", 5432, "db-query")],
    "admin": [("10.1.1.11", 22, "helpdesk-ssh"),
              ("10.1.1.12", 22, "helpdesk-ssh"),
              ("10.2.2.11", 22, "helpdesk-ssh")],
}

# admin's monitoring sweep: every host, a handful of ports.  High fan-out -> FP.
SWEEP_HOSTS = ["10.1.1.11", "10.1.1.12", "10.2.1.11", "10.2.2.11", "10.2.3.11"]
SWEEP_PORTS = [22, 80, 443, 5432]

CADENCE = 12          # base seconds between cycles
SWEEP_EVERY = 3       # admin sweeps once every N cycles
LOG = os.path.expanduser("~/benign.log")


def connect(host, port):
    """Open and close a TCP connection; return True if it was accepted."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.0)
    try:
        sock.connect((host, port))
        try:
            sock.sendall(b"ping\n")
        except OSError:
            pass
        return True
    except OSError:
        return False
    finally:
        sock.close()


def log(role, host, port, label, ok):
    with open(LOG, "a") as f:
        f.write("%d %s -> %s:%d %s %s\n" %
                (int(time.time()), role, host, port, label, "ok" if ok else "fail"))


def role_of():
    if len(sys.argv) > 1:
        return sys.argv[1]
    return socket.gethostname().split(".")[0]


def main():
    role = role_of()
    targets = NORMAL.get(role)
    if targets is None:
        print("traffic_gen: no benign profile for role %r, nothing to do" % role)
        return 0
    random.seed()
    cycle = 0
    while True:
        for host, port, label in targets:
            ok = connect(host, port)
            log(role, host, port, label, ok)
            time.sleep(random.uniform(0.3, 1.2))
        if role == "admin" and cycle % SWEEP_EVERY == 0:
            for host in SWEEP_HOSTS:
                for port in SWEEP_PORTS:
                    ok = connect(host, port)
                    log(role, host, port, "monitor-sweep", ok)
        cycle += 1
        time.sleep(CADENCE + random.uniform(-3, 3))


if __name__ == "__main__":
    sys.exit(main())
