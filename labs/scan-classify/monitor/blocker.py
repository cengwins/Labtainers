#!/usr/bin/env python3
"""
blocker.py - turns detector alerts into firewall blocks on the gateway.

It follows ~/alerts.log (written by detector.py) and, for every new source
address that appears in an ALERT line, asks the gateway's block agent
(10.0.0.1:7070) to drop that source.  The gateway refuses to block
addresses on its allow-list (the legitimate client and the mgmt host);
such refusals are printed so that you notice your false alarms.

  python3 blocker.py            # follow the alert log, block as alerts arrive
  python3 blocker.py --once     # process the current log and exit
  python3 blocker.py --list     # show which addresses are blocked now
  python3 blocker.py --unblock 203.0.113.66
"""
import argparse
import os
import re
import socket
import time

AGENT = ("10.0.0.1", 7070)
ALERT_RE = re.compile(r"^ALERT \S+ (\w+) src=(\S+) ")


def agent(cmd):
    try:
        with socket.create_connection(AGENT, timeout=5) as s:
            s.sendall((cmd + "\n").encode())
            return s.recv(1024).decode().strip()
    except OSError as e:
        return "ERR cannot reach block agent: %s" % e


def follow(path, once):
    while not os.path.exists(path):
        if once:
            return
        time.sleep(1)
    with open(path) as f:
        while True:
            line = f.readline()
            if line:
                yield line
            elif once:
                return
            else:
                time.sleep(0.5)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", default=os.path.expanduser("~/alerts.log"))
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--unblock")
    a = ap.parse_args()
    if a.list:
        print(agent("LIST"))
        return
    if a.unblock:
        print(agent("UNBLOCK %s" % a.unblock))
        return
    done = set()
    print("blocker: following %s" % a.alerts, flush=True)
    for line in follow(a.alerts, a.once):
        m = ALERT_RE.match(line)
        if not m or m.group(2) in done:
            continue
        typ, src = m.group(1), m.group(2)
        done.add(src)
        reply = agent("BLOCK %s %s" % (src, typ))
        print("%s BLOCK %s (%s) -> %s" % (time.strftime("%H:%M:%S"), src, typ, reply), flush=True)


if __name__ == "__main__":
    main()
