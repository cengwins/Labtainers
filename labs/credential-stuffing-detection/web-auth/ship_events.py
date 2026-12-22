"""
ship_events.py - web-auth side of the auth-event feed.

Tails the service's local attempts.log and forwards each new line over TCP to
the monitor container, which appends it to its own attempts.log for the
detector/analyzer to consume. This is the "web-auth ships its auth-event log to
the monitor" channel: the Labtainers network is a switched bridge, so the
monitor cannot sniff the service's traffic -- the events are shipped explicitly.

Env: MONITOR_HOST, EVENT_PORT. stdlib only.
"""

import os
import socket
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "attempts.log")
MONITOR_HOST = os.environ.get("MONITOR_HOST", "172.20.0.50")
EVENT_PORT = int(os.environ.get("EVENT_PORT", "9001"))


def connect():
    while True:
        try:
            return socket.create_connection((MONITOR_HOST, EVENT_PORT), timeout=5)
        except OSError:
            time.sleep(1.0)


def follow(path):
    while not os.path.exists(path):
        time.sleep(0.5)
    with open(path, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def main():
    print("[ship_events] forwarding {} -> {}:{}".format(LOG_FILE, MONITOR_HOST, EVENT_PORT))
    sock = connect()
    for line in follow(LOG_FILE):
        data = line.encode()
        while True:
            try:
                sock.sendall(data)
                break
            except OSError:
                try:
                    sock.close()
                except OSError:
                    pass
                sock = connect()


if __name__ == "__main__":
    main()
