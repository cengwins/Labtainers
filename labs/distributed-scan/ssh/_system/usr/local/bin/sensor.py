#!/usr/bin/env python3
"""Host sensor: watches inbound TCP connection attempts (SYN) to this host,
ships every event to the aggregator and runs a local per-source detector
that only sees this host's traffic.

Events: /var/log/sensor/events.jsonl   Local alerts: /var/log/sensor/alerts.log
"""
import argparse
import json
import os
import re
import socket
import subprocess
import time
from collections import defaultdict, deque

LOG_DIR = '/var/log/sensor'
AGGREGATOR = ('172.20.0.10', 5140)
# Local detector: alert when one source touches THRESHOLD distinct ports
# of this host within WINDOW seconds.
WINDOW = 60
THRESHOLD = 8

SYN = re.compile(r'^(\d+\.\d+) IP (\d+\.\d+\.\d+\.\d+)\.(\d+) > '
                 r'(\d+\.\d+\.\d+\.\d+)\.(\d+):')


def listening_ports():
    ports = set()
    for name in ('/proc/net/tcp', '/proc/net/tcp6'):
        with open(name) as f:
            next(f)
            for line in f:
                local, state = line.split()[1], line.split()[3]
                if state == '0A':
                    ports.add(int(local.rsplit(':', 1)[1], 16))
    return ports


class LocalDetector:
    def __init__(self):
        self.seen = defaultdict(deque)
        self.alerted = {}

    def update(self, ts, src, dport):
        q = self.seen[src]
        q.append((ts, dport))
        while q[0][0] < ts - WINDOW:
            q.popleft()
        distinct = len({p for _, p in q})
        if distinct >= THRESHOLD and self.alerted.get(src, 0) < ts - WINDOW:
            self.alerted[src] = ts
            return distinct
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--name', required=True)
    ap.add_argument('--ip', required=True)
    args = ap.parse_args()

    os.makedirs(LOG_DIR, exist_ok=True)
    events = open(os.path.join(LOG_DIR, 'events.jsonl'), 'a', buffering=1)
    alerts = open(os.path.join(LOG_DIR, 'alerts.log'), 'a', buffering=1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    detector = LocalDetector()

    bpf = 'dst host %s and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' % args.ip
    tcpdump = subprocess.Popen(['tcpdump', '-i', 'any', '-l', '-n', '-tt', bpf],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               text=True)
    for line in tcpdump.stdout:
        m = SYN.match(line)
        if not m:
            continue
        ts, src, dport = float(m.group(1)), m.group(2), int(m.group(5))
        ev = {'ts': ts, 'sensor': args.name, 'src': src, 'dst': args.ip,
              'dport': dport, 'open': dport in listening_ports()}
        events.write(json.dumps(ev) + '\n')
        try:
            sock.sendto(json.dumps(ev).encode(), AGGREGATOR)
        except OSError:
            pass  # management network not up yet; event stays in local log
        distinct = detector.update(ts, src, dport)
        if distinct:
            alerts.write('%s ALERT %s scan from %s: %d ports in %ds\n' % (
                time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts)),
                args.name, src, distinct, WINDOW))


if __name__ == '__main__':
    main()
