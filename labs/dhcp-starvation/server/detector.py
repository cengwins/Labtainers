#!/usr/bin/env python3
"""
detector.py -- server-side DHCP starvation detector for the dhcp-starvation lab.

Runs on the DHCP server.  Follows the dnsmasq transaction log and, over a
sliding time window, computes behavioural features and scores them against a
threshold.  When the score crosses the threshold it writes an alert; on
benign traffic it stays silent.

    sudo python3 detector.py                 # follow the live log, print each window
    sudo python3 detector.py --verbose       # also print per-window feature lines
    sudo python3 detector.py --once FILE      # evaluate a saved log once (offline)

Behavioural features only -- the detector never looks at the MAC OUI/prefix
(02:aa vs 02:bb), hostnames, or any other ground-truth label.  Those exist
only for scoring the detector (TP/FP/TN/FN) outside this program.  The
signals here are exactly the starvation signature:

    req_rate      client requests (DISCOVER+REQUEST) per window
    unique_chaddr distinct client hardware addresses in the window
    new_chaddr    chaddrs never seen in any previous window
    entropy       Shannon entropy (bits) of the chaddr distribution
    pool_util     fraction of the address pool currently leased

Each feature that exceeds its threshold contributes one point; an alert is
raised when the score reaches --score (default 3 of 5).  Defaults are tuned
for the locked baseline (10 benign clients, pool of 50) and are overridable
so they can be parameterised per student later.
"""
import argparse
import math
import os
import re
import sys
import time
from collections import deque

DEFAULT_LOG = "/var/log/dnsmasq.log"
DEFAULT_LEASES = "/var/lib/misc/dnsmasq.leases"
DEFAULT_ALERTLOG = "/home/ubuntu/detector_alerts.log"

# A client request carries a chaddr we care about: DISCOVER and REQUEST are
# the client->server messages.  OFFER/ACK are server->client and are ignored.
REQ_RE = re.compile(r"DHCP(DISCOVER|REQUEST)\(")
MAC_RE = re.compile(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})")


def shannon_entropy(counts):
    """Shannon entropy in bits of a frequency distribution."""
    total = sum(counts)
    if total <= 0:
        return 0.0
    h = 0.0
    for c in counts:
        if c > 0:
            p = c / total
            h -= p * math.log2(p)
    return h


def lease_count(path):
    try:
        with open(path) as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def parse_event(line):
    """Return the client chaddr for a DISCOVER/REQUEST line, else None."""
    if not REQ_RE.search(line):
        return None
    m = MAC_RE.search(line.lower())
    return m.group(1) if m else None


class Detector:
    def __init__(self, args):
        self.a = args
        self.events = deque()          # (arrival_time, chaddr)
        self.seen = set()              # every chaddr observed so far (for new_chaddr)
        self.alerting = False          # edge-trigger so each episode logs once
        self.first_alert_t = None

    def evaluate(self, now):
        # Evict events older than the window.
        horizon = now - self.a.window
        while self.events and self.events[0][0] < horizon:
            self.events.popleft()

        chaddrs = [c for _, c in self.events]
        req_rate = len(chaddrs)
        counts = {}
        for c in chaddrs:
            counts[c] = counts.get(c, 0) + 1
        unique = len(counts)
        new = sum(1 for c in counts if c not in self.seen)
        entropy = shannon_entropy(list(counts.values()))
        leased = lease_count(self.a.leases)
        pool_util = leased / self.a.pool_size if self.a.pool_size else 0.0

        score = 0
        reasons = []
        if req_rate >= self.a.min_rate:
            score += 1; reasons.append("rate=%d" % req_rate)
        if unique >= self.a.min_unique:
            score += 1; reasons.append("unique=%d" % unique)
        if new >= self.a.min_new:
            score += 1; reasons.append("new=%d" % new)
        if entropy >= self.a.min_entropy:
            score += 1; reasons.append("H=%.2f" % entropy)
        if pool_util >= self.a.min_util:
            score += 1; reasons.append("util=%.2f" % pool_util)

        # Mark these chaddrs seen only AFTER computing new_chaddr for the window.
        self.seen.update(counts.keys())

        feat = ("rate=%d unique=%d new=%d H=%.2f util=%.2f -> score=%d/5"
                % (req_rate, unique, new, entropy, pool_util, score))
        if self.a.verbose:
            print("%s %s" % (time.strftime("%H:%M:%S"), feat), flush=True)

        if score >= self.a.score:
            if not self.alerting:
                self.alerting = True
                self.first_alert_t = now
                self.emit_alert(now, score, feat, reasons)
        else:
            if self.alerting:
                self.alerting = False
                self.log("%s CLEARED after %.0fs (%s)"
                         % (ts(now), now - self.first_alert_t, feat))

    def emit_alert(self, now, score, feat, reasons):
        self.log("%s ALERT possible DHCP starvation: score=%d/5 [%s] %s"
                 % (ts(now), score, ",".join(reasons), feat))

    def log(self, msg):
        print(msg, flush=True)
        try:
            with open(self.a.alert_log, "a") as fh:
                fh.write(msg + "\n")
        except OSError as e:
            print("WARN cannot write alert log: %s" % e, flush=True)

    def run_follow(self):
        # Follow the log like `tail -f`, starting at its current end.
        path = self.a.log
        while not os.path.exists(path):
            time.sleep(0.5)
        fh = open(path)
        fh.seek(0, os.SEEK_END)
        last_eval = time.time()
        print("detector following %s (window=%ss, score>=%d/5)"
              % (path, self.a.window, self.a.score), flush=True)
        while True:
            line = fh.readline()
            if line:
                chaddr = parse_event(line)
                if chaddr:
                    self.events.append((time.time(), chaddr))
            else:
                time.sleep(0.2)
            now = time.time()
            if now - last_eval >= self.a.tick:
                self.evaluate(now)
                last_eval = now

    def run_once(self, path):
        # Offline: replay a saved log using arrival order (synthetic clock).
        with open(path) as fh:
            t = 0.0
            for line in fh:
                chaddr = parse_event(line)
                if chaddr:
                    t += 0.05
                    self.events.append((t, chaddr))
            self.evaluate(t)


def ts(_now):
    return time.strftime("%Y-%m-%d %H:%M:%S")


def main():
    p = argparse.ArgumentParser(description="Server-side DHCP starvation detector")
    p.add_argument("--log", default=DEFAULT_LOG, help="dnsmasq log to follow")
    p.add_argument("--leases", default=DEFAULT_LEASES, help="dnsmasq lease file")
    p.add_argument("--alert-log", default=DEFAULT_ALERTLOG, help="where alerts are written")
    p.add_argument("--once", metavar="FILE", help="evaluate a saved log once, then exit")
    p.add_argument("--window", type=float, default=10.0, help="sliding window seconds (default 10)")
    p.add_argument("--tick", type=float, default=2.0, help="evaluation interval seconds (default 2)")
    p.add_argument("--pool-size", type=int, default=50, help="DHCP pool size (default 50)")
    # Thresholds (per-window).  Tuned for 10 benign clients / pool 50.
    p.add_argument("--min-rate", type=int, default=15, help="req/window to flag rate (default 15)")
    p.add_argument("--min-unique", type=int, default=15, help="unique chaddrs to flag (default 15)")
    p.add_argument("--min-new", type=int, default=12, help="new chaddrs to flag (default 12)")
    p.add_argument("--min-entropy", type=float, default=4.0, help="entropy bits to flag (default 4.0)")
    p.add_argument("--min-util", type=float, default=0.8, help="pool utilisation to flag (default 0.8)")
    p.add_argument("--score", type=int, default=3, help="points (of 5) to raise an alert (default 3)")
    p.add_argument("--verbose", action="store_true", help="print every window's features")
    args = p.parse_args()

    det = Detector(args)
    if args.once:
        args.verbose = True
        det.run_once(args.once)
        return 0
    try:
        det.run_follow()
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
