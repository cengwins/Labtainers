#!/usr/bin/env python3
"""
detector.py - fast-flux detector running on the company resolver.

Live mode (default, needs root):
    sudo detector.py [--auto-block]
  Runs tcpdump on all interfaces, reads every DNS response the resolver sends
  to LAN clients, and keeps a sliding window per name. A name is flagged when
  inside WINDOW seconds its answers had >= MIN_IPS distinct IPs, spread over
  >= MIN_NETS distinct /24 networks, came as >= MIN_SETS different answer sets
  (the IP set rotates), and the largest TTL seen was <= MAX_TTL.
  (Largest, not smallest: answers served from the resolver cache carry a
  counted-down TTL, so the largest one is the closest to the real TTL.)

  Writes to LOG_DIR (default /var/log/fastflux):
    observations.log  one line per answer: <epoch> <src> <dst> <name> <ttl> <ip,ip,..>
    detector.log      "DETECTOR START ..." then one "ALERT <name> ..." per flagged
                      name (and "BLOCK <zone> ..." lines in auto-block mode)

Replay mode (offline, no root, writes nothing):
    detector.py --replay observations.log [--max-ttl 300] [--min-nets 2] ...
  Feeds a saved observations.log through the same logic and prints the alerts.
  Use it to see how threshold choices change the result.
"""
import argparse
import ipaddress
import os
import re
import signal
import subprocess
import sys
import time
from collections import defaultdict, deque

DEFAULTS = {"WINDOW": "300", "MIN_IPS": "6", "MIN_NETS": "4", "MAX_TTL": "120",
            "MIN_SETS": "2",
            "LAN_NET": "172.25.0.0/24", "AUTO_BLOCK": "no",
            "ALLOWLIST": "bluepill.lab", "LOG_DIR": "/var/log/fastflux"}

# tcpdump -vvv prints e.g. (TTLs only appear at -vvv)
#   172.25.0.4.53 > 172.25.0.2.40213: 5049 q: A? x.redpill.lab. 4/0/0 x.redpill.lab. [30s] A 10.1.2.3, ...
ADDR_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+)\.53 > (\d+\.\d+\.\d+\.\d+)\.\d+:")
REC_RE = re.compile(r"(\S+?)\.? \[((?:\d+[wdhms])+)\] A (\d+\.\d+\.\d+\.\d+)")
UNIT = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}


def load_conf(path):
    conf = dict(DEFAULTS)
    if path and os.path.exists(path):
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    conf[key.strip()] = value.strip()
    return conf


def net24(ip):
    return ip.rsplit(".", 1)[0]


def parent_zone(name):
    """Registered domain = last two labels (x.redpill.lab -> redpill.lab)."""
    return ".".join(name.split(".")[-2:])


class FluxDetector:
    """Pure detection logic, shared by live mode, replay mode and evaluate.py."""

    def __init__(self, window=300, min_ips=6, min_nets=4, max_ttl=120, min_sets=2):
        self.window = window
        self.min_ips = min_ips
        self.min_nets = min_nets
        self.max_ttl = max_ttl
        self.min_sets = min_sets
        self.seen = defaultdict(deque)   # name -> deque of (t, ip, ttl)
        self.sets = defaultdict(deque)   # name -> deque of (t, frozenset of answer IPs)
        self.alerted = {}                # name -> alert time

    def features(self, name):
        dq = self.seen[name]
        ips = {ip for _, ip, _ in dq}
        return {"ips": len(ips), "nets": len({net24(ip) for ip in ips}),
                "ttl": max((ttl for _, _, ttl in dq), default=0),
                "sets": len({s for _, s in self.sets[name]})}

    def observe(self, t, name, ttl, ips):
        """Add one answer. Returns the feature dict if this answer raises a new alert."""
        dq = self.seen[name]
        for ip in ips:
            dq.append((t, ip, ttl))
        self.sets[name].append((t, frozenset(ips)))
        while dq and dq[0][0] < t - self.window:
            dq.popleft()
        while self.sets[name] and self.sets[name][0][0] < t - self.window:
            self.sets[name].popleft()
        if name in self.alerted:
            return None
        f = self.features(name)
        if (f["ips"] >= self.min_ips and f["nets"] >= self.min_nets
                and f["sets"] >= self.min_sets and f["ttl"] <= self.max_ttl):
            self.alerted[name] = t
            return f
        return None


def detector_from(conf, args):
    def pick(flag, key):
        return flag if flag is not None else int(conf[key])
    return FluxDetector(window=pick(args.window, "WINDOW"),
                        min_ips=pick(args.min_ips, "MIN_IPS"),
                        min_nets=pick(args.min_nets, "MIN_NETS"),
                        max_ttl=pick(args.max_ttl, "MAX_TTL"),
                        min_sets=pick(args.min_sets, "MIN_SETS"))


def parse_tcpdump_line(line):
    """Return (src, dst, {name: (ttl, [ips])}) or None."""
    m = ADDR_RE.search(line)
    if not m:
        return None
    answers = {}
    for name, ttl_text, ip in REC_RE.findall(line):
        # tcpdump writes TTLs like [30s], [5m], [1h40s], [1d]
        ttl = sum(int(n) * UNIT[u] for n, u in re.findall(r"(\d+)([wdhms])", ttl_text))
        name = name.lower().rstrip(".")
        old_ttl, ips = answers.get(name, (0, []))
        ips.append(ip)
        answers[name] = (max(old_ttl, ttl), ips)
    return m.group(1), m.group(2), answers


def read_observations(path):
    """Yield (t, src, dst, name, ttl, ips) from an observations.log."""
    with open(path) as fh:
        for line in fh:
            parts = line.split()
            if len(parts) != 6:
                continue
            yield (float(parts[0]), parts[1], parts[2], parts[3], int(parts[4]),
                   parts[5].split(","))


def alert_line(name, f, t):
    return "ALERT %s ips=%d nets=%d sets=%d ttl=%d t=%d" % (name, f["ips"], f["nets"], f["sets"],
                                                          f["ttl"], t)


def replay(args, conf):
    det = detector_from(conf, args)
    print("REPLAY window=%d min_ips=%d min_nets=%d min_sets=%d max_ttl=%d" %
          (det.window, det.min_ips, det.min_nets, det.min_sets, det.max_ttl))
    for t, _src, _dst, name, ttl, ips in read_observations(args.replay):
        f = det.observe(t, name, ttl, ips)
        if f:
            print(alert_line(name, f, t))
    print("%d name(s) flagged" % len(det.alerted))


def block(zone, log):
    for cmd in (["unbound-control", "local_zone", zone, "always_nxdomain"],
                ["unbound-control", "flush_zone", zone],
                ["unbound-control", "flush_requestlist"]):
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    line = "BLOCK %s t=%d" % (zone, time.time())
    print(line, flush=True)
    log.write(line + "\n")
    log.flush()


def live(args, conf):
    if os.geteuid() != 0:
        sys.exit("live mode needs root: sudo detector.py")
    det = detector_from(conf, args)
    auto_block = args.auto_block or conf["AUTO_BLOCK"].lower() == "yes"
    allow = set(conf["ALLOWLIST"].split())
    lan = ipaddress.ip_network(conf["LAN_NET"], strict=False)
    os.makedirs(conf["LOG_DIR"], exist_ok=True)
    obs_log = open(os.path.join(conf["LOG_DIR"], "observations.log"), "a")
    det_log = open(os.path.join(conf["LOG_DIR"], "detector.log"), "a")

    start = ("DETECTOR START t=%d window=%d min_ips=%d min_nets=%d min_sets=%d max_ttl=%d "
             "auto_block=%s"
             % (time.time(), det.window, det.min_ips, det.min_nets, det.min_sets, det.max_ttl,
                "yes" if auto_block else "no"))
    print(start, flush=True)
    det_log.write(start + "\n")
    det_log.flush()

    cmd = ["tcpdump", "-l", "-n", "-vvv", "-i", "any",   # -vvv: needed for TTLs
           "udp and src port 53 and dst net %s" % lan]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            universal_newlines=True, bufsize=1)

    def stop(*_):
        proc.terminate()
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    blocked = set()
    for line in proc.stdout:
        parsed = parse_tcpdump_line(line)
        if not parsed:
            continue
        src, dst, answers = parsed
        now = time.time()
        for name, (ttl, ips) in answers.items():
            obs_log.write("%.3f %s %s %s %d %s\n" % (now, src, dst, name, ttl, ",".join(ips)))
            f = det.observe(now, name, ttl, ips)
            if f:
                line_out = alert_line(name, f, now)
                print(line_out, flush=True)
                det_log.write(line_out + "\n")
                det_log.flush()
                zone = parent_zone(name)
                if auto_block and zone not in allow and zone not in blocked:
                    block(zone, det_log)
                    blocked.add(zone)
        obs_log.flush()


def main():
    ap = argparse.ArgumentParser(description="Fast-flux DNS detector")
    ap.add_argument("--conf", default="/etc/fastflux/detector.conf")
    ap.add_argument("--replay", metavar="OBSERVATIONS_LOG")
    ap.add_argument("--auto-block", action="store_true")
    ap.add_argument("--window", type=int)
    ap.add_argument("--min-ips", type=int)
    ap.add_argument("--min-nets", type=int)
    ap.add_argument("--max-ttl", type=int)
    ap.add_argument("--min-sets", type=int)
    args = ap.parse_args()
    conf = load_conf(args.conf)
    if args.replay:
        replay(args, conf)
    else:
        live(args, conf)


if __name__ == "__main__":
    main()
