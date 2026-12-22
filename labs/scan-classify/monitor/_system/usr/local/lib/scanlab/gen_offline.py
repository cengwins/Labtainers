#!/usr/bin/env python3
"""
gen_offline.py - builds the individualised offline capture for the scan-classify lab.

The capture (~/offline/traffic.pcap on the monitor) contains about 15 minutes
of SYN and SYN/ACK packets as the monitor would see them: several benign
sources (web users, an office NAT, a monitoring host, a backup job) and a
student-specific number of scanners of random shape, address and timing.

Parameters come from /etc/scanlab/offline.conf (NSCANNERS, OFFSEED), which is
removed after the file is generated.  The instructor can regenerate the
answer key with:  gen_offline.py --nscanners N --seed S --out x.pcap --key key.txt
"""
import argparse
import random

from scapy.all import Ether, IP, TCP, wrpcap

SERVERS = {
    "192.168.1.10": [22, 80, 443, 8443],
    "192.168.1.20": [21, 22, 139, 445, 2049] + list(range(30000, 30200)),  # FTP passive data ports
    "192.168.1.30": [3306, 5432, 6379],
}
# the offline site is a little larger than the live lab: ten more internal servers
for _i in range(11, 20):
    SERVERS["192.168.1.%d" % _i] = [22, 443]
INTERNAL_LIVE = set(SERVERS) | {"192.168.1.1"}
T0 = 1766300000.0     # capture start (fixed so the file only depends on the seed)
DURATION = 900.0


class Cap:
    def __init__(self, rnd):
        self.rnd = rnd
        self.pkts = []

    def _pkt(self, t, src, dst, sport, dport, flags):
        p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / \
            IP(src=src, dst=dst, ttl=63) / TCP(sport=sport, dport=dport, flags=flags, seq=self.rnd.getrandbits(32))
        p.time = t
        self.pkts.append(p)

    def connect(self, t, src, dst, dport, open_ports):
        """SYN, plus SYN/ACK when the port is open (RST is not mirrored-filtered here)."""
        sport = self.rnd.randint(32768, 60999)
        self._pkt(t, src, dst, sport, dport, "S")
        if dport in open_ports.get(dst, ()):
            self._pkt(t + self.rnd.uniform(0.0003, 0.003), dst, src, dport, sport, "SA")


def benign(cap, rnd, open_ports, hport):
    # external web users
    users = rnd.sample(range(2, 60), rnd.randint(4, 7))
    for u in users:
        src = "203.0.113.%d" % u
        t = rnd.uniform(0, 60)
        while t < DURATION:
            for _ in range(rnd.randint(2, 6)):
                cap.connect(T0 + t, src, "192.168.1.10", rnd.choice([80, 80, 80, 443]), open_ports)
                t += rnd.uniform(0.2, 2)
            if rnd.random() < 0.25:
                cap.connect(T0 + t, src, "192.168.1.20", 22, open_ports)
            if rnd.random() < 0.08:   # typo
                cap.connect(T0 + t, src, "192.168.1.10", rnd.choice([8080, 8000, 22, 21]), open_ports)
            t += rnd.uniform(5, 40)
    # office NAT: many successful web connections from one address
    src = "198.51.100.%d" % rnd.randint(2, 250)
    benign_srcs = {"203.0.113.%d" % u for u in users} | {src, "192.168.2.10", "192.168.1.20", "192.168.2.20"}
    t = rnd.uniform(0, 30)
    while t < DURATION:
        cap.connect(T0 + t, src, "192.168.1.10", rnd.choice([80, 443]), open_ports)
        t += rnd.uniform(0.1, 1.5)
    # monitoring host: one port on every server + a decommissioned one, every 10 s
    t = 5.0
    while t < DURATION:
        for port in (hport, 22):
            for dst in ("192.168.1.10", "192.168.1.20", "192.168.1.30", "192.168.1.50"):
                cap.connect(T0 + t, "192.168.2.10", dst, port, open_ports)
                t += 0.01
        t += 10
    # second monitoring system: https on twelve servers (one of them retired), every 15 s
    t = 7.0
    mon2 = ["192.168.1.%d" % i for i in list(range(10, 20)) + [30, 55]]
    while t < DURATION:
        for dst in mon2:
            cap.connect(T0 + t, "192.168.2.20", dst, 443, open_ports)
            t += 0.02
        t += 15
    # FTP client in passive mode: control on 21, every file on a new data port
    ftp = "203.0.113.%d" % rnd.choice([u for u in range(61, 99)])
    t = rnd.uniform(50, 300)
    for _ in range(rnd.randint(2, 4)):
        cap.connect(T0 + t, ftp, "192.168.1.20", 21, open_ports)
        for _f in range(rnd.randint(25, 60)):
            t += rnd.uniform(0.2, 0.8)
            cap.connect(T0 + t, ftp, "192.168.1.20", rnd.randint(30000, 30199), open_ports)
        t += rnd.uniform(60, 200)
    # administrator using several services on the web server, some of them stopped
    admin = "203.0.113.%d" % rnd.choice([u for u in range(61, 99) if "203.0.113.%d" % u != ftp])
    t = rnd.uniform(20, 200)
    while t < DURATION:
        for port in rnd.sample([22, 80, 443, 8443, 9090, 3000, 8080], rnd.randint(3, 6)):
            cap.connect(T0 + t, admin, "192.168.1.10", port, open_ports)
            t += rnd.uniform(1, 6)
        t += rnd.uniform(30, 120)
    # nightly backup: file server pulls from the database many times
    t = rnd.uniform(100, 400)
    for _ in range(rnd.randint(150, 300)):
        cap.connect(T0 + t, "192.168.1.20", "192.168.1.30", rnd.choice([3306, 5432]), open_ports)
        t += rnd.uniform(0.05, 0.5)
    return benign_srcs | {ftp, admin}


def scanner(cap, rnd, src, kind, start):
    rate = rnd.uniform(40, 250)
    style = rnd.choice(["fast", "fast", "small", "slow"])
    if kind == "vertical":
        dst = rnd.choice(["192.168.1.10", "192.168.1.20", "192.168.1.30"])
        lo = rnd.randint(1, 200)
        if style == "fast":
            n = rnd.randint(300, 1200)
        else:
            n = rnd.randint(20, 40)
        pairs = [(dst, p) for p in range(lo, lo + n)]
    elif kind == "horizontal":
        port = rnd.choice([22, 23, 80, 445, 3389, 5900, 8080, 6379])
        first = rnd.randint(20, 120)
        n = rnd.randint(30, 120) if style == "fast" else rnd.randint(12, 20)
        pairs = [("192.168.1.%d" % i, port) for i in range(first, first + n)]
        rate = rnd.uniform(20, 100)
    else:  # mixed
        style = "fast"
        hosts = ["192.168.1.%d" % i for i in range(1, rnd.randint(12, 35))]
        ports = rnd.sample(range(1, 1025), rnd.randint(25, 60))
        pairs = [(h, p) for h in hosts for p in ports]
    if style == "slow":
        rate = 1.0 / rnd.uniform(3, 8)
    if rnd.random() < 0.5:
        rnd.shuffle(pairs)
    t = start
    for dst, port in pairs:
        cap.connect(T0 + t, src, dst, port, cap.open_ports)
        t += 1.0 / rate
    return kind, len(pairs), t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--conf", help="offline.conf with NSCANNERS= and OFFSEED=")
    ap.add_argument("--nscanners", type=int)
    ap.add_argument("--seed", type=int)
    ap.add_argument("--hport", type=int, default=8500)
    ap.add_argument("--out", required=True)
    ap.add_argument("--key", help="optional answer key file")
    a = ap.parse_args()
    n, seed = a.nscanners, a.seed
    if a.conf:
        kv = dict(l.strip().split("=", 1) for l in open(a.conf) if "=" in l and not l.startswith("#"))
        n, seed = int(kv["NSCANNERS"]), int(kv["OFFSEED"])
    rnd = random.Random(seed)
    open_ports = {k: set(v) for k, v in SERVERS.items()}
    for k in open_ports:
        open_ports[k].add(a.hport)
    cap = Cap(rnd)
    cap.open_ports = open_ports
    benign_srcs = set(benign(cap, rnd, open_ports, a.hport))
    used = set(benign_srcs)
    key = []
    kinds = ["vertical", "horizontal", "mixed"]
    for i in range(n):
        while True:
            src = rnd.choice(["203.0.113.%d" % rnd.randint(100, 250),
                              "198.51.100.%d" % rnd.randint(2, 250),
                              "192.0.2.%d" % rnd.randint(2, 250)])
            if src not in used:
                break
        used.add(src)
        kind = kinds[i % 3] if i < 3 else rnd.choice(kinds)
        start = rnd.uniform(30, DURATION - 120)
        kind, probes, end = scanner(cap, rnd, src, kind, start)
        key.append("%s %s probes=%d rel=+%.0fs start=%.3f end=%.3f" % (src, kind, probes, start, T0 + start, T0 + end))

    cap.pkts.sort(key=lambda p: p.time)
    wrpcap(a.out, cap.pkts)
    if a.key:
        with open(a.key, "w") as f:
            f.write("scanners=%d\n" % n + "\n".join(key) + "\n")
            f.write("benign " + " ".join(sorted(benign_srcs)) + "\n")
    print("wrote %d packets to %s" % (len(cap.pkts), a.out))


if __name__ == "__main__":
    main()
