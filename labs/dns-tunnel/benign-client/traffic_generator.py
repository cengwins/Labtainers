#!/usr/bin/env python3
"""
traffic_generator.py - benign DNS workload for the dns-tunnel lab (step 7).

Runs on the benign-client container. It imitates ordinary users and devices:
  * popular names are asked much more often than rare ones (Zipf-like),
  * queries arrive in a bursty human pattern (idle gaps + "page load" bursts),
  * a share of the queries are hard negatives (random GUID / hex labels,
    DNSBL lookups, TXT records) that look a little like tunneling,
  * every query is sent to the lab resolver and the answer code is logged.

Every query is written to /var/log/dns-tunnel/benign.log, one line each:

    <UTC time> <client ip> <qname> <qtype> <rcode> <rtt ms>

The log is the "ground truth" for the evaluation: all names in it are benign,
so any detector alert on them is a false positive. rcode is also where step 8
gets NXDOMAIN information, because the BIND query log does not record answers.

Only the Python standard library and dnslib are used. Nothing here is a
tunnel: it asks for names that auth-ns serves or that do not exist.

Usage:
    traffic_generator.py [--names names.txt] [--resolver IP] [--seed N]
                         [--rate Q_PER_S] [--duration SEC] [--log FILE]
                         [--dry-run]
"""
import argparse
import random
import socket
import sys
import time
import uuid
from datetime import datetime, timezone

try:
    from dnslib import DNSRecord, RCODE
except ImportError:          # --dry-run works without dnslib
    DNSRecord = RCODE = None

ZIPF_S = 1.1            # popularity exponent for static names
TEMPLATE_SHARE = 0.15   # fraction of queries that use a hard-negative template
BURST_PROB = 0.25       # chance that an event is a page-load burst
TIMEOUT = 2.0           # seconds to wait for an answer


def load_names(path):
    static, templates = [], []
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            kind, qtype, name = line.split()
            (static if kind == "static" else templates).append((name, qtype))
    if not static:
        sys.exit("names.txt has no static names")
    return static, templates


def fill(template, rng):
    """Replace the placeholders with fresh random values."""
    out = template
    if "{guid}" in out:
        out = out.replace("{guid}", str(uuid.UUID(int=rng.getrandbits(128), version=4)))
    if "{hex32}" in out:
        out = out.replace("{hex32}", "%032x" % rng.getrandbits(128))
    if "{hex40}" in out:
        out = out.replace("{hex40}", "%040x" % rng.getrandbits(160))
    if "{ip}" in out:
        # reversed dotted quad, as in a DNSBL lookup; a few are listed in the zone
        out = out.replace("{ip}", ".".join(str(rng.randint(1, 254)) for _ in range(4)))
    return out


class Workload:
    def __init__(self, static, templates, rng):
        self.static, self.templates, self.rng = static, templates, rng
        self.weights = [1.0 / (k ** ZIPF_S) for k in range(1, len(static) + 1)]

    def next_query(self):
        if self.templates and self.rng.random() < TEMPLATE_SHARE:
            name, qtype = self.rng.choice(self.templates)
            return fill(name, self.rng), qtype
        name, qtype = self.rng.choices(self.static, weights=self.weights)[0]
        return name, qtype

    def next_gap(self, rate):
        """Seconds to wait before the next query: exponential gaps (Poisson
        arrivals), but a burst is a run of queries 20-150 ms apart."""
        if self.rng.random() < BURST_PROB:
            return self.rng.uniform(0.02, 0.15)
        return self.rng.expovariate(rate)


def resolver_from_resolv_conf():
    with open("/etc/resolv.conf") as f:
        for line in f:
            if line.startswith("nameserver"):
                return line.split()[1]
    return "192.168.50.2"


def local_ip(resolver):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((resolver, 53))
        return s.getsockname()[0]
    except OSError:
        return "0.0.0.0"
    finally:
        s.close()


def ask(sock, resolver, qname, qtype):
    """Send one query, return (rcode text, rtt ms)."""
    q = DNSRecord.question(qname, qtype)
    t0 = time.monotonic()
    sock.sendto(q.pack(), (resolver, 53))
    try:
        while True:
            data, _ = sock.recvfrom(4096)
            r = DNSRecord.parse(data)
            if r.header.id == q.header.id:
                return RCODE.get(r.header.rcode), (time.monotonic() - t0) * 1000
    except socket.timeout:
        return "TIMEOUT", (time.monotonic() - t0) * 1000


def main():
    ap = argparse.ArgumentParser(description="benign DNS workload generator")
    ap.add_argument("--names", default="names.txt")
    ap.add_argument("--resolver", default=None, help="default: from /etc/resolv.conf")
    ap.add_argument("--seed", type=int, default=None, help="RNG seed (logged at start)")
    ap.add_argument("--rate", type=float, default=0.5, help="mean idle-gap rate, queries/s")
    ap.add_argument("--duration", type=float, default=0, help="seconds to run, 0 = forever")
    ap.add_argument("--log", default="/var/log/dns-tunnel/benign.log")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the queries that would be sent, send nothing")
    a = ap.parse_args()

    seed = a.seed if a.seed is not None else int(time.time())
    rng = random.Random(seed)
    static, templates = load_names(a.names)
    wl = Workload(static, templates, rng)

    if a.dry_run:
        for _ in range(a.duration and int(a.duration) or 40):
            n, t = wl.next_query()
            print("%.3f %s %s" % (wl.next_gap(a.rate), t, n))
        return

    if DNSRecord is None:
        sys.exit("dnslib is missing (pip3 install dnslib)")
    resolver = a.resolver or resolver_from_resolv_conf()
    me = local_ip(resolver)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT)
    log = open(a.log, "a", buffering=1)  # line buffered: the log is always current
    log.write("# start %s seed=%d rate=%.2f resolver=%s\n" % (
        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        seed, a.rate, resolver))

    end = time.time() + a.duration if a.duration else None
    while end is None or time.time() < end:
        qname, qtype = wl.next_query()
        rcode, rtt = ask(sock, resolver, qname, qtype)
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        log.write("%s %s %s %s %s %.1f\n" % (stamp, me, qname, qtype, rcode, rtt))
        time.sleep(wl.next_gap(a.rate))


if __name__ == "__main__":
    main()
