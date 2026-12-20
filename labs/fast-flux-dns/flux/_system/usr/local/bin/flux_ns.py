#!/usr/bin/env python3
"""
flux_ns.py - the attacker's fast-flux authoritative name server.

Answers every A question under ZONE with ANSWERS random addresses taken from a
fixed pool of POOL_SIZE "infected hosts" (each in a different /24 of 10.0.0.0/8),
with a short TTL. Settings come from /etc/fastflux/flux.conf (KEY=VALUE lines),
which Labtainers parameterizes per student. Command-line flags override the file.

Usage: python3 -u flux_ns.py [--conf FILE] [--ttl N] [--pool N] [--answers N]
"""
import argparse
import random
import time

from dnslib import A, QTYPE, RCODE, RR
from dnslib.server import BaseResolver, DNSLogger, DNSServer

DEFAULTS = {"TTL": "30", "POOL_SIZE": "15", "ANSWERS": "4",
            "ZONE": "redpill.lab", "LISTEN": "0.0.0.0", "PORT": "53"}


def load_conf(path):
    conf = dict(DEFAULTS)
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    conf[key.strip()] = value.strip()
    except FileNotFoundError:
        pass
    return conf


def as_int(conf, key):
    """int value from the conf, or the default if it is not a number
    (e.g. a PARAM_ token that was not replaced)."""
    try:
        return int(conf[key])
    except ValueError:
        return int(DEFAULTS[key])


def build_pool(size):
    """size random hosts in 10.0.0.0/8, every one in a different /24."""
    nets, pool = set(), []
    while len(pool) < size:
        net = (random.randint(1, 254), random.randint(0, 255))
        if net in nets:
            continue
        nets.add(net)
        pool.append("10.%d.%d.%d" % (net[0], net[1], random.randint(1, 254)))
    return pool


class FluxResolver(BaseResolver):
    def __init__(self, zone, pool, answers, ttl):
        self.zone = zone.lower().rstrip(".")
        self.pool = pool
        self.answers = min(answers, len(pool))
        self.ttl = ttl

    def resolve(self, request, handler):
        reply = request.reply()          # aa=1, ra=1
        qname = request.q.qname
        name = str(qname).lower().rstrip(".")
        if not (name == self.zone or name.endswith("." + self.zone)):
            reply.header.rcode = RCODE.REFUSED
            return reply
        if request.q.qtype in (QTYPE.A, QTYPE.ANY):
            picks = random.sample(self.pool, self.answers)
            for ip in picks:
                reply.add_answer(RR(qname, QTYPE.A, rdata=A(ip), ttl=self.ttl))
            print("%d %s -> %s ttl=%d" % (time.time(), name, ",".join(picks), self.ttl),
                  flush=True)
        return reply                     # other types: NOERROR, empty answer


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--conf", default="/etc/fastflux/flux.conf")
    ap.add_argument("--ttl", type=int)
    ap.add_argument("--pool", type=int)
    ap.add_argument("--answers", type=int)
    args = ap.parse_args()

    conf = load_conf(args.conf)
    ttl = args.ttl if args.ttl is not None else as_int(conf, "TTL")
    pool_size = args.pool if args.pool is not None else as_int(conf, "POOL_SIZE")
    answers = args.answers if args.answers is not None else as_int(conf, "ANSWERS")

    pool = build_pool(pool_size)
    print("flux_ns start zone=%s ttl=%d pool=%d answers=%d" %
          (conf["ZONE"], ttl, pool_size, answers), flush=True)
    print("pool: " + " ".join(pool), flush=True)

    resolver = FluxResolver(conf["ZONE"], pool, answers, ttl)
    server = DNSServer(resolver, port=int(conf["PORT"]), address=conf["LISTEN"],
                       logger=DNSLogger("-request,-reply,-truncated,-error,-recv,-send,-data"))
    server.start()                       # blocks forever (UDP)


if __name__ == "__main__":
    main()
