#!/usr/bin/env python3
"""
Developer regression test for the gateway tools. Not part of the built lab
and not used by grading.

    python3 tests/selftest.py

Needs only Python 3 (no scapy, no running lab).
"""

import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GATEWAY = os.path.join(HERE, "..", "gateway")
sys.path.insert(0, GATEWAY)

import detector
import fingerprint

EXPECTED_JA4 = "t13d171100_ab0a1bf427ad_8e6e362c5eac"

failures = []


def check(name, condition):
    print("[%s] %s" % ("OK" if condition else "FAIL", name))
    if not condition:
        failures.append(name)


class Replay:
    def __init__(self, path):
        self.read = path
        self.interface = None
        self.internal_prefix = None


class FakeHandshake:
    def __init__(self, ts, dst="198.51.100.30", sni="cdn-update.lab", ja3="aaa", ja4="t13d_x_y"):
        self.ts = ts
        self.src = "172.25.1.10"
        self.dst = dst
        self.dport = 443
        self.sni = sni
        self.ja3 = ja3
        self.ja4 = ja4


def run(det, times, **kwargs):
    alerts = 0
    for t in times:
        if det.check(FakeHandshake(t, **kwargs)):
            alerts += 1
    return alerts


def regular(n, interval, jitter=0.0, seed=1):
    rng = random.Random(seed)
    t = 0.0
    out = []
    for _ in range(n):
        out.append(t)
        t += interval + rng.uniform(-jitter, jitter) * interval
    return out


def bursty(n, mean, seed=2):
    rng = random.Random(seed)
    t = 0.0
    out = []
    for _ in range(n):
        out.append(t)
        t += max(1.0, rng.expovariate(1.0 / mean))
    return out


def test_fingerprint():
    pcap = os.path.join(GATEWAY, "test.pcap")
    hellos = list(fingerprint.handshakes_from_packets(fingerprint.packet_source(Replay(pcap))))
    check("test.pcap contains exactly one ClientHello", len(hellos) == 1)
    if hellos:
        check("JA4 of test.pcap matches results.config", hellos[0].ja4 == EXPECTED_JA4)
        check("SNI parsed", hellos[0].sni == "test-capture.lab")
        check("post-quantum key share detected", bool(hellos[0].pq))


def test_blocklist():
    det = detector.Detector("ja3", {"aaa"}, set(), 0.3, 5, 10)
    check("ja3 mode flags blocklisted JA3", run(det, [0.0], ja3="aaa") == 1)
    det = detector.Detector("ja3", {"aaa"}, set(), 0.3, 5, 10)
    check("ja3 mode misses a shuffled JA3", run(det, [0.0], ja3="bbb") == 0)
    det = detector.Detector("ja4", {"t13d_x_y"}, set(), 0.3, 5, 10)
    check("ja4 mode flags blocklisted JA4 whatever the JA3", run(det, [0.0], ja3="bbb") == 1)


def test_timing():
    det = detector.Detector("timing", set(), set(), 0.3, 5, 10)
    alerts = run(det, regular(20, 3.0))
    check("fixed-interval beacon flagged from the 5th handshake (16 alerts)", alerts == 16)

    det = detector.Detector("timing", set(), set(), 0.3, 5, 10)
    check("jitter 0.25 still flagged at CV<0.3", run(det, regular(20, 3.0, 0.25)) > 0)

    det = detector.Detector("timing", set(), set(), 0.3, 5, 10)
    check("jitter 1.0 escapes CV<0.3", run(det, regular(20, 3.0, 1.0)) == 0)

    det = detector.Detector("timing", set(), set(), 0.3, 5, 10)
    check("bursty human-like traffic not flagged", run(det, bursty(30, 7.5), sni="www.example.lab") == 0)

    det = detector.Detector("timing", set(), {"198.51.100.20"}, 0.3, 5, 10)
    check("trusted destination exempt from timing",
          run(det, regular(20, 6.0), dst="198.51.100.20", sni="updates.example.lab") == 0)

    det = detector.Detector("ja4", set(), set(), 0.3, 5, 10)
    check("timing ignored in ja4-only mode", run(det, regular(20, 3.0)) == 0)


def main():
    test_fingerprint()
    test_blocklist()
    test_timing()
    print()
    if failures:
        print("%d check(s) failed" % len(failures))
        sys.exit(1)
    print("all checks passed")


if __name__ == "__main__":
    main()
