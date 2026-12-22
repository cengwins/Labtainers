#!/usr/bin/env python3
"""
C2 beacon detector for TLS traffic seen at the gateway.

Two independent signals:
  fingerprint  the handshake's JA3 or JA4 appears in a blocklist
  timing       the same client application (source, destination, SNI, JA4)
               connects at near-constant intervals (low coefficient of
               variation of the gaps between handshakes)

On an alert the detector can install an iptables rule on the gateway that
drops the offending source/destination pair while other flows keep working.
"""

import argparse
import statistics
import subprocess
import sys

import fingerprint

MODES = ("ja3", "ja4", "timing", "combined")


def load_list(path):
    values = set()
    if not path:
        return values
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                values.add(line)
    return values


class Detector:
    def __init__(self, mode, blocklist, trusted_dst, cv_threshold, min_handshakes, window):
        self.mode = mode
        self.blocklist = blocklist
        self.trusted_dst = trusted_dst
        self.cv_threshold = cv_threshold
        self.min_handshakes = min_handshakes
        self.window = window
        self.history = {}

    def fingerprint_reason(self, hs):
        if self.mode in ("ja3", "combined") and hs.ja3 in self.blocklist:
            return "fingerprint match=ja3"
        if self.mode in ("ja4", "combined") and hs.ja4 in self.blocklist:
            return "fingerprint match=ja4"
        return None

    def timing_reason(self, hs):
        key = (hs.src, hs.dst, hs.sni, hs.ja4)
        times = self.history.setdefault(key, [])
        times.append(hs.ts)
        if len(times) > self.window:
            del times[0]
        if self.mode not in ("timing", "combined"):
            return None
        if hs.dst in self.trusted_dst or len(times) < self.min_handshakes:
            return None
        gaps = []
        for i in range(1, len(times)):
            gaps.append(times[i] - times[i - 1])
        mean = statistics.mean(gaps)
        if mean <= 0:
            return None
        cv = statistics.pstdev(gaps) / mean
        if cv < self.cv_threshold:
            return "timing n=%d mean=%.2fs cv=%.3f" % (len(times), mean, cv)
        return None

    def check(self, hs):
        reasons = []
        timing = self.timing_reason(hs)
        found = self.fingerprint_reason(hs)
        if found:
            reasons.append(found)
        if timing:
            reasons.append(timing)
        return reasons


class Blocker:
    """Drops one source/destination pair at the gateway.

    iptables is tried first. If it cannot be used (for example when the lab's
    x86 containers run under qemu emulation on an ARM host, where neither the
    iptables socket options nor netlink are translated), the destination is
    blocked with a reject route instead, which net-tools installs with a
    plain ioctl that qemu does translate.
    """

    def __init__(self, enabled):
        self.enabled = enabled
        self.blocked = set()

    def run(self, cmd):
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return result.returncode == 0, result.stdout.decode().strip()

    def has_reject(self, table, dst):
        for line in table.splitlines():
            fields = line.split()
            if len(fields) >= 4 and fields[0] == dst and "!" in fields[3]:
                return True
        return False

    def block(self, hs):
        pair = (hs.src, hs.dst, hs.dport)
        if not self.enabled or pair in self.blocked:
            return
        ok, output = self.run(["iptables", "-I", "FORWARD", "-s", hs.src, "-d", hs.dst,
                               "-p", "tcp", "--dport", str(hs.dport), "-j", "DROP"])
        method = "iptables"
        if not ok:
            method = "reject route"
            exists, table = self.run(["route", "-n"])
            if exists and self.has_reject(table, hs.dst):
                ok, output = True, ""
            else:
                ok, output = self.run(["route", "add", "-host", hs.dst, "reject"])
        if ok:
            self.blocked.add(pair)
            fingerprint.emit("detector.log", "BLOCKED %s -> %s:%d via %s" % (pair + (method,)))
        else:
            fingerprint.emit("detector.log", "BLOCK FAILED %s -> %s:%d (%s)" % (pair + (output,)))


def main():
    parser = argparse.ArgumentParser(description="Detect TLS C2 beacons from ClientHello fingerprints and timing")
    fingerprint.add_source_arguments(parser)
    parser.add_argument("-m", "--mode", choices=MODES, default="combined")
    parser.add_argument("-b", "--blocklist", help="file with known-bad JA3/JA4 values, one per line")
    parser.add_argument("-t", "--trusted", help="file with destination IPs exempt from the timing check")
    parser.add_argument("--cv", type=float, default=0.10, help="timing alert if gap CV is below this (default 0.10)")
    parser.add_argument("--min", type=int, default=5, help="handshakes needed before timing is judged (default 5)")
    parser.add_argument("--window", type=int, default=10, help="handshakes kept per client application (default 10)")
    parser.add_argument("--block", action="store_true", help="install an iptables DROP rule on alert")
    parser.add_argument("-q", "--quiet", action="store_true", help="print alerts only")
    args = parser.parse_args()

    detector = Detector(args.mode, load_list(args.blocklist), load_list(args.trusted),
                        args.cv, args.min, args.window)
    blocker = Blocker(args.block)
    fingerprint.emit("detector.log", "mode=%s blocklist=%d trusted=%d cv<%.2f min=%d block=%s" % (
        args.mode, len(detector.blocklist), len(detector.trusted_dst), args.cv, args.min,
        "on" if args.block else "off"))
    try:
        for hs in fingerprint.handshakes_from_packets(fingerprint.packet_source(args)):
            reasons = detector.check(hs)
            if not args.quiet:
                fingerprint.emit("detector.log", "HANDSHAKE " + hs.line())
            for reason in reasons:
                fingerprint.emit("detector.log", "ALERT src=%s dst=%s sni=%s ja4=%s reason=%s" % (
                    hs.src, hs.dst, hs.sni, hs.ja4, reason))
            if reasons:
                blocker.block(hs)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        sys.exit("live capture needs root: run with sudo")


if __name__ == "__main__":
    main()
