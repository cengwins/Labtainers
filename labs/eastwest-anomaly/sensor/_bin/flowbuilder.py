#!/usr/bin/env python3
"""Turn the tap's packet captures into east-west connection records.

The hidden tap mirrors every internal LAN to this sensor as per-LAN pcap files
under /taps.  This module reconstructs TCP connection *attempts* (SYN packets,
i.e. metadata only -- who, to whom, which port, when) and labels each by the
east-west zone it crosses.  It is used both as a library (by detector.py and
analyze.py) and as a small stand-alone viewer of the observed flows.
"""
import glob
import os
import re
import subprocess
import sys
from collections import namedtuple

TAP_DIR = "/taps"

Flow = namedtuple("Flow", ["ts", "src", "dst", "dport", "zone"])

# Subnet -> side of the network.  user = office LAN, server = data-centre tiers.
_SIDE = {"10.1.1.": "user", "10.2.1.": "server",
         "10.2.2.": "server", "10.2.3.": "server"}

_SYN_LINE = re.compile(
    r"^(?P<ts>\d+\.\d+)\s+IP\s+(?P<src>\d+\.\d+\.\d+\.\d+)\.(?P<sport>\d+)\s+>\s+"
    r"(?P<dst>\d+\.\d+\.\d+\.\d+)\.(?P<dport>\d+):")


def _side(ip):
    for prefix, side in _SIDE.items():
        if ip.startswith(prefix):
            return side
    return "other"


def zone_of(src, dst):
    """Classify a connection as user-to-user, server-to-server or user-to-server."""
    a, b = _side(src), _side(dst)
    if a == "user" and b == "user":
        return "user-to-user"
    if a == "server" and b == "server":
        return "server-to-server"
    if "user" in (a, b) and "server" in (a, b):
        return "user-to-server"
    return "other"


def _read_syns(pcap):
    """Yield (ts, src, dst, dport) for every SYN-only packet in one capture."""
    cmd = ["tcpdump", "-nn", "-tt", "-r", pcap,
           "tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0"]
    try:
        out = subprocess.run(cmd, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True).stdout
    except FileNotFoundError:
        sys.exit("tcpdump not found")
    for line in out.splitlines():
        m = _SYN_LINE.match(line)
        if m:
            yield float(m["ts"]), m["src"], m["dst"], int(m["dport"])


def build_flows(tap_dir=TAP_DIR):
    """Return all observed connection attempts as Flow records, sorted by time."""
    flows = []
    for pcap in sorted(glob.glob(os.path.join(tap_dir, "*.pcap"))):
        for ts, src, dst, dport in _read_syns(pcap):
            flows.append(Flow(ts, src, dst, dport, zone_of(src, dst)))
    flows.sort(key=lambda f: f.ts)
    return flows


def main():
    flows = build_flows()
    print("observed %d east-west connection attempts" % len(flows))
    for f in flows:
        print("  %10.2f  %-15s -> %-15s :%-5d  %s" %
              (f.ts, f.src, f.dst, f.dport, f.zone))
    return 0


if __name__ == "__main__":
    sys.exit(main())
