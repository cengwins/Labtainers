#!/usr/bin/env python3
"""Extract TCP connection-start (SYN) events from the network tap's live
capture into a flow CSV that the detector can analyze.

The monitor container has no control over the gateway or the infected host;
it only reads the pcap files the tap delivers to /taps on the isolated
TAP_LAN, consistent with its role as a passive observer. The tap names each
file after the tapped network (e.g. /taps/internal.pcap) and starts a new
numbered file (internal.1.pcap, ...) if the capture is restarted, so by
default every /taps/*.pcap file is read and the results merged.
"""
import argparse
import datetime
import csv
import glob
import re
import subprocess
import sys

LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+) IP "
    r"(?P<src>[\d.]+)\.(?P<sport>\d+) > (?P<dst>[\d.]+)\.(?P<dport>\d+): Flags \[S\]"
)


def main():
    parser = argparse.ArgumentParser(description="Extract TCP SYN flow events from the tap capture")
    parser.add_argument("--pcap", nargs="+", default=None,
                        help="pcap file(s) to read (default: all /taps/*.pcap)")
    parser.add_argument("--port", type=int, default=0, help="destination port of interest (0 = all ports)")
    parser.add_argument("--last", type=float, default=0,
                        help="keep only connections from the last N minutes (0 = whole capture)")
    parser.add_argument("--out", default="flows.csv")
    args = parser.parse_args()

    pcaps = args.pcap or sorted(glob.glob("/taps/*.pcap"))
    if not pcaps:
        sys.exit("no capture found in /taps -- is the tap container running?")

    bpf = "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"
    if args.port:
        bpf = f"tcp dst port {args.port} and {bpf}"

    rows = []
    for pcap in pcaps:
        cmd = ["tcpdump", "-tttt", "-n", "-r", pcap, bpf]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        except FileNotFoundError:
            sys.exit("tcpdump not found; this must be run on the monitor container")
        for line in result.stdout.splitlines():
            m = LINE_RE.match(line)
            if m:
                rows.append((m.group("ts"), m.group("src"), m.group("sport"), m.group("dst"), m.group("dport")))
        # "reading from file ..." is normal; anything else is worth showing
        for err in result.stderr.splitlines():
            if not err.startswith("reading from file"):
                print(f"{pcap}: {err}", file=sys.stderr)
    rows.sort()
    # A SYN that gets no answer (e.g. dropped by a firewall) is retransmitted
    # from the same source port about 1, 3, 7 s later. Count each connection
    # attempt once: keep only the first SYN per (src, sport, dst, dport).
    seen, unique = set(), []
    for r in rows:
        if r[1:] not in seen:
            seen.add(r[1:])
            unique.append(r)
    rows = unique
    if args.last:
        cutoff = (datetime.datetime.now() - datetime.timedelta(minutes=args.last)).strftime("%Y-%m-%d %H:%M:%S")
        rows = [r for r in rows if r[0] >= cutoff]

    with open(args.out, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "src_ip", "src_port", "dst_ip", "dst_port"])
        writer.writerows(rows)

    print(f"wrote {len(rows)} flow events from {', '.join(pcaps)} to {args.out}")


if __name__ == "__main__":
    main()
