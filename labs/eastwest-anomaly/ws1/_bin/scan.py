#!/usr/bin/env python3
"""TCP connect scanner used from a compromised host to discover reachable
services on neighbouring machines.

    scan.py [--rate fast|slow] <host> [host...]

In fast mode the hosts are probed back to back.  In slow mode a delay is
inserted between probes, which spreads the scan out in time -- useful for
seeing how the detector behaves against a low-and-slow sweep.
"""
import argparse
import socket
import time

PORTS = [22, 80, 443, 3306, 5432, 8080]
SLOW_DELAY = 3.0          # seconds between probes in slow mode


def scan(host, delay):
    print("scanning %s" % host)
    for port in PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        try:
            sock.connect((host, port))
            print("  %5d open" % port)
        except (socket.timeout, ConnectionRefusedError, OSError):
            pass
        finally:
            sock.close()
        if delay:
            time.sleep(delay)


def main():
    ap = argparse.ArgumentParser(description="simple TCP connect scanner")
    ap.add_argument("--rate", choices=["fast", "slow"], default="fast")
    ap.add_argument("hosts", nargs="+")
    args = ap.parse_args()
    delay = SLOW_DELAY if args.rate == "slow" else 0.0
    for host in args.hosts:
        scan(host, delay)


if __name__ == "__main__":
    main()
