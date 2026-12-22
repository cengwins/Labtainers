#!/usr/bin/env python3
"""Record an incident report for the C2 channel you identified.

Usage:  python3 submit_incident.py <infected_ip> <c2_server_ip> <c2_port>

The analyst's conclusion (which internal host is beaconing, to which
external endpoint) is what the firewall rule and the incident response are
based on. This tool checks the values are well formed and on the expected
lab networks, then prints the report. You may submit again if you change
your mind; the most recent correct submission counts.
"""
import ipaddress
import sys

INTERNAL = ipaddress.ip_network("10.77.10.0/24")
EXTERNAL = ipaddress.ip_network("10.77.20.0/24")


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    try:
        src = ipaddress.ip_address(sys.argv[1])
        dst = ipaddress.ip_address(sys.argv[2])
        port = int(sys.argv[3])
    except ValueError as exc:
        sys.exit(f"invalid value: {exc}")
    if src not in INTERNAL:
        sys.exit(f"{src} is not on the internal network {INTERNAL}")
    if dst not in EXTERNAL:
        sys.exit(f"{dst} is not on the external network {EXTERNAL}")
    if not 1 <= port <= 65535:
        sys.exit("port must be 1-65535")
    print("INCIDENT REPORT: suspected C2 beaconing")
    print(f"  compromised host : {src}")
    print(f"  C2 endpoint      : {dst}:{port}")
    # Machine-readable lines (host part of each address, port) for grading.
    print(f"SRC_HOST {str(src).split('.')[-1]}")
    print(f"DST_HOST {str(dst).split('.')[-1]}")
    print(f"DST_PORT {port}")


if __name__ == "__main__":
    main()
