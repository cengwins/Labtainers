#!/usr/bin/env python3
"""
Rogue IPv6 Router Advertisement detector -- lab monitoring tool.

The detector learns the legitimate router from the first Router Advertisement
that has a non-zero Router Lifetime and whose link-local source address
matches the EUI-64 address derived from its Ethernet source address.  It then
raises an ALERT for:

  * unknown_router         -- an RA from a different link-local address
  * ll_mac_mismatch        -- an RA whose link-local source does not match its MAC
  * legit_router_withdraw  -- the known router advertises lifetime 0
  * rogue_prefix           -- a new on-link prefix from the known router address
  * rogue_dns              -- a new RDNSS address from the known router address

Alerts are appended to ~/.local/result/alerts.jsonl and printed to stdout.
Run this program with sudo (raw packet capture is required).
"""

import argparse
import ipaddress
import json
import os
import signal
import subprocess
import sys
import time

try:
    from scapy.all import (
        Ether,
        ICMPv6NDOptPrefixInfo,
        ICMPv6NDOptRDNSS,
        ICMPv6ND_RA,
        IPv6,
        sniff,
    )
except ImportError:
    sys.stderr.write("scapy is required (install python3-scapy)\n")
    sys.exit(1)

MONITOR_IPV4 = "172.25.10.20"
HOME_DIR = "/home/ubuntu"
RESULT_DIR = os.path.join(HOME_DIR, ".local", "result")
ALERT_FILE = os.path.join(RESULT_DIR, "alerts.jsonl")

legit = {"ll": None, "mac": None, "prefixes": set(), "dns": set()}
last_alert = {}
alert_count = 0


def find_interface():
    """Locate the monitor interface by its IPv4 address."""
    out = subprocess.check_output(["ip", "-4", "-o", "addr", "show"], text=True)
    for line in out.splitlines():
        if MONITOR_IPV4 + "/" in line:
            return line.split()[1].split("@")[0]
    raise SystemExit("could not find the monitor interface (expected %s)" % MONITOR_IPV4)


def eui64(mac):
    """Compute the modified EUI-64 link-local address for a MAC address."""
    b = [int(x, 16) for x in mac.split(":")]
    eui = [b[0] ^ 0x02, b[1], b[2], 0xFF, 0xFE, b[3], b[4], b[5]]
    groups = ["%02x%02x" % (eui[i], eui[i + 1]) for i in range(0, 8, 2)]
    return "fe80::" + ":".join(g.lstrip("0") or "0" for g in groups)


def norm(value):
    """Normalize an IPv6 address or prefix for comparison."""
    try:
        return str(ipaddress.IPv6Address(value.split("/")[0]))
    except ValueError:
        return value.lower()


def packet_prefixes(pkt):
    prefixes = set()
    if pkt.haslayer(ICMPv6NDOptPrefixInfo):
        opt = pkt.getlayer(ICMPv6NDOptPrefixInfo)
        prefixes.add(norm(opt.prefix))
    return prefixes


def packet_dns(pkt):
    servers = set()
    if pkt.haslayer(ICMPv6NDOptRDNSS):
        opt = pkt.getlayer(ICMPv6NDOptRDNSS)
        for addr in opt.dns or []:
            servers.add(norm(addr))
    return servers


def emit(reason, pkt, extra=None):
    """Record an alert (rate limited to one identical alert every 2 seconds)."""
    global alert_count
    src = pkt[IPv6].src
    mac = pkt[Ether].src
    now = time.time()
    key = (reason, src, mac)
    if now - last_alert.get(key, 0) < 2.0:
        return
    last_alert[key] = now
    alert_count += 1

    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "epoch": round(now, 3),
        "id": alert_count,
        "level": "ALERT",
        "reason": reason,
        "src_ll": src,
        "src_mac": mac,
    }
    if extra:
        record.update(extra)
    with open(ALERT_FILE, "a") as fh:
        fh.write(json.dumps(record) + "\n")
    print("ALERT %-24s src_ll=%s src_mac=%s" % (reason, src, mac), flush=True)


def handle(pkt):
    if not pkt.haslayer(ICMPv6ND_RA):
        return

    ra = pkt[ICMPv6ND_RA]
    src = pkt[IPv6].src
    mac = pkt[Ether].src
    expected = eui64(mac)
    prefixes = packet_prefixes(pkt)
    dns = packet_dns(pkt)

    if legit["ll"] is None:
        # Accept the first well-formed, non-zero-lifetime RA as the real router.
        if ra.routerlifetime > 0 and src == expected:
            legit["ll"] = src
            legit["mac"] = mac
            legit["prefixes"] = set(prefixes)
            legit["dns"] = set(dns)
            print("learned legitimate router ll=%s mac=%s prefixes=%s dns=%s"
                  % (src, mac, ",".join(sorted(prefixes)) or "-",
                     ",".join(sorted(dns)) or "-"), flush=True)
            return
        emit("suspicious_ra_before_learning", pkt, {"lifetime": ra.routerlifetime})
        return

    reason = None
    if src != legit["ll"]:
        reason = "unknown_router"
    elif mac != legit["mac"]:
        reason = "ll_mac_mismatch"
    elif ra.routerlifetime == 0:
        reason = "legit_router_withdraw"

    if reason:
        extra = {"lifetime": ra.routerlifetime}
        if prefixes:
            extra["prefixes"] = sorted(prefixes)
        if dns:
            extra["dns"] = sorted(dns)
        emit(reason, pkt, extra)

    # Prefix/DNS checks add evidence for redirect-style attacks.  The real
    # router in this lab advertises a prefix but no RDNSS, so "no legitimate
    # DNS" is itself a learned fact: any RDNSS at all is then suspicious.
    if prefixes and prefixes - legit["prefixes"]:
        emit("rogue_prefix", pkt, {
            "lifetime": ra.routerlifetime,
            "prefixes": sorted(prefixes - legit["prefixes"]),
            "legit_prefixes": sorted(legit["prefixes"]),
        })
    if dns and dns - legit["dns"]:
        emit("rogue_dns", pkt, {
            "lifetime": ra.routerlifetime,
            "dns": sorted(dns - legit["dns"]),
            "legit_dns": sorted(legit["dns"]),
        })


def main():
    parser = argparse.ArgumentParser(description="Detect rogue IPv6 Router Advertisements")
    parser.add_argument("--timeout", type=float, default=0,
                        help="stop after N seconds (0 = run until interrupted)")
    args = parser.parse_args()

    if os.geteuid() != 0:
        raise SystemExit("run this program with sudo (raw packet capture is required)")

    iface = find_interface()
    os.makedirs(RESULT_DIR, exist_ok=True)

    def stop(signum, frame):
        print("\n[*] detector stopped")
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    print("[*] listening for Router Advertisements on %s" % iface)
    print("[*] learning the legitimate router; wait for the 'learned' message")
    # No BPF filter here: the lab traffic is tiny and handle() ignores
    # everything that is not an RA.  This avoids depending on tcpdump/libpcap
    # being present in the image.
    sniff(iface=iface, prn=handle, store=False,
          timeout=args.timeout if args.timeout > 0 else None)


if __name__ == "__main__":
    main()
