#!/usr/bin/env python3
"""
traffic_gen.py -- benign DHCP clients for the dhcp-starvation lab.

Simulates N well-behaved virtual clients (default 10).  Each obtains a lease
from the lab DHCP server with a normal DISCOVER/OFFER/REQUEST/ACK exchange,
at a staggered, human pace.

Run as root (raw sockets):

    sudo python3 traffic_gen.py               # 10 clients, one lease each
    sudo python3 traffic_gen.py -n 5          # fewer clients
    sudo python3 traffic_gen.py --renew 600   # repeat every 10 minutes

MACs are stable and deterministic, derived from the client index:
02:bb:bb:00:00:01 ... 02:bb:bb:00:00:0a for 10 clients.  Repeated runs renew
the same leases, so the benign baseline is reproducible.  The Ethernet
source equals the DHCP client MAC, as with a real host.

The 02:bb prefix (attack traffic uses 02:aa) is a GROUND-TRUTH LABEL for
scoring the detector (TP/FP/TN/FN) when reading logs and pcaps.  It is not a
detection feature: the detector must decide from behaviour alone.  For the
same reason the packets carry no hostname or other identifying label.
"""
import argparse
import os
import random
import sys
import time

from scapy.all import BOOTP, DHCP, IP, UDP, Ether, conf, mac2str, srp1

IFACE = "eth0"
BENIGN_MAC_FMT = "02:bb:bb:00:00:%02x"   # index 1..254


def default_clients():
    """Benign client count from the per-student parameters (fixlocal.sh ->
    lab_defaults).  Falls back to 10 outside the parameterized lab."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab_defaults")
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("BENIGN_COUNT=") and not line.startswith("#"):
                    return int(line.split("=", 1)[1].strip())
    except (OSError, ValueError):
        pass
    return 10


DEFAULT_CLIENTS = default_clients()

DHCP_OFFER = 2
DHCP_ACK = 5
DHCP_NAK = 6


def log(msg):
    print("%s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg), flush=True)


def get_opt(pkt, name):
    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple) and opt[0] == name:
            return opt[1]
    return None


def dora(mac, timeout):
    """One DHCP exchange for a virtual client.  Returns (ip, lease_secs) or None."""
    chaddr = mac2str(mac)
    xid = random.getrandbits(32)
    # Broadcast flag: the leased address is not configured on eth0, so the
    # server must broadcast its replies for them to reach this container.
    base = (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") /
            IP(src="0.0.0.0", dst="255.255.255.255") /
            UDP(sport=68, dport=67))

    discover = base / BOOTP(chaddr=chaddr, xid=xid, flags=0x8000) / DHCP(
        options=[("message-type", "discover"), "end"])
    offer = srp1(discover, iface=IFACE, timeout=timeout, verbose=0)
    if offer is None or DHCP not in offer or get_opt(offer, "message-type") != DHCP_OFFER:
        log("%s: no OFFER" % mac)
        return None

    offered_ip = offer[BOOTP].yiaddr
    server_id = get_opt(offer, "server_id")
    request = base / BOOTP(chaddr=chaddr, xid=xid, flags=0x8000) / DHCP(
        options=[("message-type", "request"),
                 ("requested_addr", offered_ip),
                 ("server_id", server_id),
                 "end"])
    reply = srp1(request, iface=IFACE, timeout=timeout, verbose=0)
    if reply is None or DHCP not in reply:
        log("%s: no ACK for %s" % (mac, offered_ip))
        return None
    mtype = get_opt(reply, "message-type")
    if mtype == DHCP_NAK:
        log("%s: NAK for %s" % (mac, offered_ip))
        return None
    if mtype != DHCP_ACK:
        log("%s: unexpected reply type %s" % (mac, mtype))
        return None
    return reply[BOOTP].yiaddr, get_opt(reply, "lease_time")


def main():
    parser = argparse.ArgumentParser(description="Benign DHCP virtual clients")
    parser.add_argument("-n", "--clients", type=int, default=DEFAULT_CLIENTS,
                        help="number of virtual clients (default %d)" % DEFAULT_CLIENTS)
    parser.add_argument("--gap", type=float, nargs=2, default=(1.0, 3.0),
                        metavar=("MIN", "MAX"),
                        help="random pause between clients, seconds (default 1 3)")
    parser.add_argument("--renew", type=float, default=0,
                        help="repeat all clients every RENEW seconds (default: run once)")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="seconds to wait for each server reply (default 5)")
    parser.add_argument("--probe", action="store_true",
                        help="one-shot: a single BRAND-NEW legitimate client "
                             "(index DEFAULT_CLIENTS+1) tries once to obtain a "
                             "lease, then exit.  Use it after the pool is drained "
                             "to show a legitimate client is denied service.")
    args = parser.parse_args()

    conf.checkIPaddr = False   # replies come from the server IP, sent to broadcast

    if args.probe:
        # A new client whose MAC was never leased before, so the server must
        # allocate a fresh address -- which fails once the pool is exhausted.
        idx = DEFAULT_CLIENTS + 1
        mac = BENIGN_MAC_FMT % idx
        result = dora(mac, args.timeout)
        if result is not None:
            ip, lease = result
            log("probe %s: leased %s (%ss) -- a new client CAN still join" % (mac, ip, lease))
            return 0
        log("probe %s: DENIED (no address available) -- new client shut out" % mac)
        return 2

    if not 1 <= args.clients <= 254:
        parser.error("--clients must be between 1 and 254")

    macs = [BENIGN_MAC_FMT % i for i in range(1, args.clients + 1)]

    while True:
        leased = 0
        for mac in macs:
            result = dora(mac, args.timeout)
            if result is not None:
                ip, lease = result
                leased += 1
                log("%s: leased %s (%ss)" % (mac, ip, lease))
            time.sleep(random.uniform(*args.gap))
        log("round done: %d/%d clients leased" % (leased, len(macs)))
        if args.renew <= 0:
            return 0 if leased == len(macs) else 1
        time.sleep(args.renew)


if __name__ == "__main__":
    sys.exit(main())
