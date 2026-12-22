#!/usr/bin/env python3
"""
traffic_gen.py -- benign DHCP clients for the dhcp-starvation lab.

Simulates N well-behaved virtual clients (default 10).  Each obtains a lease
from the lab DHCP server with a normal DISCOVER/OFFER/REQUEST/ACK exchange,
at a staggered, human pace.

Benign traffic also includes modest, realistic new-client CHURN: besides the
fixed renewing fleet, brand-new legitimate clients occasionally join (a fresh
02:bb MAC beyond the base fleet), hold a lease briefly, then leave (DHCPRELEASE).
The churn rate is deliberately low -- on average at most ~1 new client per 10 s
detector window -- so per-window diversity stays well below the detector's
thresholds and the benign workload still raises no alert (it is on by default;
--no-churn disables it).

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
import heapq
import os
import random
import sys
import time

from scapy.all import BOOTP, DHCP, IP, UDP, Ether, conf, mac2str, sendp, srp1

IFACE = "eth0"
BENIGN_MAC_FMT = "02:bb:bb:00:00:%02x"   # fixed fleet, index 1..254
# Churn clients (legitimate devices that join and later leave) live in a
# DISTINCT part of the benign 02:bb space, beyond the fixed fleet and the
# --probe client (index BENIGN_COUNT+1), so their MACs never collide.  They are
# still benign-labelled (02:bb), so the scorer counts them as benign traffic.
CHURN_MAC_FMT = "02:bb:bb:01:%02x:%02x"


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


def lab_param(key, fallback):
    """Read one integer parameter fixlocal.sh wrote into `lab_defaults`."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab_defaults")
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if line.startswith(key + "=") and not line.startswith("#"):
                    return int(line.split("=", 1)[1].strip())
    except (OSError, ValueError):
        pass
    return fallback


DEFAULT_CLIENTS = default_clients()
# Seed the churn schedule from the per-instance parameters so the benign churn
# is reproducible per student (same instance -> same join/leave pattern).
CHURN_SEED = 1000 * DEFAULT_CLIENTS + lab_param("POOL_SIZE", 50)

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


def churn_join(mac, timeout, retries=1):
    """Full DORA for a brand-new legitimate (churn) client.  Kept separate from
    dora() so the fixed-fleet path is untouched; returns (ip, server_id) so the
    client can later RELEASE the lease, or None if the server did not complete
    the handshake (e.g. the pool is momentarily full).  Uses a short timeout and
    a retry to absorb the scapy send/sniff race, so a missed reply does not stall
    the benign loop for the full reply timeout."""
    chaddr = mac2str(mac)
    base = (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") /
            IP(src="0.0.0.0", dst="255.255.255.255") /
            UDP(sport=68, dport=67))
    for _ in range(retries + 1):
        xid = random.getrandbits(32)
        discover = base / BOOTP(chaddr=chaddr, xid=xid, flags=0x8000) / DHCP(
            options=[("message-type", "discover"), "end"])
        offer = srp1(discover, iface=IFACE, timeout=timeout, verbose=0)
        if offer is None or DHCP not in offer or get_opt(offer, "message-type") != DHCP_OFFER:
            continue
        offered_ip = offer[BOOTP].yiaddr
        server_id = get_opt(offer, "server_id")
        request = base / BOOTP(chaddr=chaddr, xid=xid, flags=0x8000) / DHCP(
            options=[("message-type", "request"),
                     ("requested_addr", offered_ip),
                     ("server_id", server_id),
                     "end"])
        reply = srp1(request, iface=IFACE, timeout=timeout, verbose=0)
        if reply is not None and DHCP in reply and get_opt(reply, "message-type") == DHCP_ACK:
            return reply[BOOTP].yiaddr, server_id
    return None


def send_release(mac, ip, server_id):
    """Send a DHCPRELEASE so a departing churn client frees its lease, exactly
    as a real client that leaves the network would -- unicast to the server
    (dst = server_id) with ciaddr set to the leased address.  This keeps active
    churn leases low so they never approach the pool size."""
    chaddr = mac2str(mac)
    pkt = (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") /
           IP(src=ip, dst=server_id) /
           UDP(sport=68, dport=67) /
           BOOTP(chaddr=chaddr, ciaddr=ip, xid=random.getrandbits(32)) /
           DHCP(options=[("message-type", "release"), ("server_id", server_id), "end"]))
    sendp(pkt, iface=IFACE, verbose=0)


class Churn:
    """Low-rate, reproducible new-client churn layered on the benign fleet.

    On a seeded exponential schedule it introduces a brand-new legitimate client
    (fresh 02:bb MAC) that completes DORA, holds its lease for a short time, then
    RELEASES it -- so benign traffic includes devices joining and leaving, not
    just a fixed fleet.  The mean interval is kept >= one detector window so that,
    on average, at most ~1 new client appears per window; per-window unique_chaddr
    and req_rate therefore stay well below MIN_UNIQUE (B+3) and MIN_RATE (B+5),
    and the detector's score never approaches 3/5 on benign traffic."""

    def __init__(self, mean, hold, timeout, seed):
        self.mean = mean
        self.hold = hold
        self.timeout = timeout
        self.rng = random.Random(seed)
        self.n = 0
        self.active = []        # min-heap of (release_time, mac, ip, server_id)
        self.next_join = time.time() + self.rng.expovariate(1.0 / mean)

    def _next_mac(self):
        self.n += 1
        return CHURN_MAC_FMT % ((self.n >> 8) & 0xff, self.n & 0xff)

    def service(self, duration):
        """Sleep ~`duration` seconds while releasing any churn leases whose hold
        has elapsed and, when the seeded schedule is due, introducing one new
        client.  Shared schedule state persists across calls, so the average
        churn rate holds across the whole session regardless of how it is sliced
        (gaps between fleet clients, and the idle period between renewals)."""
        end = time.time() + duration
        while True:
            now = time.time()
            while self.active and self.active[0][0] <= now:
                _, mac, ip, sid = heapq.heappop(self.active)
                send_release(mac, ip, sid)
                log("%s: released %s (churn client left)" % (mac, ip))
            if now >= self.next_join and now < end:
                mac = self._next_mac()
                res = churn_join(mac, self.timeout)
                if res is not None:
                    ip, sid = res
                    heapq.heappush(self.active, (now + self.hold, mac, ip, sid))
                    log("%s: leased %s (new client joined)" % (mac, ip))
                self.next_join = time.time() + self.rng.expovariate(1.0 / self.mean)
            remaining = end - time.time()
            if remaining <= 0:
                break
            nxt = end
            if self.active:
                nxt = min(nxt, self.active[0][0])
            nxt = min(nxt, self.next_join)
            time.sleep(max(0.05, min(remaining, nxt - time.time())))

    def drain(self):
        """Release any still-held churn leases (on a single-shot run's exit)."""
        for _, mac, ip, sid in sorted(self.active):
            send_release(mac, ip, sid)
        self.active = []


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
    # New-client churn is part of the DEFAULT benign behaviour (on unless
    # --no-churn).  The mean interval stays >= one detector window so benign
    # diversity stays well under the thresholds; see the Churn docstring.
    parser.add_argument("--no-churn", dest="churn", action="store_false",
                        help="disable the background new-client churn")
    parser.add_argument("--churn-mean", type=float, default=12.0,
                        help="mean seconds between new-client joins (default 12; "
                             ">= one 10 s window keeps benign diversity low)")
    parser.add_argument("--churn-hold", type=float, default=5.0,
                        help="seconds a churn client holds its lease before it "
                             "leaves/RELEASEs (default 5)")
    parser.set_defaults(churn=True)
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

    # Background new-client churn, seeded from the instance parameters so it is
    # reproducible per student.  Churn uses a short reply timeout (with a retry)
    # so a missed reply never stalls the benign loop.  No-op when disabled.
    churn = Churn(args.churn_mean, args.churn_hold, min(args.timeout, 2.0), CHURN_SEED) \
        if args.churn else None

    def idle(seconds):
        if churn is not None:
            churn.service(seconds)
        else:
            time.sleep(seconds)

    while True:
        leased = 0
        for mac in macs:
            result = dora(mac, args.timeout)
            if result is not None:
                ip, lease = result
                leased += 1
                log("%s: leased %s (%ss)" % (mac, ip, lease))
            idle(random.uniform(*args.gap))
        log("round done: %d/%d clients leased" % (leased, len(macs)))
        if args.renew <= 0:
            if churn is not None:
                churn.drain()
            return 0 if leased == len(macs) else 1
        idle(args.renew)


if __name__ == "__main__":
    sys.exit(main())
