#!/usr/bin/env python3
"""
churn_gen.py -- deterministic benign-churn DHCP log generator (experiment only).

Writes a dnsmasq-format transaction log for the BENIGN-CHURN experiment, so the
SHIPPED detector (server/detector.py --once) can be scored on it exactly as it
would score a live capture.  There is NO attacker: every client here is
legitimate.  The log mixes

  * a stable benign fleet of B clients (MAC 02:bb:bb:00:00:XX) that renew their
    leases on a human-paced cycle, exactly like client/traffic_gen.py, and
  * CHURN: K brand-new legitimate clients introduced within each detector window
    (MAC 02:cc:cc:XX:XX:XX, a fresh address every time), each of which leases and
    then RELEASES after a short hold so active leases -- and pool utilisation --
    stay low.

The point of the release is to isolate the diversity/rate features from pool
saturation: with churn clients releasing, pool_util stays well under its 0.8
threshold, so any false positive comes from unique_chaddr / new_chaddr / rate /
entropy, not from the pool filling up.

Everything is deterministic given --seed and the fixed MAC/IP sequences, so the
experiment's numbers regenerate exactly.  Churn clients use the 02:cc prefix --
never 02:aa -- so the scorer (analyze.py, attack prefix 02:aa) labels every
window benign and the measured alerts are false positives.

    python3 churn_gen.py --benign-count 10 --pool-size 50 \
            --churn-per-window 6 --duration 70 --out churn_6.log

Log line formats match dnsmasq file logging, e.g.:
    Jun 01 12:00:03 dnsmasq-dhcp[216]: 305419896 DHCPDISCOVER(eth0) 02:cc:cc:00:00:07
    Jun 01 12:00:03 dnsmasq-dhcp[216]: 305419896 DHCPREQUEST(eth0) 192.168.1.112 02:cc:cc:00:00:07
    Jun 01 12:00:03 dnsmasq-dhcp[216]: 305419896 DHCPACK(eth0) 192.168.1.112 02:cc:cc:00:00:07
    Jun 01 12:00:07 dnsmasq-dhcp[216]: 305419896 DHCPRELEASE(eth0) 192.168.1.112 02:cc:cc:00:00:07
"""
import argparse
import random
import time

PID = 216                                  # fixed dnsmasq pid tag for reproducibility
BENIGN_MAC = "02:bb:bb:00:00:%02x"         # stable fleet, mirrors traffic_gen.py
CHURN_MAC = "02:cc:cc:%02x:%02x:%02x"      # brand-new legitimate clients
# A fixed wall-clock start, so timestamps (and therefore every parsed window)
# are identical on every run and every machine.  dnsmasq logs 1 s resolution.
START = time.mktime((2024, 6, 1, 12, 0, 0, 0, 0, -1))


def ts(offset):
    """dnsmasq-style 'Mon DD HH:MM:SS' timestamp at START + offset seconds."""
    return time.strftime("%b %d %H:%M:%S", time.localtime(START + int(offset)))


class Log:
    """Collects (time_offset, serial, line-body) events and emits them in time
    order with dnsmasq-style prefixes."""
    def __init__(self):
        self.events = []
        self._serial = 0x12345678

    def serial(self):
        self._serial = (self._serial + 1) & 0xffffffff
        return self._serial

    def dora(self, t, mac, ip, serial):
        self.events.append((t, 0, "DHCPDISCOVER(eth0) %s" % mac, serial))
        self.events.append((t, 1, "DHCPREQUEST(eth0) %s %s" % (ip, mac), serial))
        self.events.append((t, 2, "DHCPACK(eth0) %s %s" % (ip, mac), serial))

    def release(self, t, mac, ip, serial):
        self.events.append((t, 3, "DHCPRELEASE(eth0) %s %s" % (ip, mac), serial))

    def write(self, path):
        # Stable order: by time, then by the per-event sub-order, then serial.
        self.events.sort(key=lambda e: (e[0], e[1], e[3]))
        with open(path, "w") as fh:
            for t, _sub, body, serial in self.events:
                fh.write("%s dnsmasq-dhcp[%d]: %d %s \n" % (ts(t), PID, serial, body))


def generate(benign_count, pool_size, churn, duration, hold, window, seed):
    rng = random.Random(seed)
    log = Log()

    # --- benign fleet: B clients renewing like traffic_gen.py -----------------
    # Each round walks the clients with a 1-3 s gap between them, then waits
    # RENEW seconds before the next round -- so the fleet spreads across windows
    # rather than concentrating, keeping req_rate/unique below the thresholds.
    renew = 15.0
    bip = {i: "192.168.1.%d" % (19 + i) for i in range(1, benign_count + 1)}  # .20..
    t = 0.0
    while t < duration:
        for i in range(1, benign_count + 1):
            if t >= duration:
                break
            log.dora(t, BENIGN_MAC % i, bip[i], log.serial())   # benign holds (no release)
            t += rng.uniform(1.0, 3.0)
        t += renew

    # --- churn: K brand-new clients per WINDOW, spread across each window ------
    # A recycled IP pool (distinct from the benign .20.. block) plus a short hold
    # and explicit RELEASE keep the number of simultaneously-held churn leases
    # small, so pool_util stays well below 0.8 at every K in the sweep.
    churn_ips = ["192.168.1.%d" % n for n in range(100, 100 + max(pool_size, 64))]
    free = list(churn_ips)
    pending = []            # (release_time, ip), kept sorted by time
    n = 0
    if churn > 0:
        step = window / float(churn)                 # spacing within a 10 s window
        w = 0
        while w * window < duration:
            for j in range(churn):
                ct = w * window + j * step
                if ct >= duration:
                    break
                # free any churn leases whose hold elapsed by now (recycle IPs)
                while pending and pending[0][0] <= ct:
                    _, ip = pending.pop(0)
                    free.append(ip)
                n += 1
                mac = CHURN_MAC % ((n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff)
                ip = free.pop(0) if free else churn_ips[n % len(churn_ips)]
                serial = log.serial()
                log.dora(ct, mac, ip, serial)
                rel = ct + hold
                log.release(rel, mac, ip, serial)
                pending.append((rel, ip))
                pending.sort()
            w += 1

    return log, n


def main():
    p = argparse.ArgumentParser(description="Deterministic benign-churn DHCP log generator")
    p.add_argument("--benign-count", type=int, default=10, help="stable benign fleet size B")
    p.add_argument("--pool-size", type=int, default=50, help="DHCP pool size (for IP sizing)")
    p.add_argument("--churn-per-window", type=int, default=0,
                   help="K brand-new legitimate clients introduced per detector window")
    p.add_argument("--duration", type=float, default=70.0, help="log duration in seconds")
    p.add_argument("--hold", type=float, default=4.0,
                   help="seconds a churn client holds its lease before RELEASE (default 4)")
    p.add_argument("--window", type=float, default=10.0, help="detector window seconds (default 10)")
    p.add_argument("--seed", type=int, default=1337, help="RNG seed for benign gaps")
    p.add_argument("--out", required=True, help="output log path")
    args = p.parse_args()

    log, n_churn = generate(args.benign_count, args.pool_size, args.churn_per_window,
                            args.duration, args.hold, args.window, args.seed)
    log.write(args.out)
    print("wrote %s: benign=%d, churn/window=%d, churn clients=%d, duration=%.0fs"
          % (args.out, args.benign_count, args.churn_per_window, n_churn, args.duration))


if __name__ == "__main__":
    main()
