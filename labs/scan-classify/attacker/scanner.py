#!/usr/bin/env python3
"""
scanner.py - a small TCP connect() port scanner for the scan-classify lab.

It deliberately supports the scan "shapes" that the lab is about:

  vertical    one target host, many ports
  horizontal  one port, many hosts
  mixed       many ports on many hosts

and the evasion knobs the defender has to think about:

  --rate N     probes per second (default 200)
  --delay S    fixed delay between probes in seconds (slow scan, overrides --rate)
  --shuffle    randomise the probe order

Every probe is appended to ~/scan_log.csv and every run to ~/scan_runs.csv.
These files are the ground truth used by the evaluation script, so do not
delete them while experimenting.

Examples:
  ./scanner.py vertical   --target 192.168.1.10 --ports 1-1024
  ./scanner.py horizontal --hosts 192.168.1.1-100 --port 22
  ./scanner.py mixed      --hosts 192.168.1.1-40 --ports 20-120
  ./scanner.py vertical   --target 192.168.1.20 --ports 1-60 --delay 5
"""
import argparse
import csv
import errno
import ipaddress
import os
import random
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HOME = os.path.expanduser("~")
PROBE_LOG = os.path.join(HOME, "scan_log.csv")
RUN_LOG = os.path.join(HOME, "scan_runs.csv")

_lock = threading.Lock()


def parse_ports(spec):
    """'22,80,1000-1010' -> [22, 80, 1000, ..., 1010]"""
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.extend(range(int(lo), int(hi) + 1))
        else:
            ports.append(int(part))
    for p in ports:
        if not 1 <= p <= 65535:
            raise ValueError("bad port %d" % p)
    return sorted(set(ports))


def parse_hosts(spec):
    """'192.168.1.1-100', '192.168.1.0/27', '192.168.1.10,192.168.1.20'"""
    hosts = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            hosts.extend(str(h) for h in ipaddress.ip_network(part, strict=False).hosts())
        elif "-" in part:
            base, hi = part.rsplit("-", 1)
            prefix, lo = base.rsplit(".", 1)
            hosts.extend("%s.%d" % (prefix, i) for i in range(int(lo), int(hi) + 1))
        else:
            hosts.append(str(ipaddress.ip_address(part)))
    return hosts


def local_ip():
    """Source address used to reach the internal network."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.168.1.10", 9))
        return s.getsockname()[0]
    except OSError:
        return "0.0.0.0"
    finally:
        s.close()


def probe(dst, port, timeout):
    """One TCP connect() probe. Returns open / closed / filtered."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        rc = s.connect_ex((dst, port))
    except socket.timeout:
        rc = errno.ETIMEDOUT
    except OSError as e:
        rc = e.errno
    finally:
        s.close()
    if rc == 0:
        return "open"
    if rc == errno.ECONNREFUSED:
        return "closed"
    return "filtered"


def write_rows(path, header, rows):
    new = not os.path.exists(path)
    with _lock, open(path, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(header)
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser(description="TCP connect port scanner (scan-classify lab)")
    ap.add_argument("mode", choices=["vertical", "horizontal", "mixed"])
    ap.add_argument("--target", help="target host (vertical)")
    ap.add_argument("--hosts", help="host list/range (horizontal, mixed)")
    ap.add_argument("--port", type=int, help="single port (horizontal)")
    ap.add_argument("--ports", help="port list/range (vertical, mixed)")
    ap.add_argument("--rate", type=float, default=200.0, help="probes per second (default 200)")
    ap.add_argument("--delay", type=float, default=None, help="seconds between probes (slow scan)")
    ap.add_argument("--shuffle", action="store_true", help="randomise probe order")
    ap.add_argument("--timeout", type=float, default=1.0, help="connect timeout in seconds")
    ap.add_argument("--threads", type=int, default=64)
    ap.add_argument("--label", default=None, help="free-text label stored in scan_runs.csv")
    args = ap.parse_args()

    if args.mode == "vertical":
        if not args.target:
            ap.error("vertical needs --target")
        hosts = [args.target]
        ports = parse_ports(args.ports or "1-1024")
    elif args.mode == "horizontal":
        if not args.hosts or not args.port:
            ap.error("horizontal needs --hosts and --port")
        hosts = parse_hosts(args.hosts)
        ports = [args.port]
    else:
        if not args.hosts:
            ap.error("mixed needs --hosts")
        hosts = parse_hosts(args.hosts)
        ports = parse_ports(args.ports or "1-100")

    pairs = [(h, p) for h in hosts for p in ports]
    if args.shuffle:
        random.shuffle(pairs)

    interval = args.delay if args.delay is not None else 1.0 / max(args.rate, 0.01)
    src = local_ip()
    run_id = "%s-%d" % (time.strftime("%Y%m%d%H%M%S"), os.getpid())
    label = args.label or args.mode
    start = time.time()
    print("SCAN_START run=%s mode=%s src=%s hosts=%d ports=%d probes=%d interval=%.3fs shuffle=%s"
          % (run_id, args.mode, src, len(hosts), len(ports), len(pairs), interval, args.shuffle),
          flush=True)

    results = []

    def job(h, p):
        t = time.time()
        r = probe(h, p, args.timeout)
        results.append((h, p, r))
        write_rows(PROBE_LOG, ["run_id", "ts", "mode", "src", "dst", "port", "result"],
                   [[run_id, "%.6f" % t, args.mode, src, h, p, r]])

    try:
        with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
            next_t = time.time()
            for h, p in pairs:
                now = time.time()
                if next_t > now:
                    time.sleep(next_t - now)
                pool.submit(job, h, p)
                next_t += interval
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)

    end = time.time()
    opened = sorted((h, p) for h, p, r in results if r == "open")
    counts = {k: sum(1 for _, _, r in results if r == k) for k in ("open", "closed", "filtered")}
    write_rows(RUN_LOG, ["run_id", "mode", "label", "src", "start", "end", "hosts", "ports", "probes",
                         "interval", "shuffle", "first_host", "first_port"],
               [[run_id, args.mode, label, src, "%.6f" % start, "%.6f" % end, len(hosts), len(ports),
                 len(results), "%.4f" % interval, int(args.shuffle), hosts[0], ports[0]]])

    for h, p in opened:
        print("OPEN %s:%d" % (h, p))
    print("SCAN_DONE run=%s mode=%s src=%s probes=%d open=%d closed=%d filtered=%d duration=%.1fs"
          % (run_id, args.mode, src, len(results), counts["open"], counts["closed"],
             counts["filtered"], end - start), flush=True)


if __name__ == "__main__":
    main()
