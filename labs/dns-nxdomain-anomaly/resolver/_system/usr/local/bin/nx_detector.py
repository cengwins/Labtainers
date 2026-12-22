#!/usr/bin/env python3
"""Count NXDOMAIN responses in a sliding window for each client.

DNS responses -> dns_monitor.py -> dns_log.csv -> nx_detector.py
    -> count NXDOMAINs and different failed names per client
    -> threshold, behavior or CUSUM check -> terminal + alerts.log
    -> with --respond -> mitigate.sh -> quarantine (RPZ on the resolver, iptables on the router)

Usage:
  nx_detector.py --mode threshold
  nx_detector.py --mode behavior
  nx_detector.py --mode cusum --cusum-k 4 --cusum-h 8
  nx_detector.py --window 60 --nx-threshold 20
  nx_detector.py --follow
  nx_detector.py --stats
  nx_detector.py --mode behavior --follow --respond
"""
import argparse
import csv
import math
import os
import subprocess
import time

DEFAULT_LOG = "/home/ubuntu/logs/dns_log.csv"
DEFAULT_ALERTS = "/home/ubuntu/logs/alerts.log"
NXDOMAIN = 3


def parse_row(line):
    # Skip the header and empty lines.
    if not line.strip() or line.startswith("ts,"):
        return None
    try:
        parts = next(csv.reader([line], strict=True))
        if len(parts) != 5:
            return None
        ts = float(parts[0])
        ip = parts[1]
        name = parts[2].lower().rstrip(".")
        code = int(parts[4])
    except (ValueError, csv.Error):
        return None

    if not math.isfinite(ts) or not (0 <= code <= 15):
        return None
    return ts, ip, name, parts[3].upper(), code


def is_suffix_retry(recent_failures, ts, ip, name, qtype, code):
    """Match each .corp.lab search-list retry to one failed lookup within 2 s.

    Handles both orders: multi-label names fail bare first then with .corp.lab
    (e.g. shpo.lab -> shpo.lab.corp.lab), whereas single-label probes fail with
    .corp.lab first then bare (e.g. abcdefgh.corp.lab -> abcdefgh).
    """
    if code != NXDOMAIN:
        return False

    key = (ip, qtype)
    pending = recent_failures.get(key, [])
    pending = [(t, n) for t, n in pending if 0 <= ts - t <= 2]
    recent_failures[key] = pending

    for index, (_, original_name) in enumerate(pending):
        if name == original_name + ".corp.lab" or original_name == name + ".corp.lab":
            pending.pop(index)
            return True

    pending.append((ts, name))
    return False


def update_window(rows, ts, name, code, seconds):
    # Remove old records.
    rows.append((ts, name, code))
    while rows and rows[0][0] < ts - seconds:
        rows.pop(0)

    # Count NXDOMAIN responses.
    nx_count = 0

    names = []
    for old_ts, old_name, old_code in rows:
        if old_code == NXDOMAIN:
            nx_count += 1
            if old_name not in names:
                names.append(old_name)
    total = len(rows)
    distinct = len(names)
    ratio = 0.0
    diversity = 0.0
    if total > 0:
        ratio = nx_count / total
    if nx_count > 0:
        diversity = distinct / nx_count
    return total, nx_count, distinct, ratio, diversity


class Cusum:
    """CUSUM of newly failed names per client, for slow, steady increases.

    Each failed name a client has not failed before adds 1; the sum leaks
    k per minute (the rate of new failures still considered normal) and never
    goes below 0. An alert is raised when it reaches h. A misconfigured
    application repeats one name, so it adds nothing after its first failure;
    a DGA adds 1 per lookup, so the sum grows whenever its rate exceeds k.
    """

    def __init__(self, k_per_minute, h):
        self.k = k_per_minute / 60.0
        self.h = h
        self.state = {}

    def update(self, ip, ts, name, code):
        s, last_ts, seen = self.state.get(ip, (0.0, ts, set()))
        s = max(0.0, s - self.k * max(0.0, ts - last_ts))
        if code == NXDOMAIN and name not in seen:
            seen.add(name)
            s += 1.0
        self.state[ip] = (s, ts, seen)
        return s


def is_alert(total, nx_count, ratio, diversity, args):
    if args.mode == "threshold":
        return nx_count >= args.nx_threshold
    return (total >= args.min_queries and ratio >= args.ratio
            and diversity >= args.diversity)


def respond(ip):
    # sudo -n fails instead of waiting for a password during live detection.
    try:
        result = subprocess.run(["sudo", "-n", "/usr/local/bin/mitigate.sh", "quarantine", ip],
                                check=False)
    except OSError as error:
        print("Could not run quarantine:", error, flush=True)
        return False
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                    formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", nargs="?", default=DEFAULT_LOG)
    parser.add_argument("--mode", choices=["threshold", "behavior", "cusum"], default="threshold")
    parser.add_argument("--window", type=float, default=60.0, help="window length in seconds")
    parser.add_argument("--nx-threshold", type=int, default=20)
    parser.add_argument("--min-queries", type=int, default=15)
    parser.add_argument("--ratio", type=float, default=0.5)
    parser.add_argument("--diversity", type=float, default=0.8)
    parser.add_argument("--cusum-k", type=float, default=4.0,
                        help="cusum: new failed names per minute still considered normal")
    parser.add_argument("--cusum-h", type=float, default=8.0,
                        help="cusum: alert when the sum reaches this value")
    parser.add_argument("--follow", action="store_true", help="keep reading new log entries")
    parser.add_argument("--respond", action="store_true", help="quarantine each client on its first alert (run sudo -v first)")
    parser.add_argument("--alerts-file", default=DEFAULT_ALERTS)
    parser.add_argument("--append", action="store_true", help="keep alerts from earlier runs")
    parser.add_argument("--stats", action="store_true", help="show peak counts without writing alerts")
    parser.add_argument("--ignore", default="172.30.20.10,172.30.20.20",
                        help="comma-separated server IPs to exclude")
    args = parser.parse_args()

    if not math.isfinite(args.window) or args.window <= 0 or args.nx_threshold < 1:
        parser.error("window and NXDOMAIN threshold must be positive")

    if args.min_queries < 1 or not (0 <= args.ratio <= 1) or not (0 <= args.diversity <= 1):
        parser.error("min-queries must be positive; ratio and diversity must be between 0 and 1")

    if args.cusum_k < 0 or args.cusum_h <= 0:
        parser.error("cusum-k must be >= 0 and cusum-h positive")

    if args.stats and args.follow:
        parser.error("use --stats on a saved log without --follow")
    if args.stats and args.respond:
        parser.error("--stats does not apply quarantine; remove --respond")

    if not args.stats and os.path.realpath(args.log) == os.path.realpath(args.alerts_file):
        parser.error("the DNS log and alerts file must be different files")

    if not os.path.exists(args.log):
        if not args.follow:
            parser.error("log file not found: " + args.log)
        print("Waiting for " + args.log, flush=True)
        while not os.path.exists(args.log):
            time.sleep(0.5)

    skip_ips = []
    for ip in args.ignore.split(","):
        skip_ips.append(ip.strip())

    client_rows = {}
    cusum = Cusum(args.cusum_k, args.cusum_h)
    max_cusum = {}
    recent_failures = {}
    max_counts = {}
    alert_counts = {}
    alert_file = None
    try:
        if not args.stats:
            folder = os.path.dirname(args.alerts_file)

            if folder:
                os.makedirs(folder, exist_ok=True)

            mode = "w"
            if args.append:
                mode = "a"
            alert_file = open(args.alerts_file, mode, encoding="utf-8", buffering=1)

        with open(args.log, encoding="utf-8") as log_file:
            while True:
                pos = log_file.tell()
                line = log_file.readline()

                # In live mode, wait for a complete line.
                if not line or (args.follow and not line.endswith("\n")):
                    if not args.follow:
                        break
                    log_file.seek(pos)
                    time.sleep(0.5)
                    continue

                row = parse_row(line)
                if row is None:
                    continue
                ts, ip, name, qtype, code = row
                if ip in skip_ips:
                    continue

                if is_suffix_retry(recent_failures, ts, ip, name, qtype, code):
                    continue

                if ip not in client_rows:
                    client_rows[ip] = []
                total, nx_count, distinct, ratio, diversity = update_window(
                    client_rows[ip], ts, name, code, args.window)

                if ip not in max_counts or nx_count > max_counts[ip][1]:
                    max_counts[ip] = (total, nx_count, distinct, ratio, diversity)
                cusum_value = cusum.update(ip, ts, name, code)
                max_cusum[ip] = max(max_cusum.get(ip, 0.0), cusum_value)

                # Write one alert per client.
                if args.stats or ip in alert_counts:
                    continue
                if args.mode == "cusum":
                    if cusum_value < args.cusum_h:
                        continue
                elif not is_alert(total, nx_count, ratio, diversity, args):
                    continue
                text = ("ALERT ts={:.3f} client={} mode={} total={} nx={}").format(
                    ts, ip, args.mode, total, nx_count)
                text += " distinct={} ratio={:.2f} diversity={:.2f}".format(
                    distinct, ratio, diversity)
                if args.mode == "cusum":
                    text += " cusum={:.1f}".format(cusum_value)
                print(text, flush=True)
                alert_file.write(text + "\n")
                alert_counts[ip] = (total, nx_count, distinct, ratio, diversity)
                if args.respond:
                    if respond(ip):
                        text = "RESPONSE ts={:.3f} client={} action=rpz-quarantine".format(time.time(), ip)
                    else:
                        text = "RESPONSE_FAILED ts={:.3f} client={} action=rpz-quarantine".format(time.time(), ip)
                    print(text, flush=True)
                    alert_file.write(text + "\n")
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        if alert_file is not None:
            alert_file.close()

    print("\nClient counts:")
    for ip in sorted(max_counts):

        total, nx_count, distinct, ratio, diversity = alert_counts.get(ip, max_counts[ip])
        result = "no alert"

        if args.stats:
            result = "-"
        elif ip in alert_counts:
            result = "ALERT"

        print(ip, "total:", total, "NXDOMAIN:", nx_count,
              "distinct:", distinct, "ratio:", round(ratio, 2),
              "diversity:", round(diversity, 2), "cusum peak:", round(max_cusum.get(ip, 0.0), 1),
              "result:", result)

    print("Counts use the first alert window if available, otherwise the window with the most NXDOMAINs.")


if __name__ == "__main__":
    main()
