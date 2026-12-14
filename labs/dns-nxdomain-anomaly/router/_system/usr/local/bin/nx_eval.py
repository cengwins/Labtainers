#!/usr/bin/env python3
"""Offline evaluation of the NXDOMAIN detectors.

Replays the DNS log through nx_detector.py (both modes) and reports, for
each run, whether the infected client was found, how long it took, how many
DGA lookups it made before the alert, and which benign clients were flagged.

Runs are cut out of the log by the marker lookups that dga_experiment.sh
sends from client3 (nxlab-exp-<run>-start.lab / -end.lab). Without markers
the whole log is one run ("all"), e.g. a normal lab run.

Usage:
  nx_eval.py                                  # resolver log, both detectors
  nx_eval.py --infected 172.30.10.103
  nx_eval.py --detector-args "--nx-threshold 10"   # sensitivity sweep
  nx_eval.py --csv ~/logs/eval.csv            # also write a CSV for the report
"""
import argparse
import csv
import os
import re
import shlex
import subprocess
import sys
import tempfile

DEFAULT_LOG = "/home/ubuntu/logs/dns_log.csv"
DETECTOR = "/usr/local/bin/nx_detector.py"
NXDOMAIN = 3
DGA_NAME = re.compile(r"^[a-z]{7,}\.lab$")
MARKER = re.compile(r"^nxlab-exp-([a-z0-9]+)-(start|end)\.lab$")
ALERT = re.compile(r"^ALERT ts=([0-9.]+) client=([0-9.]+) ")


def read_log(path):
    rows = []
    with open(path, encoding="utf-8") as log_file:
        for parts in csv.reader(log_file):
            if len(parts) != 5 or parts[0] == "ts":
                continue
            try:
                rows.append((float(parts[0]), parts[1], parts[2].lower().rstrip("."),
                             parts[3], int(parts[4])))
            except ValueError:
                continue
    rows.sort()
    return rows


def find_runs(rows):
    # (name, start, end, marker_client) from marker lookups; whole log if none.
    starts = {}
    runs = []
    for ts, client, name, qtype, code in rows:
        match = MARKER.match(name)
        if not match:
            continue
        run, edge = match.groups()
        if edge == "start":
            starts[run] = (ts, client)
        elif run in starts:
            start_ts, marker_client = starts.pop(run)
            runs.append((run, start_ts, ts, marker_client))
    if not runs and rows:
        runs.append(("all", rows[0][0], rows[-1][0], None))
    return runs


def run_detector(detector, rows, mode, extra):
    # Write the run's rows to a temporary log and replay it.
    folder = tempfile.mkdtemp(prefix="nx_eval_")
    log_path = os.path.join(folder, "dns_log.csv")
    alerts_path = os.path.join(folder, "alerts.log")
    with open(log_path, "w", encoding="utf-8") as out:
        out.write("ts,client,qname,qtype,rcode\n")
        for ts, client, name, qtype, code in rows:
            out.write("{:.3f},{},{},{},{}\n".format(ts, client, name, qtype, code))
    command = [sys.executable, detector, log_path, "--mode", mode,
               "--alerts-file", alerts_path] + extra
    subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    alerts = {}
    if os.path.exists(alerts_path):
        with open(alerts_path, encoding="utf-8") as alert_file:
            for line in alert_file:
                match = ALERT.match(line)
                if match and match.group(2) not in alerts:
                    alerts[match.group(2)] = float(match.group(1))
    for path in (log_path, alerts_path):
        if os.path.exists(path):
            os.remove(path)
    os.rmdir(folder)
    return alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", nargs="?", default=DEFAULT_LOG)
    parser.add_argument("--infected", default=None,
                        help="infected client IP (auto-detected from experiment markers if omitted)")
    parser.add_argument("--modes", default="threshold,behavior")
    parser.add_argument("--detector-args", default="",
                        help='extra nx_detector.py options, e.g. "--window 120"')
    parser.add_argument("--csv", help="also write the results to this CSV file")
    parser.add_argument("--detector", default=DETECTOR, help=argparse.SUPPRESS)
    args = parser.parse_args()

    if not os.path.exists(args.log):
        parser.error("log file not found: " + args.log)
    rows = read_log(args.log)
    runs = find_runs(rows)
    if not runs:
        parser.error("the log has no DNS responses yet")
    extra = shlex.split(args.detector_args)

    header = ["run", "detector", "dga_per_min", "detected", "delay_s",
              "lookups_before_alert", "false_alarms"]
    results = []
    for run, start, end, marker_client in runs:
        infected = args.infected or marker_client or "172.30.10.103"
        part = [r for r in rows if start <= r[0] <= end and not MARKER.match(r[2])]
        infected_nx = [r[0] for r in part
                       if r[1] == infected and r[4] == NXDOMAIN and DGA_NAME.match(r[2])]
        if not infected_nx:
            infected_nx = [r[0] for r in part if r[1] == infected and r[4] == NXDOMAIN]
        minutes = max((end - start) / 60.0, 1e-9)
        rate = len(infected_nx) / minutes
        for mode in args.modes.split(","):
            alerts = run_detector(args.detector, part, mode.strip(), extra)
            others = sorted(ip for ip in alerts if ip != infected)
            if infected in alerts and infected_nx:
                alert_ts = alerts[infected]
                delay = "{:.1f}".format(alert_ts - infected_nx[0])
                before = str(sum(1 for ts in infected_nx if ts <= alert_ts))
                found = "yes"
            else:
                delay, before, found = "-", "-", "no"
            results.append([run, mode.strip(), "{:.1f}".format(rate), found, delay,
                            before, " ".join(others) or "none"])

    widths = [max(len(str(x)) for x in col) for col in zip(header, *results)]
    for line in [header] + results:
        print("  ".join(str(x).ljust(w) for x, w in zip(line, widths)))
    if extra:
        print("detector options:", args.detector_args)
    print("delay = alert time - first NXDOMAIN of the infected client in the run")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as out:
            writer = csv.writer(out)
            writer.writerow(header + ["detector_args"])
            for line in results:
                writer.writerow(line + [args.detector_args])
        print("written:", args.csv)


if __name__ == "__main__":
    main()
