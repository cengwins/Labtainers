#!/usr/bin/env python3
"""Offline evaluation of the NXDOMAIN detectors.

Replays the DNS log through nx_detector.py (both modes) and reports, for
each run, whether the infected client was found, how long it took, how many
DGA lookups it made before the alert, and which benign clients were flagged.

Runs are cut out of the log by the marker lookups that dga_experiment.sh
sends from the infected client (nxlab-exp-<run>-start.lab / -end.lab). Without markers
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
REPEAT = re.compile(r"x[0-9]+$")


def base_name(run):
    # r30x2 -> r30 (dga_experiment.sh --repeat)
    return REPEAT.sub("", run)


SERVERS = {"172.30.20.10", "172.30.20.20"}


def is_benign_run(run):
    # benign-only period: the malware was off, every alert is a false alarm
    return base_name(run) == "benign"


def ratio(num, den):
    return "{:.2f}".format(num / den) if den else "n/a"


def summarize(results, clients_by_run):
    """Client-run classification per detector, and per-run-type aggregates.

    Every client of every run is one case. The infected client in a DGA run
    is positive; every other client, and the infected client in a benign-only
    run, is negative.
    """
    lines = []
    for mode in sorted({r[1] for r in results}):
        tp = fp = tn = fn = 0
        for run, rmode, _, found, _, _, others in results:
            if rmode != mode:
                continue
            benign = is_benign_run(run)
            flagged_others = [] if others == "none" else others.split()
            n_clients = len(clients_by_run[run])
            if benign:
                fp += len(flagged_others) + (1 if found == "yes" else 0)
                tn += n_clients - len(flagged_others) - (1 if found == "yes" else 0)
            else:
                tp += 1 if found == "yes" else 0
                fn += 0 if found == "yes" else 1
                fp += len(flagged_others)
                tn += n_clients - 1 - len(flagged_others)
        f1 = ratio(2 * tp, 2 * tp + fp + fn)
        lines.append("{:<10} TP={} FP={} TN={} FN={}  precision={} recall={} F1={} FPR={}".format(
            mode, tp, fp, tn, fn, ratio(tp, tp + fp), ratio(tp, tp + fn), f1, ratio(fp, fp + tn)))
    groups = {}
    for run, mode, _, found, delay, _, others in results:
        groups.setdefault((base_name(run), mode), []).append((found, delay, others))
    if any(len(v) > 1 for v in groups.values()):
        lines.append("")
        lines.append("per run type (repeats): detected/runs, median delay [min-max], false alarms")
        for (name, mode), items in sorted(groups.items()):
            delays = sorted(float(d) for f, d, _ in items if f == "yes")
            fa = sum(0 if o == "none" else len(o.split()) for _, _, o in items)
            if name == "benign":  # malware off: an alert on the usual infected IP is false too
                fa += sum(1 for f, _, _ in items if f == "yes")
            if delays:
                mid = delays[len(delays) // 2] if len(delays) % 2 else \
                    (delays[len(delays) // 2 - 1] + delays[len(delays) // 2]) / 2
                span = "{:.1f} s [{:.1f}-{:.1f}]".format(mid, delays[0], delays[-1])
            else:
                span = "-"
            label = "n/a (benign)" if name == "benign" else "{}/{}".format(len(delays), len(items))
            lines.append("  {:<8} {:<10} {:<13} {:<24} {}".format(name, mode, label, span, fa))
    return lines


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
    parser.add_argument("--modes", default="threshold,behavior,cusum")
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
    clients_by_run = {}
    for run, start, end, marker_client in runs:
        infected = args.infected or marker_client or "172.30.10.103"
        part = [r for r in rows if start <= r[0] <= end and not MARKER.match(r[2])]
        # the detector ignores the servers (--ignore), so they are not clients here
        clients_by_run[run] = sorted(({r[1] for r in part} - SERVERS) | {infected})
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
    summary = summarize(results, clients_by_run)
    print("")
    print("classification (one case per client and run; benign-only runs have no positive):")
    for line in summary:
        print(line)

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as out:
            writer = csv.writer(out)
            writer.writerow(header + ["detector_args"])
            for line in results:
                writer.writerow(line + [args.detector_args])
        summary_path = os.path.splitext(args.csv)[0] + "_summary.txt"
        with open(summary_path, "w", encoding="utf-8") as out:
            out.write("\n".join(summary) + "\n")
        print("written:", args.csv, "and", summary_path)


if __name__ == "__main__":
    main()
