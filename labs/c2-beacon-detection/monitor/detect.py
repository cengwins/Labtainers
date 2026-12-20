#!/usr/bin/env python3
"""Baseline C2 beacon detector.

For each (source, destination, port) group with enough observations, computes
inter-arrival timing statistics and flags the group as suspicious when the
coefficient of variation (CV = stdev/mean) is low, i.e. the connections are
regularly spaced. Low CV alone does not prove malicious intent -- a
legitimate periodic health check would also trigger this baseline rule; see
the lab manual for the follow-on tuning exercise.
"""
import argparse
import csv
import json
import statistics
from collections import defaultdict
from datetime import datetime

TS_FORMAT = "%Y-%m-%d %H:%M:%S.%f"


def parse_ts(value):
    return datetime.strptime(value, TS_FORMAT)


def main():
    parser = argparse.ArgumentParser(description="Flag suspicious beaconing from a flow CSV")
    parser.add_argument("--input", default="flows.csv")
    parser.add_argument("--min-observations", type=int, default=5)
    parser.add_argument("--cv-threshold", type=float, default=0.25)
    parser.add_argument("--out", default="report.json")
    args = parser.parse_args()

    groups = defaultdict(list)
    with open(args.input, newline="") as f:
        for row in csv.DictReader(f):
            key = (row["src_ip"], row["dst_ip"], row["dst_port"])
            groups[key].append(parse_ts(row["timestamp"]))

    report = []
    for (src, dst, port), timestamps in groups.items():
        timestamps.sort()
        deltas = [
            (timestamps[i + 1] - timestamps[i]).total_seconds()
            for i in range(len(timestamps) - 1)
        ]
        entry = {
            "src_ip": src,
            "dst_ip": dst,
            "dst_port": port,
            "observations": len(timestamps),
        }
        if len(timestamps) >= args.min_observations:
            mean_dt = statistics.mean(deltas)
            stdev_dt = statistics.pstdev(deltas)
            cv = stdev_dt / mean_dt if mean_dt > 0 else float("inf")
            entry.update(
                mean_interval_s=round(mean_dt, 3),
                stdev_interval_s=round(stdev_dt, 3),
                coefficient_of_variation=round(cv, 4),
                decision="suspicious" if cv <= args.cv_threshold else "benign",
            )
        else:
            entry["decision"] = "insufficient_evidence"
        report.append(entry)

    report.sort(key=lambda e: e.get("coefficient_of_variation", float("inf")))

    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)

    for entry in report:
        cv_display = entry.get("coefficient_of_variation", "n/a")
        print(
            f"{entry['src_ip']:>14} -> {entry['dst_ip']}:{entry['dst_port']:<5} "
            f"n={entry['observations']:<4} decision={entry['decision']:<20} cv={cv_display}"
        )


if __name__ == "__main__":
    main()
