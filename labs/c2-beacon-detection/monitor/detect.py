#!/usr/bin/env python3
"""Timing-based C2 beacon detector.

Groups TCP connection starts by (source, destination, destination port) and
decides for every group whether it looks like command-and-control beaconing:

  1. enough evidence   -- at least --min-observations connections;
  2. regular timing    -- coefficient of variation of the inter-arrival
                          times, CV = stdev(dt) / mean(dt), at most
                          --cv-threshold. A few very long gaps (longer than
                          --outlier-factor x the median gap, at most 10 % of
                          the gaps) are ignored first: a beacon that misses
                          a check-in (host asleep, network outage) would
                          otherwise look irregular;
  3. not sanctioned    -- the (destination, port) is not listed in the
                          approved-services file given with --allowlist.

Low CV alone does not prove malicious intent: legitimate automation such as
a software-update agent is periodic too. Rule 3 encodes the network
owner's knowledge of which periodic services are approved.

Output: a summary table, one "ALERT ..." line per suspicious group, and a
JSON report (--out). The functions are importable so evaluate.py scores
exactly the same logic.
"""
import argparse
import csv
import json
import statistics
from collections import defaultdict
from datetime import datetime

TS_FORMAT = "%Y-%m-%d %H:%M:%S.%f"
DEFAULTS = {"cv_threshold": 0.25, "min_observations": 5, "outlier_factor": 3.0}
MAX_OUTLIER_FRACTION = 0.10


def parse_ts(value):
    return datetime.strptime(value, TS_FORMAT).timestamp()


def load_allowlist(path):
    """Read 'ip:port  description' lines; '#' starts a comment."""
    approved = set()
    if not path:
        return approved
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            endpoint = line.split()[0]
            ip, _, port = endpoint.rpartition(":")
            approved.add((ip, port))
    return approved


def load_flows(path):
    """Return {(src, dst, port): [epoch seconds, ...]} from a flow CSV."""
    groups = defaultdict(list)
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            key = (row["src_ip"], row["dst_ip"], row["dst_port"])
            groups[key].append(parse_ts(row["timestamp"]))
    for times in groups.values():
        times.sort()
    return groups


def timing_stats(times, outlier_factor=DEFAULTS["outlier_factor"]):
    """Mean, stdev and CV of the gaps, after dropping up to 10 % of the gaps
    that exceed outlier_factor x median (0 disables the trimming)."""
    deltas = [b - a for a, b in zip(times, times[1:])]
    if outlier_factor and len(deltas) >= 4:
        limit = outlier_factor * statistics.median(deltas)
        long_gaps = sorted((d for d in deltas if d > limit), reverse=True)
        for d in long_gaps[:int(MAX_OUTLIER_FRACTION * len(deltas))]:
            deltas.remove(d)
    mean_dt = statistics.mean(deltas)
    stdev_dt = statistics.pstdev(deltas)
    cv = stdev_dt / mean_dt if mean_dt > 0 else float("inf")
    return mean_dt, stdev_dt, cv


def classify(key, times, cv_threshold, min_observations, approved,
             outlier_factor=DEFAULTS["outlier_factor"]):
    """Classify one group. Returns a dict with the decision and statistics."""
    src, dst, port = key
    entry = {"src_ip": src, "dst_ip": dst, "dst_port": port, "observations": len(times)}
    if len(times) < max(3, min_observations):
        entry["decision"] = "insufficient_evidence"
        return entry
    mean_dt, stdev_dt, cv = timing_stats(times, outlier_factor)
    entry.update(
        raw_cv=round(timing_stats(times, 0)[2], 4),
        mean_interval_s=round(mean_dt, 3),
        stdev_interval_s=round(stdev_dt, 3),
        coefficient_of_variation=round(cv, 4),
    )
    if cv > cv_threshold:
        entry["decision"] = "benign"
    elif (dst, port) in approved:
        entry["decision"] = "approved_periodic"
    else:
        entry["decision"] = "suspicious"
    return entry


def first_detection(times, cv_threshold, min_observations,
                    outlier_factor=DEFAULTS["outlier_factor"]):
    """Streaming view: index of the first observation at which the group
    would have been flagged on timing alone, or None if it never is."""
    for k in range(max(3, min_observations), len(times) + 1):
        if timing_stats(times[:k], outlier_factor)[2] <= cv_threshold:
            return k - 1
    return None


def main():
    parser = argparse.ArgumentParser(description="Flag suspicious beaconing in a flow CSV")
    parser.add_argument("--input", default="flows.csv")
    parser.add_argument("--min-observations", type=int, default=DEFAULTS["min_observations"])
    parser.add_argument("--cv-threshold", type=float, default=DEFAULTS["cv_threshold"])
    parser.add_argument("--outlier-factor", type=float, default=DEFAULTS["outlier_factor"],
                        help="ignore up to 10%% of gaps longer than this x median gap (0 = plain CV)")
    parser.add_argument("--allowlist", default=None,
                        help="approved-services file (e.g. ~/approved_services.txt)")
    parser.add_argument("--out", default="report.json")
    args = parser.parse_args()

    approved = load_allowlist(args.allowlist)
    groups = load_flows(args.input)

    report = []
    for key, times in groups.items():
        entry = classify(key, times, args.cv_threshold, args.min_observations, approved,
                         args.outlier_factor)
        if entry["decision"] == "suspicious":
            k = first_detection(times, args.cv_threshold, args.min_observations, args.outlier_factor)
            if k is not None:
                entry["detection_delay_s"] = round(times[k] - times[0], 1)
        report.append(entry)
    report.sort(key=lambda e: e.get("coefficient_of_variation", float("inf")))

    with open(args.out, "w") as f:
        json.dump(report, f, indent=2)

    print(f"settings: cv_threshold={args.cv_threshold} min_observations={args.min_observations} "
          f"outlier_factor={args.outlier_factor} "
          f"allowlist={'yes (%d entries)' % len(approved) if args.allowlist else 'no'}")
    for e in report:
        cv = e.get("coefficient_of_variation", "n/a")
        mean = e.get("mean_interval_s", "n/a")
        print(f"{e['src_ip']:>15} -> {e['dst_ip']}:{e['dst_port']:<5} n={e['observations']:<4} "
              f"mean={mean:<8} cv={cv:<7} {e['decision']}")
    alerts = [e for e in report if e["decision"] == "suspicious"]
    for e in alerts:
        print(f"ALERT src={e['src_ip']} dst={e['dst_ip']} port={e['dst_port']} "
              f"n={e['observations']} cv={e['coefficient_of_variation']} "
              f"delay={e.get('detection_delay_s', 'n/a')}s")
    print(f"{len(alerts)} alert(s); full report in {args.out}")


if __name__ == "__main__":
    main()
