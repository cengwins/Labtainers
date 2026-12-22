#!/usr/bin/env python3
"""Author-only intensity sweep helper (not part of the student path).

Emit one row per measured phase with run-level source metrics. Blank fields
mean unknown; a zero rate or flag means a measured zero. Use detector_status
to distinguish an unusable summary from a session without benign coverage.

Expected layout for each run directory:
  run_N{n}_D{d}/
    benign.log
    detector.summary (preferred) or detector.log
    slowloris.log   (optional)

Also accepts the prefixed files in the saved Labtainers archives.

Example:
  python3 sweep.py --runs ./runs --out results.csv
"""

from __future__ import print_function

import argparse
import csv
import os
import re
import sys

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "monitor"))
import analyze


FIELDS = ["run", "n_conn", "drip_sec", "phase", "fast_rate", "slow_rate",
          "detected_attacker", "flagged_benign", "detection_delay_s",
          "delay_origin", "tp", "fp", "tn", "fn", "fpr_numerator",
          "fpr_denominator", "fpr", "detector_status"]


def run_rows(rundir):
    name = os.path.basename(rundir)
    benign = os.path.join(rundir, "benign.log")
    if os.path.isfile(benign):
        attack = os.path.join(rundir, "slowloris.log")
        detector = os.path.join(rundir, "detector.summary")
        # An empty current summary must not expose a previous log's decisions.
        if not os.path.isfile(detector):
            detector = os.path.join(rundir, "detector.log")
    else:
        prefix = os.path.join(rundir, "slowloris-detect.")
        benign = prefix + "benign-gen.student-benign.log"
        attack = prefix + "attacker.student-slowloris.log"
        detector = prefix + "victim.student-detector.summary"

    phases, session = analyze.analyze_run(analyze.read_lines(benign),
                                          analyze.read_lines(detector))
    metrics = analyze.source_metrics(session)
    if not os.path.isfile(detector):
        status = "no detector log"
    elif session.error:
        status = session.error
    elif not metrics["fpr_denominator"]:
        status = "no benign coverage"
    else:
        status = "ok"

    lines = analyze.current_attack(analyze.read_lines(attack), phases)
    params = re.search(r"connections=(\d+) drip=(\d+)s", lines[0]) if lines else None
    params = params or re.search(r"N(\d+)_D(\d+)", name)
    n_conn, drip = params.groups() if params else ("", "")
    for phase in analyze.PHASES:
        entry = phases.get(phase, {})
        if "fast_rate" in entry and "slow_rate" in entry:
            yield dict(metrics, run=name, n_conn=n_conn, drip_sec=drip,
                       phase=phase, fast_rate=entry["fast_rate"],
                       slow_rate=entry["slow_rate"], detector_status=status)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True, help="directory of run_* folders")
    ap.add_argument("--out", default="results.csv")
    args = ap.parse_args()

    rows = []
    for name in sorted(os.listdir(args.runs)):
        rundir = os.path.join(args.runs, name)
        if not os.path.isdir(rundir):
            continue
        rows.extend(run_rows(rundir))

    with open(args.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        for row in rows:
            w.writerow(row)
    print("wrote %d rows to %s" % (len(rows), args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
