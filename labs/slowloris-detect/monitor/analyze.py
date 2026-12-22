#!/usr/bin/env python3
"""Summarize lab artifacts for the student.

Reads benign.log and detector.log (or detector.summary). Host addresses are
randomized, so decisions are counted by the role= label the detector writes,
not by a fixed IP.

Example, on the monitor after the logs have been copied there:
    python3 ~/analyze.py --benign ~/benign.log --detector ~/detector.log
"""

from __future__ import print_function

import argparse
from collections import namedtuple
from datetime import datetime
from ipaddress import IPv4Address
import math
import os
import re
import sys


PHASES = ("baseline", "during", "after")
Session = namedtuple("Session", "start decisions delay origin error")


def read_lines(path):
    if not path or not os.path.isfile(path):
        return []
    with open(path, errors="replace") as fh:
        return fh.read().splitlines()


def timestamp(line):
    try:
        return datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def parse_benign(lines):
    """Keep only the latest attempt, including incomplete phase restarts."""
    phases = {}
    current = None
    for line in lines:
        match = re.search(r"\b(start|done|RESULT) phase=(baseline|during|after)\b", line)
        if not match:
            continue
        event, phase = match.groups()
        when = timestamp(line)
        previous = phases.get(phase, {})
        verdict = re.search(r"\b(?:(fast|slow)_)?verdict=(\w+)", line)
        key = (verdict.group(1) or "verdict") if verdict else None
        # Older extracts may only contain done or RESULT records.
        if (event == "start" or phase != current
                or (event == "done" and "completed" in previous)
                or (event == "RESULT" and key in previous)):
            for later in PHASES[PHASES.index(phase):]:
                phases.pop(later, None)
            phases[phase] = {"start": when}
            current = phase
        entry = phases[phase]
        if event == "done":
            for group in ("fast", "slow"):
                rate = re.search(r"\b%s_success_rate=(\d+(?:\.\d+)?)%%" % group, line)
                if rate and float(rate.group(1)) <= 100:
                    entry[group + "_rate"] = float(rate.group(1))
            entry["completed"] = when
        elif event == "RESULT" and verdict:
            entry[key] = verdict.group(2)
            entry["completed"] = when
    return phases


def parse_detector(lines, phases):
    """Validate the last detector session, never falling back to an older one."""
    start = None

    def unknown(reason):
        return Session(start, {}, None, None, reason)

    if not any(line.strip() for line in lines):
        return unknown("empty detector log")
    for index in reversed(range(len(lines))):
        if re.search(r"\bDETECTOR start\b", lines[index]):
            if re.match(r"^.{19} DETECTOR start\b", lines[index]):
                start = timestamp(lines[index])
            break
    if not start:
        return unknown("missing or malformed detector start")
    for phase in ("baseline", "during"):
        if phase in phases:
            entry = phases[phase]
            if not entry["start"] or not entry.get("completed"):
                return unknown("incomplete " + phase)
            if not entry["start"] <= entry["completed"] <= start:
                return unknown("detector predates current " + phase + " completion")

    decisions = {}
    delay = origin = None
    for line in lines[index + 1:]:
        if not line.strip():
            continue
        when = timestamp(line)
        if not when or when < start or not line[19:].startswith(" DETECTOR "):
            return unknown("malformed or stale detector record")
        if not re.search(r"\b(?:DETECTED|BENIGN|role=)", line):
            continue
        match = re.match(r"^.{19} DETECTOR (DETECTED SLOWLORIS|BENIGN) "
                         r"role=(attacker|benign|other) src=(\S+)(?: |$)", line)
        if not match:
            return unknown("malformed detector decision")
        label, role, src = match.groups()
        if role == "other":
            continue
        try:
            IPv4Address(src)
        except ValueError:
            return unknown("malformed detector source")
        flagged = label != "BENIGN"
        if flagged:
            seconds = re.search(r" detection_delay=(\d+(?:\.\d+)?)s(?: |$)", line)
            if not seconds or not math.isfinite(float(seconds.group(1))):
                return unknown("malformed detection delay")
            basis = re.search(r" origin=(seeded|observed)(?: |$)", line)
            if " origin=" in line and not basis:
                return unknown("malformed delay origin")
            if role == "attacker" and delay is None:
                delay = float(seconds.group(1))
                origin = basis.group(1) if basis else None
        # Count each source once. A subsequent BENIGN cannot erase a flag.
        old_role, old_flag = decisions.get(src, (role, False))
        if role != old_role:
            return unknown("conflicting source roles")
        decisions[src] = (role, flagged or old_flag)
    if not decisions:
        return unknown("no usable detector decisions")
    return Session(start, decisions, delay, origin, None)


def analyze_run(benign_lines, detector_lines):
    phases = parse_benign(benign_lines)
    session = parse_detector(detector_lines, phases)
    # A restarted detector invalidates recovery measured for its predecessor,
    # even if the new session has not yet produced any decisions.
    if session.start and "after" in phases:
        recovery = phases["after"]
        if not recovery["start"] or recovery["start"] < session.start:
            del phases["after"]
    return phases, session


def source_metrics(session):
    if session.error:
        return {}
    sources = list(session.decisions.values())
    tp = sources.count(("attacker", True))
    # The lab expects one attacker even if only benign decisions were recorded.
    fn = sources.count(("attacker", False))
    if not tp and not fn:
        fn = 1
    fp = sources.count(("benign", True))
    tn = sources.count(("benign", False))
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, fpr_numerator=fp, fpr_denominator=fp + tn,
                fpr=float(fp) / (fp + tn) if fp + tn else None,
                detected_attacker=int(tp > 0), flagged_benign=int(fp > 0) if fp + tn else None,
                detection_delay_s=session.delay, delay_origin=session.origin)


def current_attack(lines, phases):
    """Select metadata for the latest start since the current baseline."""
    baseline = phases.get("baseline", {}).get("start")
    for index in reversed(range(len(lines))):
        if "SLOWLORIS start" in lines[index]:
            when = timestamp(lines[index])
            if baseline and (not when or when < baseline):
                return []
            return lines[index:]
    return []


def main():
    ap = argparse.ArgumentParser(description="Summarize slowloris-detect logs")
    ap.add_argument("--benign", default=os.path.expanduser("~/benign.log"))
    ap.add_argument("--detector", default=os.path.expanduser("~/detector.log"))
    ap.add_argument("--attack", default=os.path.expanduser("~/slowloris.log"))
    args = ap.parse_args()

    phases, session = analyze_run(read_lines(args.benign), read_lines(args.detector))
    attack_lines = current_attack(read_lines(args.attack), phases)

    print("=== Attack log (%s) ===" % args.attack)
    if attack_lines:
        for line in attack_lines[:5]:
            print(line)
        if len(attack_lines) > 5:
            print("... (%d more lines)" % (len(attack_lines) - 5))
    else:
        print("(no current attack log)")

    print("\n=== Availability by phase ===")
    if not phases:
        print("(no benign RESULT lines found)")
    for phase in PHASES:
        e = phases.get(phase, {})
        print("  %-8s overall=%-8s fast=%-8s slow=%-8s "
              "fast_rate=%s slow_rate=%s"
              % (phase,
                 e.get("verdict", "?"),
                 e.get("fast", "?"),
                 e.get("slow", "?"),
                 e.get("fast_rate", "?"),
                 e.get("slow_rate", "?")))

    print("\n=== Detector decisions ===")
    if not os.path.isfile(args.detector):
        print("  detection metrics: unknown (no detector log)")
        return 0
    if session.error:
        print("  detection metrics: unknown (%s)" % session.error)
        return 0
    for src, (role, flagged) in sorted(session.decisions.items()):
        print("  role=%s %s src=%s" % (role, "DETECTED" if flagged else "BENIGN", src))
    print("  detection_delay_s (attacker): %s origin=%s" % (
        session.delay if session.delay is not None else "unknown", session.origin or "unknown"))

    metrics = source_metrics(session)
    tp, fp, tn, fn = (metrics[key] for key in ("tp", "fp", "tn", "fn"))
    print("\n=== Confusion (by source) ===")
    print("  TP=%d FP=%d TN=%d FN=%d" % (tp, fp, tn, fn))
    if fp + tn:
        print("  FPR=%d/%d (%.2f)" % (fp, fp + tn, metrics["fpr"]))
    else:
        print("  FPR=unknown (0/0; no benign coverage)")
    prec = (float(tp) / (tp + fp)) if (tp + fp) else 0.0
    rec = (float(tp) / (tp + fn)) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    print("  Precision=%.2f Recall=%.2f F1=%.2f" % (prec, rec, f1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
