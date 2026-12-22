#!/usr/bin/env python3
"""Parse a detector.summary into CSV fields. Missing evidence stays blank."""

import argparse
import re
import sys


def parse(text):
    detected_attacker = ""
    flagged_benign = ""
    delay = ""
    origin = ""
    saw_start = "DETECTOR start watching" in text
    attacker = re.search(
        r"DETECTED SLOWLORIS role=attacker\b.*?detection_delay=([0-9.]+)s"
        r"(?:.*?origin=(seeded|observed))?",
        text,
    )
    if attacker:
        detected_attacker = "1"
        delay = attacker.group(1)
        origin = attacker.group(2) or ""
    elif saw_start:
        detected_attacker = "0"
    if re.search(r"DETECTED SLOWLORIS role=benign\b", text):
        flagged_benign = "1"
    elif re.search(r"BENIGN role=benign\b", text):
        flagged_benign = "0"
    return detected_attacker, flagged_benign, delay, origin


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", nargs="?", default="-")
    args = ap.parse_args()
    text = sys.stdin.read() if args.path == "-" else open(args.path, encoding="utf-8", errors="replace").read()
    detected, flagged, delay, origin = parse(text)
    print("%s,%s,%s,%s" % (detected, flagged, delay, origin))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
