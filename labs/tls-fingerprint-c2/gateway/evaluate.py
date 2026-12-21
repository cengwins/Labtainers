#!/usr/bin/env python3
"""
Offline evaluation of detector.py against recorded captures.

Each capture is one experimental condition (for example naive.pcap,
mimic_j50.pcap). A handshake is ground-truth malicious when it goes to the
C2 address. Every detector mode is replayed over every capture and the
per-handshake confusion matrix, precision, recall, F1, false-positive rate
and detection delay are written as one CSV row per (condition, mode).
"""

import argparse
import csv
import os
import sys

import detector
import fingerprint


class Replay:
    def __init__(self, path):
        self.read = path
        self.interface = None
        self.internal_prefix = None


def load_handshakes(path):
    return list(fingerprint.handshakes_from_packets(fingerprint.packet_source(Replay(path))))


def is_malicious(hs, c2_host, c2_port):
    if hs.dst != c2_host:
        return False
    return c2_port is None or hs.dport == c2_port


def safe_div(a, b):
    if b == 0:
        return 0.0
    return a / b


def score(handshakes, mode, args, blocklist, trusted):
    det = detector.Detector(mode, blocklist, trusted, args.cv, args.min, args.window)
    tp = fp = tn = fn = 0
    c2_seen = 0
    delay = None
    for hs in handshakes:
        flagged = bool(det.check(hs))
        bad = is_malicious(hs, args.c2_host, args.c2_port)
        if bad:
            c2_seen += 1
            if flagged and delay is None:
                delay = c2_seen
        if flagged and bad:
            tp += 1
        elif flagged:
            fp += 1
        elif bad:
            fn += 1
        else:
            tn += 1
    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    f1 = safe_div(2 * precision * recall, precision + recall)
    return {
        "mode": mode,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "fpr": round(safe_div(fp, fp + tn), 3),
        "detected": "yes" if delay is not None else "no",
        "delay_handshakes": delay if delay is not None else "",
    }


def split_c2(value):
    if ":" in value:
        host, port = value.rsplit(":", 1)
        return host, int(port)
    return value, None


def main():
    parser = argparse.ArgumentParser(description="Score detector modes on labelled captures")
    parser.add_argument("captures", nargs="+", help="pcap files, one per condition; the file name is the condition label")
    parser.add_argument("--c2", default="198.51.100.30", help="C2 address, optionally host:port (ground truth)")
    parser.add_argument("-b", "--blocklist", help="known-bad JA3/JA4 file")
    parser.add_argument("-t", "--trusted", help="destinations exempt from the timing check")
    parser.add_argument("--modes", default=",".join(detector.MODES))
    parser.add_argument("--cv", type=float, default=0.10)
    parser.add_argument("--min", type=int, default=5)
    parser.add_argument("--window", type=int, default=10)
    parser.add_argument("--run", default="default", help="label for this run, written to every row")
    parser.add_argument("-o", "--output", default="results.csv")
    args = parser.parse_args()
    args.c2_host, args.c2_port = split_c2(args.c2)

    blocklist = detector.load_list(args.blocklist)
    trusted = detector.load_list(args.trusted)
    modes = []
    for mode in args.modes.split(","):
        if mode not in detector.MODES:
            sys.exit("unknown mode: %s" % mode)
        modes.append(mode)

    fields = ["run", "condition", "handshakes", "c2_handshakes", "mode", "tp", "fp", "tn", "fn",
              "precision", "recall", "f1", "fpr", "detected", "delay_handshakes", "cv_threshold"]
    with open(args.output, "w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=fields)
        writer.writeheader()
        for path in args.captures:
            handshakes = load_handshakes(path)
            c2_count = 0
            for hs in handshakes:
                if is_malicious(hs, args.c2_host, args.c2_port):
                    c2_count += 1
            condition = os.path.splitext(os.path.basename(path))[0]
            for mode in modes:
                row = score(handshakes, mode, args, blocklist, trusted)
                row["run"] = args.run
                row["condition"] = condition
                row["handshakes"] = len(handshakes)
                row["c2_handshakes"] = c2_count
                row["cv_threshold"] = args.cv
                writer.writerow(row)
                print("%-14s %-9s TP=%-3d FP=%-3d FN=%-3d F1=%.3f delay=%s" % (
                    condition, mode, row["tp"], row["fp"], row["fn"], row["f1"], row["delay_handshakes"] or "-"))
    print("wrote %s" % args.output)


if __name__ == "__main__":
    main()
