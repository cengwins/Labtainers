#!/usr/bin/env python3
"""
analyze.py -- score the DHCP starvation detector against ground truth.

Consumes the per-window CSV that detector.py writes (--csv) together with the
raw dnsmasq log, labels each detector window attack/benign from GROUND TRUTH,
and reports the confusion matrix, precision / recall / F1, false-positive rate,
and detection delay.

    python3 analyze.py --csv windows.csv --log /var/log/dnsmasq.log
    python3 analyze.py --csv windows.csv --log run.log --window 10 \
            --out labeled.csv --json metrics.json

The detector decides from behaviour alone and never sees the MAC OUI/prefix.
Ground truth is explicit ONLY here: a window [t-W, t] is an ATTACK window iff at
least one packet from an attacker MAC (default prefix 02:aa; benign clients use
02:bb) falls inside it.  This labelling aligns one-to-one with how the detector
admits/evicts events, so predictions and truth line up window for window.

--window MUST match the detector's --window used to build the CSV (both default
10s): the CSV stores each window's END time, and the window span is rebuilt as
[epoch - window, epoch].

A window is a PREDICTED alert from the CSV `alert` column, so:
    TP alert on an attack window      FP alert on a benign window
    FN silent on an attack window     TN silent on a benign window
    precision = TP/(TP+FP)   recall = TP/(TP+FN)   F1 = 2PR/(P+R)
    false-positive rate = FP/(FP+TN)
    detection delay = (first TP window's end) - (first attacker packet)
"""
import argparse
import bisect
import csv
import datetime
import json
import re
import sys
import time

# dnsmasq (file logging) prefixes each line with a syslog-style local timestamp
# with no year, e.g. "Dec 20 00:21:33 dnsmasq-dhcp[123]: ..."; day may be
# space-padded.  (Kept standalone -- no import of detector.py -- so this eval
# script runs anywhere the CSV and log are, including the grader's machine.)
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}
TS_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
MAC_RE = re.compile(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})")


def parse_time(line, year=None):
    """Parse the dnsmasq timestamp at the start of a line into a POSIX time."""
    m = TS_RE.match(line)
    if not m:
        return None
    mon = _MONTHS.get(m.group(1))
    if mon is None:
        return None
    if year is None:
        year = time.localtime().tm_year
    try:
        dt = datetime.datetime(year, mon, int(m.group(2)),
                               int(m.group(3)), int(m.group(4)), int(m.group(5)))
        return dt.timestamp()
    except ValueError:
        return None


def attacker_times(log_path, prefix):
    """Sorted POSIX times of every log line carrying an attacker-prefixed MAC."""
    prefix = prefix.lower()
    times = []
    with open(log_path) as fh:
        for line in fh:
            t = parse_time(line)
            if t is None:
                continue
            for mac in MAC_RE.findall(line.lower()):
                if mac.startswith(prefix):
                    times.append(t)
                    break
    times.sort()
    return times


def read_windows(csv_path):
    """Read detector.py's per-window CSV into a list of rows (epoch/score/alert)."""
    rows = []
    with open(csv_path, newline="") as fh:
        for r in csv.DictReader(fh):
            try:
                rows.append({
                    "time": r.get("time", ""),
                    "epoch": float(r["epoch"]),
                    "score": int(r["score"]),
                    "alert": int(r["alert"]),
                    "pool_util": float(r.get("pool_util", 0.0) or 0.0),
                })
            except (KeyError, ValueError):
                continue   # skip malformed/partial lines
    rows.sort(key=lambda x: x["epoch"])
    return rows


def ratio(num, den):
    return (num / den) if den else None


def fmt(x):
    return "n/a" if x is None else "%.3f" % x


def ts(now):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))


def main():
    p = argparse.ArgumentParser(description="Score the DHCP starvation detector")
    p.add_argument("--csv", required=True, help="per-window CSV from detector.py --csv")
    p.add_argument("--log", required=True, help="raw dnsmasq log (ground truth MACs)")
    p.add_argument("--window", type=float, default=10.0,
                   help="window seconds; MUST match detector --window (default 10)")
    p.add_argument("--attack-prefix", default="02:aa",
                   help="attacker MAC prefix for ground truth (default 02:aa)")
    p.add_argument("--out", metavar="FILE", help="write a labelled per-window CSV")
    p.add_argument("--json", metavar="FILE", dest="json_out",
                   help="write the metrics summary as JSON")
    args = p.parse_args()

    rows = read_windows(args.csv)
    if not rows:
        print("no usable rows in %s" % args.csv, file=sys.stderr)
        return 1
    att = attacker_times(args.log, args.attack_prefix)

    W = args.window
    TP = FP = TN = FN = 0
    first_true_alert = None
    labelled = []
    for r in rows:
        e = r["epoch"]
        lo = bisect.bisect_left(att, e - W)
        hi = bisect.bisect_right(att, e)
        truth = 1 if hi > lo else 0            # attacker packet in [e-W, e]
        pred = r["alert"]
        if pred and truth:
            cat = "TP"; TP += 1
            if first_true_alert is None:
                first_true_alert = e
        elif pred and not truth:
            cat = "FP"; FP += 1
        elif not pred and truth:
            cat = "FN"; FN += 1
        else:
            cat = "TN"; TN += 1
        labelled.append((r, truth, cat))

    precision = ratio(TP, TP + FP)
    recall = ratio(TP, TP + FN)
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    fpr = ratio(FP, FP + TN)

    attack_start = att[0] if att else None
    detected = first_true_alert is not None
    delay = (first_true_alert - attack_start) if (detected and attack_start is not None) else None
    peak_util = max((r["pool_util"] for r in rows), default=0.0)
    n_attack = TP + FN
    n_benign = FP + TN

    # ---- report ----
    print("=== DHCP starvation detector evaluation ===")
    print("detector CSV : %s  (%d windows, window=%gs)" % (args.csv, len(rows), W))
    print("ground truth : %s  (attacker prefix %s, %d attacker packets)"
          % (args.log, args.attack_prefix, len(att)))
    print()
    print("Confusion matrix (per %gs window):" % W)
    print("                  attack(truth)   benign(truth)")
    print("  alert            TP=%-5d        FP=%-5d" % (TP, FP))
    print("  no-alert         FN=%-5d        TN=%-5d" % (FN, TN))
    print()
    print("Windows: total=%d  attack=%d  benign=%d" % (len(rows), n_attack, n_benign))
    print("Precision = TP/(TP+FP) = %s" % fmt(precision))
    print("Recall    = TP/(TP+FN) = %s" % fmt(recall))
    print("F1        = 2PR/(P+R)  = %s" % fmt(f1))
    print("FP rate   = FP/(FP+TN) = %s" % fmt(fpr))
    print()
    print("Attack start (first %s) : %s"
          % (args.attack_prefix, ts(attack_start) if attack_start else "none"))
    print("First true alert         : %s"
          % (ts(first_true_alert) if detected else "never"))
    print("Detection delay          : %s"
          % ("%.1f s" % delay if delay is not None else "n/a"))
    print("Attack detected          : %s" % ("yes" if detected else "no"))
    print("Peak pool utilisation    : %.2f" % peak_util)

    if args.out:
        with open(args.out, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["time", "epoch", "score", "alert", "truth", "category"])
            for r, truth, cat in labelled:
                w.writerow([r["time"], "%.3f" % r["epoch"], r["score"],
                            r["alert"], truth, cat])
        print("\nwrote labelled per-window CSV: %s" % args.out)

    if args.json_out:
        summary = {
            "windows": len(rows), "attack_windows": n_attack,
            "benign_windows": n_benign,
            "TP": TP, "FP": FP, "TN": TN, "FN": FN,
            "precision": precision, "recall": recall, "f1": f1,
            "false_positive_rate": fpr,
            "attack_start": attack_start, "first_true_alert": first_true_alert,
            "detection_delay_s": delay, "detected": detected,
            "peak_pool_util": peak_util, "window_s": W,
            "attack_prefix": args.attack_prefix, "attacker_packets": len(att),
        }
        with open(args.json_out, "w") as fh:
            json.dump(summary, fh, indent=2)
        print("wrote metrics JSON: %s" % args.json_out)

    return 0


if __name__ == "__main__":
    sys.exit(main())
