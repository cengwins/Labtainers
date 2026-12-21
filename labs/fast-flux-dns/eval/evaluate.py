#!/usr/bin/env python3
"""
evaluate.py - turns one experiment run into detection metrics.

Ground truth: a name is malicious if it ends with one of --malicious
(default redpill.lab); every other name is benign.

The saved observations.log is replayed through the SAME FluxDetector class the
live detector uses, so the numbers are reproducible and thresholds can be swept.

Two levels are reported:
  * name level     - one decision per name seen (was it ever flagged?)
  * response level - one decision per DNS answer delivered to a client:
                     positive if its name had already been flagged at that moment.
                     Malicious answers before the alert count as FN.
Detection delay = alert time - time of the first answer for that malicious name
(also given as the number of malicious answers seen before the alert).

Usage:
  evaluate.py RUN_DIR [--label S1] [--csv summary.csv] [--json metrics.json]
  evaluate.py RUN_DIR --sweep sweep.csv
  RUN_DIR must contain observations.log (detector.log is used for a live cross-check).
"""
import argparse
import csv
import importlib.util
import itertools
import json
import os
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DETECTOR = os.path.join(HERE, "..", "resolver", "_system", "usr", "local", "bin",
                                "detector.py")


def load_detector_module(path):
    spec = importlib.util.spec_from_file_location("detector", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ratio(a, b):
    return a / b if b else 0.0


def scores(TP, FP, TN, FN):
    tp, fp, tn, fn = TP, FP, TN, FN
    p, r = ratio(tp, tp + fp), ratio(tp, tp + fn)
    return {"TP": tp, "FP": fp, "TN": tn, "FN": fn,
            "precision": round(p, 4), "recall": round(r, 4),
            "F1": round(ratio(2 * p * r, p + r), 4),
            "FPR": round(ratio(fp, fp + tn), 4),
            "accuracy": round(ratio(tp + tn, tp + fp + tn + fn), 4)}


def evaluate(observations, det, is_bad):
    first_seen, n_before = {}, {}
    resp = dict(TP=0, FP=0, TN=0, FN=0)
    for t, _src, _dst, name, ttl, ips in observations:
        first_seen.setdefault(name, t)
        det.observe(t, name, ttl, ips)
        flagged = name in det.alerted          # includes the answer that triggered it
        bad = is_bad(name)
        if bad and flagged:
            resp["TP"] += 1
        elif bad:
            resp["FN"] += 1
            n_before[name] = n_before.get(name, 0) + 1
        elif flagged:
            resp["FP"] += 1
        else:
            resp["TN"] += 1

    names = dict(TP=0, FP=0, TN=0, FN=0)
    per_name = []
    for name in sorted(first_seen):
        bad, flagged = is_bad(name), name in det.alerted
        key = ("TP" if flagged else "FN") if bad else ("FP" if flagged else "TN")
        names[key] += 1
        row = {"name": name, "malicious": bad, "flagged": flagged, "outcome": key}
        if flagged:
            row["delay_s"] = round(det.alerted[name] - first_seen[name], 1)
            row["answers_before_alert"] = n_before.get(name, 0)
        per_name.append(row)

    delays = [r["delay_s"] for r in per_name if r["malicious"] and r["flagged"]]
    return {"name_level": scores(**names), "response_level": scores(**resp),
            "delay_s_mean": round(statistics.mean(delays), 1) if delays else None,
            "delay_s_max": max(delays) if delays else None,
            "per_name": per_name}


def live_alerts(path):
    """Alerts the live detector actually raised: {name: t}."""
    out = {}
    if os.path.exists(path):
        with open(path) as fh:
            for line in fh:
                if line.startswith("ALERT "):
                    parts = line.split()
                    t = [p for p in parts if p.startswith("t=")]
                    out[parts[1]] = float(t[0][2:]) if t else None
    return out


def print_report(label, res, live):
    print("=== %s ===" % label)
    for level in ("name_level", "response_level"):
        s = res[level]
        print("%-15s TP=%-4d FP=%-4d TN=%-4d FN=%-4d precision=%.3f recall=%.3f F1=%.3f FPR=%.3f"
              % (level, s["TP"], s["FP"], s["TN"], s["FN"], s["precision"], s["recall"],
                 s["F1"], s["FPR"]))
    print("detection delay: mean=%s s, max=%s s" % (res["delay_s_mean"], res["delay_s_max"]))
    print("%-30s %-9s %-8s %-8s %s" % ("name", "truth", "flagged", "outcome", "delay"))
    for r in res["per_name"]:
        print("%-30s %-9s %-8s %-8s %s" % (
            r["name"], "MALICIOUS" if r["malicious"] else "benign", r["flagged"], r["outcome"],
            "%ss after %d answers" % (r["delay_s"], r["answers_before_alert"])
            if r.get("delay_s") is not None else "-"))
    print("live detector alerted on: %s" % (", ".join(sorted(live)) or "nothing"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--label", default=None)
    ap.add_argument("--detector", default=DEFAULT_DETECTOR)
    ap.add_argument("--malicious", nargs="+", default=["redpill.lab"])
    ap.add_argument("--window", type=int, default=300)
    ap.add_argument("--min-ips", type=int, default=6)
    ap.add_argument("--min-nets", type=int, default=4)
    ap.add_argument("--max-ttl", type=int, default=120)
    ap.add_argument("--min-sets", type=int, default=2)
    ap.add_argument("--csv", help="append one summary row to this CSV")
    ap.add_argument("--json", help="write full metrics to this JSON file")
    ap.add_argument("--sweep", help="grid-search thresholds, write rows to this CSV")
    args = ap.parse_args()

    mod = load_detector_module(args.detector)
    obs_path = os.path.join(args.run_dir, "observations.log")
    if not os.path.exists(obs_path):
        sys.exit("no observations.log in %s" % args.run_dir)
    observations = list(mod.read_observations(obs_path))
    suffixes = tuple(s.lower().strip(".") for s in args.malicious)

    def is_bad(name):
        return any(name == s or name.endswith("." + s) for s in suffixes)

    label = args.label or os.path.basename(os.path.normpath(args.run_dir))

    if args.sweep:
        grid = itertools.product([300], [4, 6, 8], [1, 2, 4, 6], [60, 120, 300, 3600], [1, 2])
        with open(args.sweep, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["label", "window", "min_ips", "min_nets", "max_ttl", "min_sets",
                        "name_TP", "name_FP", "name_TN", "name_FN", "name_precision",
                        "name_recall", "name_F1", "resp_precision", "resp_recall", "resp_F1",
                        "delay_s_mean"])
            for win, mi, mn, mt, ms in grid:
                det = mod.FluxDetector(window=win, min_ips=mi, min_nets=mn, max_ttl=mt,
                                       min_sets=ms)
                r = evaluate(observations, det, is_bad)
                n, s = r["name_level"], r["response_level"]
                w.writerow([label, win, mi, mn, mt, ms, n["TP"], n["FP"], n["TN"], n["FN"],
                            n["precision"], n["recall"], n["F1"], s["precision"],
                            s["recall"], s["F1"], r["delay_s_mean"]])
        print("sweep written to %s" % args.sweep)
        return

    det = mod.FluxDetector(window=args.window, min_ips=args.min_ips,
                           min_nets=args.min_nets, max_ttl=args.max_ttl,
                           min_sets=args.min_sets)
    res = evaluate(observations, det, is_bad)
    res["label"] = label
    res["thresholds"] = {"window": args.window, "min_ips": args.min_ips,
                         "min_nets": args.min_nets, "max_ttl": args.max_ttl,
                         "min_sets": args.min_sets}
    res["observations"] = len(observations)
    live = live_alerts(os.path.join(args.run_dir, "detector.log"))
    res["live_alerts"] = live
    print_report(label, res, live)

    if args.json:
        with open(args.json, "w") as fh:
            json.dump(res, fh, indent=2)
    if args.csv:
        new = not os.path.exists(args.csv)
        with open(args.csv, "a", newline="") as fh:
            w = csv.writer(fh)
            if new:
                w.writerow(["label", "observations", "name_TP", "name_FP", "name_TN", "name_FN",
                            "name_precision", "name_recall", "name_F1", "resp_TP", "resp_FP",
                            "resp_TN", "resp_FN", "resp_precision", "resp_recall", "resp_F1",
                            "resp_FPR", "delay_s_mean", "delay_s_max"])
            n, s = res["name_level"], res["response_level"]
            w.writerow([label, len(observations), n["TP"], n["FP"], n["TN"], n["FN"],
                        n["precision"], n["recall"], n["F1"], s["TP"], s["FP"], s["TN"], s["FN"],
                        s["precision"], s["recall"], s["F1"], s["FPR"],
                        res["delay_s_mean"], res["delay_s_max"]])


if __name__ == "__main__":
    main()
