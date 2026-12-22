#!/usr/bin/env python3
"""Evaluate the beacon detector (detect.py) on a labelled test scenario.

The live lab produces only a handful of flows, too few to measure accuracy.
This script synthesises a larger, labelled set of connection-timing flows
that mirrors the kinds of traffic seen on the lab network, runs the *same*
classification logic as detect.py with the settings you choose, and reports:

  TP / FP / TN / FN, precision, recall, F1, false-positive rate,
  per-class beacon detection (fixed vs jittered) and detection delay.

Scenario (per run, 34 flows observed for 30 minutes):
  malicious  6 fixed-interval beacons   (jitter <= 5 %; two of them miss
                                         about 5 % of their check-ins)
             8 jittered beacons         (jitter 10 % .. 50 %)
  benign     8 human browsing sessions  (log-normal think time)
             4 bursty API clients       (bursts, then long idle)
             4 approved update agents   (periodic, listed as approved)
             1 unapproved keep-alive    (periodic, NOT approved)
             3 short-lived flows        (too few connections)

The scenario is generated from a per-student seed, so numbers differ between
students, but the targets are achievable with sensible settings.

Graded run:   python3 evaluate.py [--cv-threshold X] [--min-observations N] [--use-allowlist]
Experiments:  python3 evaluate.py --sweep [--runs 20] [--outdir results]
"""
import argparse
import csv
import math
import os
import random
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from detect import DEFAULTS, classify, first_detection  # noqa: E402

STUDENT_SEED = EVAL_SEED
WINDOW_S = 1800.0
TARGET_RECALL = 0.90
TARGET_FPR = 0.10


# ---------------------------------------------------------------- generation
def beacon_times(rng, interval, jitter, start, miss=0.0):
    """Uniform jitter of +/- jitter*interval around the nominal interval;
    each check-in is skipped with probability `miss` (host asleep, outage)."""
    t, times = start, []
    while t < WINDOW_S:
        if not times or rng.random() >= miss:
            times.append(t)
        t += max(0.5, interval * (1 + rng.uniform(-jitter, jitter)))
    return times


def browsing_times(rng, start, length):
    median, sigma = rng.uniform(4, 15), rng.uniform(0.6, 1.0)
    t, times = start, []
    while t < min(WINDOW_S, start + length):
        times.append(t)
        t += min(120.0, max(0.5, rng.lognormvariate(math.log(median), sigma)))
    return times


def bursty_times(rng, start):
    t, times = start, []
    while t < WINDOW_S:
        for _ in range(rng.randint(3, 8)):
            times.append(t)
            t += rng.uniform(0.3, 2.0)
        t += rng.expovariate(1 / rng.uniform(60, 180))
    return times


def make_scenario(rng, beacon_jitters=None):
    """Return (flows, approved) where flows = [(key, times, label, kind)]."""
    flows, approved = [], set()
    host = iter(range(10, 250))

    def key(dst, port):
        return (f"192.168.50.{next(host)}", dst, str(port))

    if beacon_jitters is None:
        beacon_jitters = [0.0, 0.0, 0.0, 0.02, 0.05, 0.05,
                          0.1, 0.15, 0.2, 0.25, 0.3, 0.4, 0.45, 0.5]
    for i, j in enumerate(beacon_jitters):
        miss = 0.05 if i in (1, 2) else 0.0
        times = beacon_times(rng, rng.uniform(5, 60), j, rng.uniform(0, 60), miss)
        kind = "fixed" if j <= 0.05 else "jittered"
        flows.append((key(f"203.0.113.{rng.randint(10, 250)}", rng.choice([80, 443, 8080, 8443])),
                      times, 1, kind))
    for _ in range(8):
        flows.append((key("198.51.100.20", 80),
                      browsing_times(rng, rng.uniform(0, 600), rng.uniform(600, 1800)), 0, "browsing"))
    for _ in range(4):
        flows.append((key("198.51.100.30", 443), bursty_times(rng, rng.uniform(0, 300)), 0, "api"))
    for i in range(4):
        dst, port = f"198.51.100.{40 + i}", 9000 + i
        approved.add((dst, str(port)))
        times = beacon_times(rng, rng.uniform(20, 90), rng.uniform(0.0, 0.05), rng.uniform(0, 90))
        flows.append((key(dst, port), times, 0, "approved_update"))
    flows.append((key("198.51.100.60", 5222),
                  beacon_times(rng, rng.uniform(25, 40), 0.3, rng.uniform(0, 40)), 0, "keepalive"))
    for _ in range(3):
        start = rng.uniform(0, 1500)
        flows.append((key("198.51.100.20", 80),
                      sorted(start + rng.uniform(0, 30) for _ in range(rng.randint(1, 3))), 0, "short"))
    return flows, approved


# ---------------------------------------------------------------- scoring
def score(flows, approved, cv_threshold, min_obs, use_allowlist,
          outlier_factor=DEFAULTS["outlier_factor"]):
    allow = approved if use_allowlist else set()
    res = {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "delays": [], "delay_beacons": [],
           "per_kind": {}}
    for key, times, label, kind in flows:
        flagged = classify(key, times, cv_threshold, min_obs, allow,
                           outlier_factor)["decision"] == "suspicious"
        hit, total = res["per_kind"].get(kind, (0, 0))
        res["per_kind"][kind] = (hit + flagged, total + 1)
        if label and flagged:
            res["TP"] += 1
            k = first_detection(times, cv_threshold, min_obs, outlier_factor)
            res["delays"].append(times[k] - times[0])
            res["delay_beacons"].append(k + 1)
        elif label:
            res["FN"] += 1
        elif flagged:
            res["FP"] += 1
        else:
            res["TN"] += 1
    return res


def metrics(r):
    tp, fp, tn, fn = r["TP"], r["FP"], r["TN"], r["FN"]
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return precision, recall, f1, fpr


# ---------------------------------------------------------------- modes
def graded_run(args):
    rng = random.Random(args.seed)
    flows, approved = make_scenario(rng)
    r = score(flows, approved, args.cv_threshold, args.min_observations, args.use_allowlist,
              args.outlier_factor)
    precision, recall, f1, fpr = metrics(r)
    print(f"settings: cv_threshold={args.cv_threshold} min_observations={args.min_observations} "
          f"outlier_factor={args.outlier_factor} allowlist={'yes' if args.use_allowlist else 'no'}")
    print(f"SCENARIO_SEED {args.seed}")
    print("per traffic class (flagged / flows):")
    for kind in ["fixed", "jittered", "browsing", "api", "approved_update", "keepalive", "short"]:
        hit, total = r["per_kind"].get(kind, (0, 0))
        print(f"  {kind:<16} {hit}/{total}")
    print(f"fixed beacons detected: {r['per_kind']['fixed'][0]}/{r['per_kind']['fixed'][1]}")
    print(f"jittered beacons detected: {r['per_kind']['jittered'][0]}/{r['per_kind']['jittered'][1]}")
    print(f"TP={r['TP']} FP={r['FP']} TN={r['TN']} FN={r['FN']}")
    print(f"precision={precision:.3f} recall={recall:.3f} f1={f1:.3f} fpr={fpr:.3f}")
    if r["delays"]:
        print(f"detection delay: mean={statistics.mean(r['delays']):.1f}s "
              f"median={statistics.median(r['delays']):.1f}s "
              f"mean_beacons={statistics.mean(r['delay_beacons']):.1f}")
    ok = recall >= TARGET_RECALL and fpr <= TARGET_FPR
    print(f"VERDICT: {'PASS' if ok else 'FAIL'} "
          f"(targets: recall >= {TARGET_RECALL:.2f}, fpr <= {TARGET_FPR:.2f})")


def sweep(args):
    os.makedirs(args.outdir, exist_ok=True)
    seeds = [args.seed + i for i in range(args.runs)]
    thresholds = [round(0.05 * i, 2) for i in range(1, 13)]

    # E1: threshold x allowlist -> precision / recall / F1 / FPR / delay
    path1 = os.path.join(args.outdir, "threshold_sweep.csv")
    with open(path1, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["cv_threshold", "allowlist", "TP", "FP", "TN", "FN",
                    "precision", "recall", "f1", "fpr", "mean_delay_s"])
        for allow in (False, True):
            for th in thresholds:
                tot = {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "delays": []}
                for s in seeds:
                    flows, approved = make_scenario(random.Random(s))
                    r = score(flows, approved, th, args.min_observations, allow)
                    for k in ("TP", "FP", "TN", "FN"):
                        tot[k] += r[k]
                    tot["delays"] += r["delays"]
                p, rc, f1, fpr = metrics(tot)
                delay = statistics.mean(tot["delays"]) if tot["delays"] else ""
                w.writerow([th, "yes" if allow else "no", tot["TP"], tot["FP"], tot["TN"], tot["FN"],
                            f"{p:.3f}", f"{rc:.3f}", f"{f1:.3f}", f"{fpr:.3f}",
                            f"{delay:.1f}" if delay != "" else ""])

    # E2: beacon jitter x threshold -> detection rate (attack-intensity / evasion)
    path2 = os.path.join(args.outdir, "jitter_sweep.csv")
    jitters = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8]
    with open(path2, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["jitter"] + [f"th_{t}" for t in (0.15, 0.25, 0.35, 0.45)] + ["mean_cv"])
        for j in jitters:
            row, cvs = [j], []
            for th in (0.15, 0.25, 0.35, 0.45):
                hit = total = 0
                for s in seeds:
                    rng = random.Random(s * 1000 + int(j * 100))
                    for _ in range(10):
                        times = beacon_times(rng, rng.uniform(5, 60), j, 0)
                        e = classify(("a", "b", "1"), times, th, args.min_observations, set())
                        hit += e["decision"] == "suspicious"
                        total += 1
                        if th == 0.15:
                            cvs.append(e.get("coefficient_of_variation", float("nan")))
                row.append(f"{hit / total:.3f}")
            row.append(f"{statistics.mean(cvs):.3f}")
            w.writerow(row)

    # E3: min_observations -> delay vs. false positives (threshold 0.35, allowlist on)
    path3 = os.path.join(args.outdir, "min_obs_sweep.csv")
    with open(path3, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["min_observations", "recall", "fpr", "mean_delay_s", "mean_delay_beacons"])
        for m in (3, 5, 8, 10, 15, 20):
            tot = {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "delays": [], "delay_beacons": []}
            for s in seeds:
                flows, approved = make_scenario(random.Random(s))
                r = score(flows, approved, 0.35, m, True)
                for k in ("TP", "FP", "TN", "FN"):
                    tot[k] += r[k]
                tot["delays"] += r["delays"]
                tot["delay_beacons"] += r["delay_beacons"]
            _, rc, _, fpr = metrics(tot)
            w.writerow([m, f"{rc:.3f}", f"{fpr:.3f}",
                        f"{statistics.mean(tot['delays']):.1f}",
                        f"{statistics.mean(tot['delay_beacons']):.1f}"])
    # E4: missed check-ins -> detection with plain vs. outlier-trimmed CV
    path4 = os.path.join(args.outdir, "missed_checkin_sweep.csv")
    with open(path4, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["miss_rate", "detected_plain_cv", "detected_trimmed_cv"])
        for miss in (0.0, 0.02, 0.05, 0.08, 0.10, 0.15):
            hits = {0: 0, 3.0: 0}
            total = 0
            for s in seeds:
                rng = random.Random(s * 7 + int(miss * 1000))
                for _ in range(10):
                    times = beacon_times(rng, rng.uniform(5, 60), 0.0, 0, miss)
                    total += 1
                    for fac in hits:
                        e = classify(("a", "b", "1"), times, 0.35, args.min_observations, set(), fac)
                        hits[fac] += e["decision"] == "suspicious"
            w.writerow([miss, f"{hits[0] / total:.3f}", f"{hits[3.0] / total:.3f}"])
    print(f"wrote {path1}, {path2}, {path3}, {path4} ({args.runs} scenarios each)")


def main():
    parser = argparse.ArgumentParser(description="Score detector settings on a labelled scenario")
    parser.add_argument("--cv-threshold", type=float, default=DEFAULTS["cv_threshold"])
    parser.add_argument("--min-observations", type=int, default=DEFAULTS["min_observations"])
    parser.add_argument("--outlier-factor", type=float, default=DEFAULTS["outlier_factor"],
                        help="as in detect.py (0 = plain CV)")
    parser.add_argument("--use-allowlist", action="store_true",
                        help="treat the scenario's approved services as allow-listed")
    parser.add_argument("--seed", type=int, default=STUDENT_SEED, help="scenario seed")
    parser.add_argument("--sweep", action="store_true", help="run the experiment sweeps instead")
    parser.add_argument("--runs", type=int, default=20, help="scenarios per sweep point")
    parser.add_argument("--outdir", default="results")
    args = parser.parse_args()
    if args.sweep:
        sweep(args)
    else:
        graded_run(args)


if __name__ == "__main__":
    main()
