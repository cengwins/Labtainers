#!/usr/bin/env python3
"""
evaluate.py - experimental evaluation for the scan-classify lab.

Replays a capture through a detector (the reference solution by default) and
compares its alerts with the ground truth:

  * positives  - every scan run recorded by scanner.py in scan_runs.csv
                 (or the answer key of an offline capture)
  * negatives  - benign sources (client.log, mgmt.log, or the offline key),
                 cut into time windows of --unit seconds in which they were active

A scan run is a true positive when at least one alert for its source is raised
between its first probe and --grace seconds after its last probe.  The type is
correct when the alerts in that interval carry the run's shape (and, for
vertical / horizontal runs, the right target host / port).  A benign window
with any alert for its source is a false positive.

Usage (experiment A, live capture with logs):
  evaluate.py --pcap expA.pcap --runs expA_runs.csv --benign expA_client.log expA_mgmt.log
Usage (offline captures with answer keys):
  evaluate.py --offline-dir offline_set/
Parameter sweep:
  evaluate.py ... --sweep          (prints one CSV line per parameter setting)
"""
import argparse
import csv
import glob
import importlib.util
import itertools
import os
import sys
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DETECTOR = os.path.join(HERE, "..", "solution", "detector.py")


def load_detector(path):
    spec = importlib.util.spec_from_file_location("detector", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_packets(pcap):
    """Read the capture once: list of (ts, src, dst, sport, dport, flags)."""
    from scapy.all import PcapReader, IP, TCP
    pk = []
    with PcapReader(pcap) as rd:
        for p in rd:
            if IP in p and TCP in p:
                pk.append((float(p.time), p[IP].src, p[IP].dst, p[TCP].sport, p[TCP].dport, int(p[TCP].flags)))
    return pk


def replay(det_mod, packets, params):
    args = SimpleNamespace(window=params["window"], long_window=params["long_window"],
                           vthresh=params["vthresh"], hthresh=params["hthresh"], fail=params["fail"])
    det = det_mod.Detector(args, os.devnull)
    det.emit = lambda ts, typ, src, dst, port, n, d=det: d.alerts.append(
        (ts, typ, src, dst, str(port), n, ts - d.first_probe.get(src, ts)))
    for p in packets:
        det.packet(*p)
    if packets:
        det.flush(packets[-1][0] + 1.0)
    return det.alerts


# --- ground truth -------------------------------------------------------------
def runs_from_csv(path):
    runs = []
    with open(path) as f:
        for r in csv.DictReader(f):
            runs.append(dict(src=r["src"], mode=r["mode"], label=r["label"], start=float(r["start"]),
                             end=float(r["end"]), host=r["first_host"], port=r["first_port"],
                             probes=int(r["probes"])))
    return runs


def benign_from_logs(paths):
    """{src: [timestamps of connection attempts]}"""
    act = {}
    for p in paths:
        with open(p) as f:
            for line in f:
                parts = line.strip().split(",")
                if len(parts) >= 3:
                    act.setdefault(parts[1], []).append(float(parts[0]))
    return act


def benign_from_packets(packets, benign_srcs):
    act = {}
    for ts, src, _d, _sp, _dp, fl in packets:
        if src in benign_srcs and fl & 0x02 and not fl & 0x10:
            act.setdefault(src, []).append(ts)
    return act


# --- scoring -----------------------------------------------------------------------
def score(alerts, runs, benign, unit, grace, t_lo=None, t_hi=None):
    tp = fn = typ_ok = 0
    delays = []
    per_run = []
    used = set()
    for r in runs:
        lo, hi = r["start"] - 1.0, r["end"] + grace
        m = [a for a in alerts if a[2] == r["src"] and lo <= a[0] <= hi]
        for a in m:
            used.add(id(a))
        if m:
            tp += 1
            delays.append(min(a[0] for a in m) - r["start"])
            types = {a[1] for a in m}
            if r["mode"] == "mixed":
                ok = "MIXED" in types
            elif r["mode"] == "vertical":
                ok = "MIXED" not in types and any(a[1] == "VERTICAL" and (r["host"] in ("", None) or a[3] == r["host"]) for a in m)
            else:
                ok = "MIXED" not in types and any(a[1] == "HORIZONTAL" and (r["port"] in ("", None) or a[4] == str(r["port"])) for a in m)
            typ_ok += ok
            per_run.append((r["label"], True, sorted(types), round(delays[-1], 1), ok))
        else:
            fn += 1
            per_run.append((r["label"], False, [], None, False))
    attackers = {r["src"] for r in runs}
    # alerts for an attacker outside any of its runs count as false positives
    stray = sum(1 for a in alerts if a[2] in attackers and id(a) not in used)

    fp = tn = 0
    fp_detail = {}
    for src, times in benign.items():
        times = sorted(t for t in times if (t_lo is None or t >= t_lo) and (t_hi is None or t <= t_hi))
        if not times:
            continue
        bins = sorted({int((t - times[0]) // unit) for t in times})
        src_alerts = [a[0] for a in alerts if a[2] == src]
        for b in bins:
            lo = times[0] + b * unit
            hit = any(lo <= t < lo + unit + 1 for t in src_alerts)
            if hit:
                fp += 1
                fp_detail[src] = fp_detail.get(src, 0) + 1
            else:
                tn += 1
    fp += stray
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return dict(TP=tp, FP=fp, TN=tn, FN=fn, precision=prec, recall=rec, F1=f1, FPR=fpr,
                type_acc=(typ_ok / tp if tp else 0.0),
                delay_median=(sorted(delays)[len(delays) // 2] if delays else None),
                delay_max=(max(delays) if delays else None),
                stray=stray, fp_detail=fp_detail, per_run=per_run)


def load_offline_set(directory):
    """offline_set/<name>.pcap + <name>.key (from gen_offline.py --key)."""
    sets = []
    for pcap in sorted(glob.glob(os.path.join(directory, "*.pcap"))):
        key = pcap[:-5] + ".key"
        runs, benign_srcs = [], set()
        with open(key) as f:
            for line in f:
                line = line.strip()
                if line.startswith("benign "):
                    benign_srcs.update(line.split()[1:])
                elif line and not line.startswith("scanners="):
                    parts = line.split()
                    runs.append(dict(src=parts[0], mode=parts[1], label=parts[1], host="", port="",
                                     start=float(parts[4].split("=")[1]), end=float(parts[5].split("=")[1]),
                                     probes=int(parts[2].split("=")[1])))
        sets.append((pcap, runs, benign_srcs))
    return sets


def fmt(m):
    d = "-" if m["delay_median"] is None else "%.1f" % m["delay_median"]
    return ("TP=%d FP=%d TN=%d FN=%d  precision=%.3f recall=%.3f F1=%.3f FPR=%.4f  "
            "type_acc=%.3f  delay_median=%ss" % (m["TP"], m["FP"], m["TN"], m["FN"], m["precision"],
                                                 m["recall"], m["F1"], m["FPR"], m["type_acc"], d))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--detector", default=DEFAULT_DETECTOR)
    ap.add_argument("--pcap")
    ap.add_argument("--runs")
    ap.add_argument("--benign", nargs="*", default=[])
    ap.add_argument("--offline-dir")
    ap.add_argument("--unit", type=float, default=30.0, help="benign time-window length (s)")
    ap.add_argument("--grace", type=float, default=35.0, help="seconds after a run in which alerts still count")
    ap.add_argument("--window", type=float, default=30)
    ap.add_argument("--long-window", type=float, default=300)
    ap.add_argument("--vthresh", type=int, default=15)
    ap.add_argument("--hthresh", type=int, default=10)
    ap.add_argument("--fail", type=float, default=0.6)
    ap.add_argument("--sweep", action="store_true")
    ap.add_argument("--per-run", action="store_true")
    a = ap.parse_args()

    det = load_detector(a.detector)
    base = dict(window=a.window, long_window=a.long_window, vthresh=a.vthresh, hthresh=a.hthresh, fail=a.fail)

    datasets = []
    if a.pcap:
        pk = load_packets(a.pcap)
        runs = runs_from_csv(a.runs)
        benign = benign_from_logs(a.benign)
        t_lo, t_hi = pk[0][0], pk[-1][0]
        datasets.append((a.pcap, pk, runs, benign, t_lo, t_hi))
    if a.offline_dir:
        for pcap, runs, bsrcs in load_offline_set(a.offline_dir):
            pk = load_packets(pcap)
            datasets.append((pcap, pk, runs, benign_from_packets(pk, bsrcs), None, None))

    def run_all(params):
        tot = None
        for name, pk, runs, benign, lo, hi in datasets:
            m = score(replay(det, pk, params), runs, benign, a.unit, max(a.grace, params["window"] + 5), lo, hi)
            if tot is None:
                tot = m
                tot["per_run"] = list(m["per_run"])
                tot["_delays"] = [x[3] for x in m["per_run"] if x[3] is not None]
                tot["_types"] = [m["type_acc"] * m["TP"]]
            else:
                for k in ("TP", "FP", "TN", "FN", "stray"):
                    tot[k] += m[k]
                tot["per_run"] += m["per_run"]
                tot["_delays"] += [x[3] for x in m["per_run"] if x[3] is not None]
                tot["_types"].append(m["type_acc"] * m["TP"])
        tp, fp, fn, tn = tot["TP"], tot["FP"], tot["FN"], tot["TN"]
        tot["precision"] = tp / (tp + fp) if tp + fp else 0.0
        tot["recall"] = tp / (tp + fn) if tp + fn else 0.0
        p, r = tot["precision"], tot["recall"]
        tot["F1"] = 2 * p * r / (p + r) if p + r else 0.0
        tot["FPR"] = fp / (fp + tn) if fp + tn else 0.0
        tot["type_acc"] = sum(tot["_types"]) / tp if tp else 0.0
        d = sorted(tot["_delays"])
        tot["delay_median"] = d[len(d) // 2] if d else None
        tot["delay_max"] = d[-1] if d else None
        return tot

    if not a.sweep:
        m = run_all(base)
        print(fmt(m))
        if m.get("fp_detail"):
            print("false positives by source:", m["fp_detail"])
        if a.per_run:
            for label, hit, types, delay, ok in m["per_run"]:
                print("  %-26s detected=%-5s types=%-24s delay=%-6s type_ok=%s"
                      % (label, hit, ",".join(types), delay, ok))
        return

    grid = {
        "window": [10, 30, 60, 120],
        "long_window": [0, 300],
        "vthresh": [5, 10, 15, 30],
        "hthresh": [5, 10, 20],
        "fail": [0.0, 0.3, 0.6, 0.9],
    }
    w = csv.writer(sys.stdout)
    w.writerow(list(grid) + ["TP", "FP", "TN", "FN", "precision", "recall", "F1", "FPR", "type_acc", "delay_median"])
    # one-factor-at-a-time around the default setting
    seen = set()
    for key, values in grid.items():
        for v in values:
            p = dict(base)
            p[key] = v
            t = tuple(p[k] for k in grid)
            if t in seen:
                continue
            seen.add(t)
            m = run_all(p)
            w.writerow([p[k] for k in grid] + [m["TP"], m["FP"], m["TN"], m["FN"], "%.3f" % m["precision"],
                                                "%.3f" % m["recall"], "%.3f" % m["F1"], "%.4f" % m["FPR"],
                                                "%.3f" % m["type_acc"],
                                                "" if m["delay_median"] is None else "%.1f" % m["delay_median"]])
            sys.stdout.flush()


if __name__ == "__main__":
    main()
