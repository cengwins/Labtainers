#!/usr/bin/env python3
"""Metrics from the detector events. Writes ~/results/metrics.json.

Positive class: connection presented a revoked certificate. Excludes decision "error".
"""
import json
import math
import os
import sys

EVENTS = os.path.expanduser("~/alerts/events.jsonl")
OUT_DIR = os.path.expanduser("~/results")


def load_rows(path):
    rows = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return [r for r in rows
            if r.get("truth") in ("revoked", "valid") and r.get("decision") in ("accept", "reject")]


def ratio(num, den):
    return round(float(num) / den, 4) if den else None


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    rank = int(math.ceil(pct / 100.0 * len(ordered))) - 1
    return round(ordered[max(rank, 0)], 2)


def summarize(rows):
    tp = fp = tn = fn = 0
    rev_total = rev_accepted = blocked = ben_total = ben_ok = 0
    det_lat, conn_lat, hs_ms, ocsp_ms = [], [], [], []
    for r in rows:
        revoked = r["truth"] == "revoked"
        flagged = bool(r.get("flagged"))
        accepted = r["decision"] == "accept"
        if revoked and flagged:
            tp += 1
        elif revoked:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
        if revoked:
            rev_total += 1
            if accepted:
                rev_accepted += 1
            else:
                blocked += 1
        else:
            ben_total += 1
            if accepted:
                ben_ok += 1
        if flagged and r.get("detect_ts") is not None and r.get("event_ts") is not None:
            det_lat.append((r["detect_ts"] - r["event_ts"]) * 1000.0)
        if r.get("latency_ms") is not None:
            conn_lat.append(r["latency_ms"])
        if r.get("handshake_ms") is not None:
            hs_ms.append(r["handshake_ms"])
        if r.get("ocsp_ms") is not None:
            ocsp_ms.append(r["ocsp_ms"])
    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1 = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    return {
        "connections": len(rows),
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "precision": precision,
        "recall": recall,
        "F1": f1,
        "false_positive_rate": ratio(fp, fp + tn),
        "revoked_connections": rev_total,
        "revoked_accepted": rev_accepted,
        "revoked_acceptance_rate": ratio(rev_accepted, rev_total),
        "blocked_revoked": blocked,
        "valid_connections": ben_total,
        "valid_success_rate": ratio(ben_ok, ben_total),
        "detection_latency_ms_median": percentile(det_lat, 50),
        "detection_latency_ms_p95": percentile(det_lat, 95),
        "connection_latency_ms_median": percentile(conn_lat, 50),
        "connection_latency_ms_p95": percentile(conn_lat, 95),
        "handshake_ms_median": percentile(hs_ms, 50),
        "ocsp_check_ms_median": percentile(ocsp_ms, 50),
    }


def group(rows, key):
    buckets = {}
    for r in rows:
        buckets.setdefault(r.get(key, "unknown"), []).append(r)
    return dict((k, summarize(v)) for k, v in sorted(buckets.items()))


def print_table(title, table):
    print(title)
    cols = ["connections", "TP", "FP", "TN", "FN", "precision", "recall", "F1",
            "revoked_acceptance_rate", "valid_success_rate", "blocked_revoked",
            "detection_latency_ms_median", "connection_latency_ms_median"]
    print("  " + " | ".join(cols))
    for name, s in table.items():
        print("  %s: %s" % (name, " | ".join(str(s[c]) for c in cols)))


def main():
    if not os.path.exists(EVENTS):
        print("no events recorded yet: %s" % EVENTS)
        sys.exit(1)
    rows = load_rows(EVENTS)
    if not rows:
        print("no usable events (need decisions with truth labels)")
        sys.exit(1)
    result = {
        "overall": summarize(rows),
        "by_policy": group(rows, "policy"),
        "by_condition": group(rows, "condition"),
    }
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "metrics.json"), "w") as fh:
        json.dump(result, fh, indent=2)
    print_table("Overall", {"all": result["overall"]})
    print_table("By policy", result["by_policy"])
    print_table("By condition", result["by_condition"])
    print("written: %s" % os.path.join(OUT_DIR, "metrics.json"))


if __name__ == "__main__":
    main()
