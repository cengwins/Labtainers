#!/usr/bin/env python3
"""Worker-pool model of slowloris-detect. Not an appliance measurement.

Writes results.csv with deterministic predictions:
  * the attack fills every worker while N >= MaxRequestWorkers
  * the per-IP cap frees workers and legitimate success returns
  * the detector flags a source only when aged incomplete sockets
    reach conc_threshold

Run on a Labtainers host and replace this file's CSV via sweep.py
before treating any number as measured.
"""

from __future__ import print_function

import csv
import os

WORKERS = 28
CAP = 12
SLOW_POOL = 6
FAST_POOL = 3
HONEST_HEADER_S = 7.5
GOOD_CONC = 12
GOOD_SLOW = 3
# Placeholder labels for the model. The lab uses randomized SLNET octets.
ATTACKER = "172.25.1.20"
BENIGN = "172.25.1.30"


def success_when(free_workers, want):
    if free_workers <= 0 or want <= 0:
        return 0.0
    if free_workers >= want:
        return 100.0
    return round(100.0 * free_workers / float(want), 1)


def labels(n_conn, conc, slow_seconds):
    attack_aged = n_conn if slow_seconds < 10**6 else 0
    # Honest sockets are incomplete only for HONEST_HEADER_S.
    benign_aged = SLOW_POOL if slow_seconds < HONEST_HEADER_S else 0
    detected = int(attack_aged >= conc)
    flagged_benign = int(benign_aged >= conc)
    delay = slow_seconds if detected else ""
    return detected, flagged_benign, delay


def rows_for(name, n_conn, drip, conc, slow_seconds):
    detected, flagged, delay = labels(n_conn, conc, slow_seconds)
    during_free = max(0, WORKERS - min(n_conn, WORKERS))
    after_free = max(0, WORKERS - min(CAP, n_conn))
    phases = {
        "baseline": WORKERS,
        "during": during_free,
        "after": after_free,
    }
    out = []
    for phase, free in phases.items():
        out.append({
            "run": name,
            "source": "worker_pool_model",
            "n_conn": n_conn,
            "drip_sec": drip,
            "phase": phase,
            "fast_rate": success_when(free, FAST_POOL),
            "slow_rate": success_when(free, SLOW_POOL),
            "detected_attacker": detected,
            "flagged_benign": flagged,
            "detection_delay_s": delay if phase != "baseline" else "",
        })
    return out


def main():
    all_rows = []
    for n_conn, drip in ((30, 10), (50, 15), (70, 12), (90, 20)):
        all_rows.extend(rows_for(
            "model_N%d_D%d" % (n_conn, drip), n_conn, drip, GOOD_CONC, GOOD_SLOW))
    all_rows.extend(rows_for("model_N40_lowthr", 40, 10, conc=4, slow_seconds=3))
    all_rows.extend(rows_for("model_N40_highthr", 40, 10, conc=100, slow_seconds=3))

    dest = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.csv")
    fields = ["run", "source", "n_conn", "drip_sec", "phase", "fast_rate",
              "slow_rate", "detected_attacker", "flagged_benign",
              "detection_delay_s"]
    with open(dest, "w") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in all_rows:
            writer.writerow(row)
    print("wrote %s (%d rows, source=worker_pool_model)" % (dest, len(all_rows)))


if __name__ == "__main__":
    main()
