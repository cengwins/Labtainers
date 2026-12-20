#!/usr/bin/env python3
"""Replay the three installed experiments. Python standard library only."""
import gzip
import json
from collections import Counter
from math import ceil
from pathlib import Path
from statistics import mean, median
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "instr_config"))
import assess

PHASES = ("normal", "elevated", "comparison", "recovery")
RULES = {
    "installed": lambda e: e["alert"],
    "tolerance 0": lambda e: e["outgoing"] > e["incoming"],
    "fixed > 5": lambda e: e["outgoing"] > 5,
    "fixed > 6": lambda e: e["outgoing"] > 6,
}


def replay(name, scores, lags):
    with gzip.open(HERE / (name + ".json.gz"), "rt") as source:
        case = json.load(source)
    plan = case["plan"]
    phases = plan["phases"]
    logs = {n: v["work"] for n, v in case["nodes"].items()}
    logs["lb"] = case["lb"]
    audits = {n: v["audit"] for n, v in case["nodes"].items()}
    goals = assess.assess(case, case["number"], logs, audits, case["reports"])
    if not all(goals.values()):
        raise ValueError(f"{name} failed assessment: {goals}")

    # Reuse the grader's coverage and window checks. Keep the original
    # history across phase boundaries, even when scoring a single phase.
    events = {}
    for node, audit in audits.items():
        events[node] = assess.observations(node, audit, plan["run"], phases, logs[node])
        for e in events[node]:
            if e["direction"] == "O" and e["stamp"] >= phases["normal"][0]:
                if e["alert"] != (e["outgoing"] > e["incoming"] + 1):
                    raise ValueError(f"{name} {node} sequence {e['sequence']} has a wrong alert bit")

    logs["client"] = case["client"]
    successes = sum(c["status"] == 200 for c in case["client"])
    print(f"\n{name}  profile {case['number'] % 64}  {sum(goals.values())}/{len(goals)} goals"
          f"  HTTP 200 {successes}/{len(case['client'])}  skipped {case['completed']['skipped']}"
          f"  receipts {len(case['reports'])}")
    print("phase       node       I    O  peak O  repeats  alerts")
    for phase in PHASES:
        lo, hi = phases[phase]
        truth = assess.evaluate(logs, lo, hi)
        for node, rows in events.items():
            firsts = [w["first_extra_ns"] for w in truth["repeated_work"] if w["node"] == node]
            first = min(firsts, default=None)
            current = [e for e in rows if lo <= e["stamp"] < hi]
            outgoing = [e for e in current if e["direction"] == "O"]
            hits = [e for e in outgoing if e["alert"]]
            eligible = [e for e in outgoing if first is None or e["stamp"] >= first]
            peak = max((e["outgoing"] for e in eligible), default=0)
            print(f"{phase:11} {node:8} {len(current)-len(outgoing):4} {len(outgoing):4}"
                  f" {peak:7} {len(firsts):8} {len(hits):7}")

            # One classification per node and scored phase. A positive
            # requires a hit at or after the first independently verified extra.
            for rule, predicate in RULES.items():
                predicted = any(predicate(e) for e in eligible)
                if first is None:
                    scores[rule]["FP" if predicted else "TN"] += 1
                else:
                    scores[rule]["TP" if predicted else "FN"] += 1
            if phase == "comparison":
                lags.extend(e["at_ns"] - e["stamp"] for e in hits)
            if first is not None:
                for rule in ("installed", "tolerance 0"):
                    when = min((e["stamp"] for e in eligible if RULES[rule](e)), default=None)
                    delay = "miss" if when is None else f"{(when-first)/1e6:.3f} ms"
                    print(f"  {rule} first trigger delay {delay}")

    lo, hi = phases["drain"]
    print("Unscored drain alerts", sum(e["alert"] for rows in events.values()
                                      for e in rows if lo <= e["stamp"] < hi))


def main():
    scores = {rule: Counter() for rule in RULES}
    lags = []
    for name in ("installed-1", "installed-2", "cleanup"):
        replay(name, scores, lags)
    print("\nrule           TP   FP   TN   FN")
    for rule, counts in scores.items():
        print(f"{rule:13}", " ".join(f"{counts[k]:4}" for k in ("TP", "FP", "TN", "FN")))
    if lags:
        p95 = sorted(lags)[ceil(len(lags) * 0.95) - 1]
        print(f"\nKernel observation to Python audit across {len(lags)} comparison alerts"
              f"\nmedian {median(lags)/1e6:.3f} ms   p95 {p95/1e6:.3f} ms"
              f"   mean {mean(lags)/1e6:.3f} ms   max {max(lags)/1e6:.4f} ms")


if __name__ == "__main__":
    main()
