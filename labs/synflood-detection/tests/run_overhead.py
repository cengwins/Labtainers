#!/usr/bin/env python3
"""Matched detector-off controls using fixed evaluation seeds and schedules."""
import argparse
import fcntl
import json
from pathlib import Path
from experiment import run_trial, dump


def main():
    experiment_lock = open("/tmp/synflood-full-evaluation.lock", "w")
    fcntl.flock(experiment_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evaluation", type=Path)
    args = parser.parse_args()
    root = args.evaluation.resolve()
    if json.loads((root / "progress.json").read_text()).get("status") != "complete":
        raise SystemExit("Complete the main evaluation before overhead controls")
    schedule = json.loads((root / "schedule.json").read_text())
    model = json.loads((root / "frozen-model.json").read_text())["model"]
    results = []
    for pattern, rate in (("steady", 0), ("burst", 0), ("steady", 200)):
        chosen = next(row for row in schedule["evaluation"] if row["pattern"] == pattern
                      and row["rate"] == rate and not row["impaired"])
        original = root / chosen["id"]
        output = root / ("overhead-off-" + pattern + "-" + str(rate))
        if not (output / "manifest.json").exists():
            print("OVERHEAD CONTROL " + output.name, flush=True)
            run_trial(output, duration=120, pattern=pattern, syn_rate=rate,
                      seed=chosen["seed"], attack_start=30, attack_duration=60,
                      live=False, model=model)
        on = json.loads((original / "observer-resources.json").read_text())
        off = json.loads((output / "observer-resources.json").read_text())
        on_http = json.loads((original / "benign-summary.json").read_text())
        off_http = json.loads((output / "benign-summary.json").read_text())
        results.append({"pattern": pattern, "syn_rate": rate, "seed": chosen["seed"],
                        "on_trial": chosen["id"], "off_trial": output.name,
                        "on": on, "off": off,
                        "cpu_seconds_delta": on["cpu_seconds"] - off["cpu_seconds"],
                        "rss_kib_delta": on["max_rss_kib"] - off["max_rss_kib"],
                        "on_http": on_http, "off_http": off_http})
    dump(root / "overhead-summary.json", {"pairs": results,
        "scope": "Three paired exploratory controls; shared-host effects and scheduling noise remain"})


if __name__ == "__main__":
    main()

