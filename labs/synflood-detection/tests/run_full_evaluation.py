#!/usr/bin/env python3
"""Run the proposal's 10 calibration + 50 held-out 120-second trials."""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
from pathlib import Path
import random
import time

from experiment import run_trial, config, dump
from evaluate import calibrate, summarize

CONDITIONS = [(pattern, rate, False) for pattern in ("steady", "burst")
              for rate in (0, 50, 200, 500)]
CONDITIONS += [(pattern, 0, True) for pattern in ("steady", "burst")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    instance = config()
    seed = instance["workload_seed"]
    state_file = root / "progress.json"
    schedule_file = root / "schedule.json"
    if schedule_file.exists():
        schedule = json.loads(schedule_file.read_text())
        if schedule["instance"] != instance:
            raise RuntimeError("Cannot resume evaluation under a different instance")
    else:
        calibration = [{"pattern": p, "rate": r, "impaired": i, "seed": seed + n,
                        "id": "cal-%02d-%s-%d-%s" % (n, p, r, "impaired" if i else "normal")}
                       for n, (p, r, i) in enumerate(CONDITIONS)]
        evaluation = [{"pattern": p, "rate": r, "impaired": i,
                       "seed": seed + 1000 + n * 10 + repetition,
                       "id": "eval-%02d-%s-%d-%s-r%d" % (n, p, r, "impaired" if i else "normal", repetition)}
                      for n, (p, r, i) in enumerate(CONDITIONS) for repetition in range(1, 6)]
        random.Random(seed).shuffle(calibration)
        random.Random(seed + 1).shuffle(evaluation)
        schedule = {"instance": instance, "calibration": calibration, "evaluation": evaluation,
                    "duration_seconds": 120, "attack_seconds": [30, 90],
                    "repetitions_per_condition": 5, "created_utc": datetime.now(timezone.utc).isoformat()}
        dump(schedule_file, schedule)
    with open("/tmp/synflood-full-evaluation.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        completed = []
        for phase in ("calibration", "evaluation"):
            if phase == "evaluation":
                calibration_paths = [root / row["id"] for row in schedule["calibration"]]
                selection = calibrate(calibration_paths)
                frozen_file = root / "frozen-model.json"
                if frozen_file.exists() and json.loads(frozen_file.read_text()) != selection:
                    raise RuntimeError("Frozen calibration changed after evaluation started")
                dump(frozen_file, selection)
                model = selection["model"]
                print("FROZEN MODEL " + json.dumps(model), flush=True)
            else:
                model = {"rate": 20, "unresolved": .8, "baseline_rate": 20}
            for item in schedule[phase]:
                folder = root / item["id"]
                manifest_file = folder / "manifest.json"
                if manifest_file.exists() and json.loads(manifest_file.read_text()).get("status") == "valid":
                    completed.append(item["id"])
                    continue
                if folder.exists():
                    # Preserve failed evidence and use a new attempt directory.
                    attempt = 1
                    while (root / (item["id"] + "-failed-%d" % attempt)).exists():
                        attempt += 1
                    destination = root / (item["id"] + "-failed-%d" % attempt)
                    if folder.resolve().parent != root or destination.resolve().parent != root:
                        raise RuntimeError("Unsafe retry evidence path")
                    folder.rename(destination)
                dump(state_file, {"status": "running", "phase": phase, "trial": item,
                                  "completed": completed, "updated_utc": datetime.now(timezone.utc).isoformat()})
                print("START " + item["id"], flush=True)
                started = time.time()
                try:
                    run_trial(folder, duration=120, pattern=item["pattern"],
                        syn_rate=item["rate"], impaired=item["impaired"],
                        seed=item["seed"], attack_start=30, attack_duration=60, model=model)
                except Exception as error:
                    dump(state_file, {"status": "failed", "phase": phase, "trial": item,
                                      "completed": completed, "error": str(error)})
                    raise
                completed.append(item["id"])
                with (root / "trial-log.jsonl").open("a") as log:
                    log.write(json.dumps({"id": item["id"], "phase": phase, "status": "valid",
                                          "wall_seconds": time.time() - started}) + "\n")
                print("DONE " + item["id"] + " (%d/%d)" % (len(completed), 60), flush=True)
        trials = [root / row["id"] for row in schedule["evaluation"]]
        summary = summarize(trials, model)
        summary["schedule_sha256"] = hashlib.sha256(schedule_file.read_bytes()).hexdigest()
        summary["frozen_model_sha256"] = hashlib.sha256((root / "frozen-model.json").read_bytes()).hexdigest()
        dump(root / "evaluation-summary.json", summary)
        dump(state_file, {"status": "complete", "completed_trials": 60,
                          "calibration_trials": 10, "evaluation_trials": 50,
                          "completed": completed})
        print("EVALUATION COMPLETE " + json.dumps({"rate": summary["rate"],
                                                  "handshake": summary["handshake"]}), flush=True)


if __name__ == "__main__":
    main()

