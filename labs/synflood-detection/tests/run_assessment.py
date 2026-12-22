#!/usr/bin/env python3
"""Generate and publish four independently replayable Labtainers assessment cases."""
import argparse
import fcntl
import json
from pathlib import Path

from experiment import run_trial, execute, run, config
from run_defense import run_defense


def publish(root):
    execute("monitor", "mkdir", "-p", "/home/ubuntu/.local/result/assessment")
    for name in ("baseline", "burst", "mixed", "defense"):
        run("docker", "cp", str(root / name),
            "synflood-detection.monitor.student:/home/ubuntu/.local/result/assessment/")
    execute("monitor", "chown", "-R", "ubuntu:ubuntu", "/home/ubuntu/.local/result/assessment")


def main():
    experiment_lock = open("/tmp/synflood-full-evaluation.lock", "w")
    try:
        fcntl.flock(experiment_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Another lab experiment/evaluation is active; wait for it to finish.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--publish-existing", action="store_true")
    parser.add_argument("--rule", type=Path, help="Use this host file instead of the monitor's ~/student_rule.py")
    args = parser.parse_args()
    root = args.output.resolve()
    if not args.publish_existing:
        root.mkdir(parents=True, exist_ok=False)
        model = json.loads((Path(__file__).resolve().parents[1] /
                            "instr_config/assessment-model.json").read_text())
        instance = config()
        for name, duration, pattern, syn_rate in (
                ("baseline", 12, "steady", 0), ("burst", 120, "burst", 0),
                ("mixed", 12, "steady", 200)):
            print("ASSESSMENT CASE " + name, flush=True)
            run_trial(root / name, duration=duration, pattern=pattern,
                syn_rate=syn_rate, seed=instance["workload_seed"] + 9000,
                attack_start=3, attack_duration=6, model=model)
        print("ASSESSMENT CASE defense", flush=True)
        run_defense(root / "defense", args.rule)
    publish(root)
    print("Evidence published to monitor; run checkwork synflood-detection.")


if __name__ == "__main__":
    main()

