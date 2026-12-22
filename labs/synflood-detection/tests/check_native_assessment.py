#!/usr/bin/env python3
"""Run native checkwork and inspect its actual per-goal JSON, not its exit alone."""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

LAB = Path(__file__).resolve().parents[1]
GOALS = ("reachability_verified", "attack_reproduced", "detection_verified", "benign_discrimination",
         "defense_verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--framework-python", default=sys.executable)
    parser.add_argument("--expect", choices=("pass", "fail"), default="pass")
    args = parser.parse_args()
    lock = open("/tmp/synflood-full-evaluation.lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    repo = LAB.parents[1]
    out = args.output.resolve()
    if out.exists():
        raise SystemExit("Use a new output filename to preserve earlier assessment evidence")
    out.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["LABTAINER_DIR"] = str(repo)
    env["PATH"] = ":".join((str(repo / "scripts/labtainer-student/bin"),
                              str(repo / "scripts/designer/bin"), env["PATH"]))
    cwd = repo / "scripts/labtainer-student"
    command = [args.framework_python, str(cwd / "bin/checkwork"), "synflood-detection"]
    result = subprocess.run(command, cwd=cwd, env=env, text=True, capture_output=True, timeout=1200)
    out.with_name(out.stem + ".checkwork.stdout.txt").write_text(result.stdout)
    out.with_name(out.stem + ".checkwork.stderr.txt").write_text(result.stderr)
    print(result.stdout, end="", flush=True)
    if result.returncode:
        raise RuntimeError("Native checkwork failed; inspect stdout/stderr")
    raw = out.with_name(out.stem + "-raw-grades.json")
    subprocess.run(["docker", "cp", "synflood-detection-igrader:/home/instructor/synflood-detection.grades.json",
                    str(raw)], check=True, capture_output=True, timeout=30)
    records = [r for r in json.loads(raw.read_text()).values()
               if all(k in r.get("grades", {}) for k in GOALS)]
    if len(records) != 1 or any(type(records[0]["grades"][k]) is not bool for k in GOALS):
        raise RuntimeError("Native result does not contain exactly one complete five-goal record")
    record = records[0]
    # Native checkwork disables watermark enforcement and leaves both fields {}.
    # Apply its real identity rules; do not claim that an omitted watermark was checked.
    watermark_checked = isinstance(record.get("actualwatermark"),str) and bool(record["actualwatermark"])
    identity_ok = (record.get("firstlevelzip") == {} and record.get("secondlevelzip") == {}
                   and record.get("actualwatermark") == record.get("expectedwatermark"))
    if not identity_ok:
        raise RuntimeError("Native artifact identity/watermark checks failed")
    goals = {k: record["grades"][k] for k in GOALS}
    passed = all(goals.values())
    matched = passed if args.expect == "pass" else not any(goals.values())
    receipt = {"time_utc": datetime.now(timezone.utc).isoformat(), "passed": passed,
               "goals": goals, "expected": args.expect, "expectation_met": matched,
               "framework": "Native Labtainers checkwork / grader container",
               "artifact_identity_validated": identity_ok,
               "watermark_checked": bool(watermark_checked),
               "raw_grades_sha256": hashlib.sha256(raw.read_bytes()).hexdigest(),
               "process_returncode": result.returncode}
    out.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))
    if not matched:
        raise SystemExit("Native goal results did not match the expected evidence state")


if __name__ == "__main__":
    main()
