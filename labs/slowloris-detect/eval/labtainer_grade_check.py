#!/usr/bin/env python3
"""Replay lab artifacts through Labtainers' result and goal parsers.

This does not start containers and does not write into an active lab's .tmp
directory. It checks 1,000 framework seeds, then grades recorded and altered logs
with the result tags and goal expressions in instr_config.
"""

import logging
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "labtainer-student", "lab_bin"))
sys.path.insert(0, os.path.join(ROOT, "scripts", "labtainer-student", "bin"))
sys.path.insert(0, os.path.join(ROOT, "scripts", "labtainer-instructor", "assess_bin"))

import ParameterParser  # noqa: E402
import ResultParser  # noqa: E402
import evalBoolean  # noqa: E402
import labutils  # noqa: E402
from ParseStartConfig import ParseStartConfig  # noqa: E402

LAB = os.path.join(ROOT, "labs", "slowloris-detect")
LABNAME = "slowloris-detect"
CONTAINERS = [
    "slowloris-detect.attacker.student",
    "slowloris-detect.benign-gen.student",
    "slowloris-detect.victim.student",
    "slowloris-detect.monitor.student",
    "slowloris-detect.haproxy.student",
    "slowloris-detect.backend1.student",
    "slowloris-detect.backend2.student",
    "slowloris-detect.backend3.student",
]


def logger():
    log = logging.getLogger("grade-check")
    log.handlers = []
    log.addHandler(logging.StreamHandler())
    log.setLevel(logging.ERROR)
    return log


def draw(seed, log):
    parser = ParameterParser.ParameterParser(
        None, None, seed, logger=log, lab="grade-check-not-a-live-lab")
    parser.ParseParameterConfig(os.path.join(LAB, "config", "parameter.config"))
    return dict(parser.paramlist)


def check_seeds(log):
    config = SimpleNamespace(default_registry="labtainers", test_registry="test")
    start = ParseStartConfig(os.path.join(LAB, "config", "start.config"), LABNAME, config, log)
    assert {c.full_name for c in start.containers.values()} == set(CONTAINERS)
    bounds = {
        "num_conn": (30, 90), "drip_sec": (10, 20), "ramp_sec": (1, 4),
        "victim_host": (10, 40), "attacker_host": (42, 80), "benign_host": (82, 120),
        "monitor_host": (122, 160), "proxy_host": (162, 200), "listen_port": (18080, 18090),
        "conc_limit": (8, 20), "slow_limit": (2, 4), "rate_limit": (30, 80),
        "log_stem": (1000, 9999), "balance_id": (0, 1), "backend_count": (2, 3),
    }
    combos = set()
    for index in range(1000):
        seed = labutils.GetLabSeed(start.lab_master_seed, "fixture%d@example.com" % index)
        row = draw(seed, log)
        for key, (low, high) in bounds.items():
            assert low <= int(row[key]) <= high, (index, key, row[key])
        assert len({row[k] for k in bounds if k.endswith("_host")}) == 5
        combos.add((row["balance_id"], row["backend_count"]))
    assert len(combos) == 4
    first, second = [labutils.GetLabSeed(start.lab_master_seed, email)
                     for email in ("student@example.com", "other.student@example.com")]
    assert draw(first, log) == draw(first, log)
    for key in ("listen_port", "log_stem"):
        assert draw(first, log)[key] != draw(second, log)[key]
    print("1,000 framework seeds: disjoint host addresses, valid bounds, all four proxy settings")


def load_goals():
    goals = {}
    with open(os.path.join(LAB, "instr_config", "goals.config")) as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line or "boolean" not in line:
                continue
            key, value = line.split("=", 1)
            goals[key.strip()] = value.split(":", 1)[1].strip()
    return goals


def load_results():
    rows = []
    with open(os.path.join(LAB, "instr_config", "results.config")) as fh:
        for raw in fh:
            line = raw.strip()
            if line and not line.startswith("#"):
                rows.append(line)
    return rows


SAVED = Path(LAB) / "eval/saved/labtainer-2026-12-16"
GOOD = {key: (SAVED / key.replace("/", "-")).read_text() for key in (
    "slowloris-detect.attacker.student/slowloris.log",
    "slowloris-detect.benign-gen.student/benign.log",
    "slowloris-detect.victim.student/detector.summary",
    "slowloris-detect.victim.student/mitigation.log",
)}


def grade(files, log):
    with tempfile.TemporaryDirectory(prefix="slowloris-grade-") as root:
        student = os.path.join(root, "submission")
        victim = "slowloris-detect.victim.student"
        os.makedirs(os.path.join(student, victim))
        for rel, text in files.items():
            path = os.path.join(student, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        subprocess.run([os.path.join(LAB, "instr_config", "pregrade.sh"),
                        root, "submission/" + victim], check=True)
        tags = {}
        for line in load_results():
            ResultParser.handleConfigFileLine(
                LABNAME, line, tags, student, CONTAINERS, None, log, {}, {})
        return tags


def expect(goals, tags, name, wanted, log):
    known = list(tags) + list(goals)
    value = evalBoolean.evaluate_boolean_expression(goals[name], tags, log, known)
    print("  %-22s %s (want %s)" % (name, value, wanted))
    if value is not wanted:
        raise SystemExit("goal %s was %s, want %s" % (name, value, wanted))


def main():
    log = logger()
    check_seeds(log)
    goals = load_goals()
    assert len(goals) == 5
    good = grade(GOOD, log)
    print("good artifact:")
    for name in goals:
        expect(goals, good, name, True, log)

    summary = GOOD["slowloris-detect.victim.student/detector.summary"]
    benign = GOOD["slowloris-detect.benign-gen.student/benign.log"]
    flagged = grade(_replace(GOOD, "detector.summary", summary +
                    "2026-12-16 08:57:52 DETECTOR DETECTED SLOWLORIS role=benign src=172.25.0.112\n"), log)
    print("benign source also detected:")
    expect(goals, flagged, "low_false_positives", False, log)
    expect(goals, flagged, "detector_fires", True, log)

    late = _replace(GOOD, "detector.summary", summary.replace("delay=4.0s", "delay=90.0s"))
    print("detection outside the window:")
    expect(goals, grade(late, log), "detector_fires", False, log)

    missed = _replace(GOOD, "detector.summary", summary.replace("role=attacker", "role=other"))
    print("attacker not detected:")
    expect(goals, grade(missed, log), "detector_fires", False, log)
    expect(goals, grade(missed, log), "custom_code_executed", True, log)

    lines = benign.splitlines(True)
    reversed_phases = _replace(GOOD, "benign.log", "".join(lines[5:10] + lines[:5] + lines[10:]))
    print("during recorded before baseline:")
    expect(goals, grade(reversed_phases, log), "attack_effective", False, log)

    thin = _replace(GOOD, "benign.log", benign.replace("(0/6)", "(0/5)"))
    print("thin sample:")
    expect(goals, grade(thin, log), "attack_effective", False, log)

    failed_fix = _replace(GOOD, "mitigation.log", "MITIGATION_FAILED\n")
    print("mitigation failed:")
    expect(goals, grade(failed_fix, log), "mitigation_restores", False, log)

    partial = _replace(
        GOOD, "benign.log",
        GOOD["slowloris-detect.benign-gen.student/benign.log"].replace(
            "RESULT phase=after slow_verdict=OK", "RESULT phase=after slow_verdict=DEGRADED"))
    print("honest-slow did not recover:")
    expect(goals, grade(partial, log), "mitigation_restores", False, log)
    print("degradation is independent of recovery:")
    before = grade(_replace(GOOD, "benign.log", "".join(lines[:10])), log)
    expect(goals, before, "attack_effective", True, log)
    expect(goals, before, "mitigation_restores", False, log)
    print("prior successes cannot mask a later failure:")
    for name, text in [
        ("benign.log", benign + benign.replace("2026-12-16", "2026-12-17")),
        ("benign.log", benign + "".join(lines[10:]).replace("slow_verdict=OK", "slow_verdict=DEGRADED")),
        ("benign.log", benign.replace("08:57:50", "08:57:45")),
        ("benign.log", benign.replace("stem=4951", "stem=1111", 1)),
        ("mitigation.log", "MITIGATION_VERIFIED\nMITIGATION_FAILED\n"),
        ("detector.summary", summary.replace("MITIGATION_VERIFIED", "MITIGATION_FAILED")),
        ("detector.summary", summary.replace("08:57:44", "08:56:44")),
    ]:
        expect(goals, grade(_replace(GOOD, name, text), log), "mitigation_restores", False, log)

    empty = grade({}, log)
    print("no artifacts:")
    for name in goals:
        expect(goals, empty, name, False, log)
    print("LABTAINER GRADE CHECK PASSED")


def _replace(base, leaf, text):
    out = dict(base)
    for key in base:
        if key.endswith("/" + leaf) or key.endswith(leaf):
            out[key] = text
    return out


if __name__ == "__main__":
    main()
