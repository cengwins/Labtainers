#!/usr/bin/env python3
"""Labtainers calls this hook per extracted container, before results.config.

Reduce timestamped records to facts about ONE attempt. The student-specific
file stem is stable across retries, so it is not an attempt identifier.
"""
from datetime import datetime, timedelta
from pathlib import Path
import re
import sys


def records(path, source):
    if not path.is_file():
        return []
    events = []
    for line in path.read_text(errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            stamp = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return []
        prefix = " " + source + " "
        if not line[19:].startswith(prefix) or (events and stamp < events[-1][0]):
            return []
        events.append((stamp, line[19 + len(prefix):]))
    return events


def field(text, name):
    match = re.search(r"(?:^| )" + name + r"=(\S+)", text)
    return match[1] if match else None


def measured(events, phase, expected):
    """Require one complete phase with matching counts and all three verdicts."""
    if len(events) != 5 or not events[1][1].startswith("done phase=" + phase + " "):
        return False
    match = re.search(r"fast_success_rate=\S+ \((\d+)/(\d+)\) "
                      r"slow_success_rate=\S+ \((\d+)/(\d+)\)", events[1][1])
    if not match:
        return False
    fast, nf, slow, ns = map(int, match.groups())
    if nf < 10 or ns < 6 or fast > nf or slow > ns:
        return False

    def verdict(ok, total):
        return "OK" if ok * 100 >= total * 60 else "DEGRADED"

    values = [verdict(fast + slow, nf + ns), verdict(fast, nf), verdict(slow, ns)]
    for (_, line), key, value in zip(events[2:], ("verdict", "fast_verdict", "slow_verdict"), values):
        if line != "RESULT phase=%s %s=%s" % (phase, key, value):
            return False
    return values[0] == expected and (expected != "OK" or values[1:] == ["OK", "OK"])


def facts(victim):
    base = victim.parent
    clients = records(base / "slowloris-detect.benign-gen.student/benign.log", "BENIGN")
    phases = {}
    for event in clients:
        line = event[1]
        phase = field(line, "phase")
        if line.startswith("start phase="):
            if phase == "baseline":
                phases.clear()
            if phase == "during":
                phases.pop("after", None)
            phases[phase] = []
        if phase in phases:
            phases[phase].append(event)

    baseline, during, after = [phases.get(p, []) for p in ("baseline", "during", "after")]
    if not baseline or not during or baseline[-1][0] > during[0][0]:
        return
    start = baseline[0][0]
    end = start + timedelta(hours=1)
    target = field(baseline[0][1], "target")
    if not target or target != field(during[0][1], "target") or during[-1][0] > end:
        return
    if not measured(baseline, "baseline", "OK"):
        return
    stem = field(baseline[1][1], "stem")
    if not stem or len(during) < 2 or field(during[1][1], "stem") != stem:
        return
    yield "baseline_ok"
    if measured(during, "during", "DEGRADED"):
        yield "during_degraded"

    runs = records(base / "slowloris-detect.attacker.student/slowloris.log", "SLOWLORIS")
    starts = [(t, line) for t, line in runs if line.startswith("start ")]
    if starts and baseline[-1][0] <= starts[-1][0] <= during[0][0] and field(starts[-1][1], "target") == target:
        yield "attack_started"

    events = records(victim / "detector.summary", "DETECTOR")
    if not events or not events[0][1].startswith("start watching "):
        return
    if field(events[0][1], "victim") != target or not during[-1][0] <= events[0][0] <= events[-1][0] <= end:
        return
    if any(line.startswith("start ") for _, line in events[1:]):
        return
    yield "detector_started"
    detected = verified = None
    for stamp, line in events[1:]:
        if line.startswith("DETECTED SLOWLORIS role=attacker "):
            delay = re.fullmatch(r"(\d+(?:\.\d+)?)s", field(line, "detection_delay") or "")
            if (delay and float(delay[1]) <= 60 and field(line, "detection_within_window") == "yes"
                    and field(line, "origin") in ("seeded", "observed")):
                detected = stamp
                yield "detected_in_window"
        elif line.startswith("BENIGN role=benign "):
            yield "benign_labelled"
        elif line.startswith("DETECTED SLOWLORIS role=benign "):
            yield "flagged_benign"
        elif line.startswith("MITIGATION_FAILED"):
            verified = None
        elif (line.startswith("MITIGATION_VERIFIED ") and detected
              and field(line, "port") == target.rsplit(":", 1)[-1]):
            verified = stamp

    marker = victim / "mitigation.log"
    if not verified or not marker.is_file() or marker.read_text().strip() != "MITIGATION_VERIFIED":
        return
    yield "verified"
    if (after and verified <= after[0][0] <= after[-1][0] <= end
            and field(after[0][1], "target") == target and measured(after, "after", "OK")
            and field(after[1][1], "stem") == stem):
        yield "recovered"


if __name__ == "__main__":
    home = Path(sys.argv[1]) / sys.argv[2]
    if home.name == "slowloris-detect.victim.student":
        output = home / "assessment.txt"
        if output.exists() or output.is_symlink():
            output.unlink()
        result = sorted(set(facts(home)))
        output.write_text("".join("PASS %s\n" % name for name in result))
