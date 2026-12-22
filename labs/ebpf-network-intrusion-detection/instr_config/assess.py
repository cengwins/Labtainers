"""Instructor-side checks for the most recent attempted exercise (Python 3.6+)."""
from collections import Counter
import json
import os
from pathlib import Path
import sys

# The grader uses isolated Python. Import only instructor-provided code.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_work import A, evaluate, require

LAB = "ebpf-network-intrusion-detection"
MGMT = {"a-blue": "10.10.2.11", "a-green": "10.10.2.12"}
SECOND = 1000000000
BUCKET = SECOND // 10


def timeline(number, plan, done, client):
    """Independently check the assigned workload against Labtainers' seed."""
    require(0 <= number <= 65536, "Invalid profile")
    rate = 5 if number & 2 else 4
    factor = 2 if number & 4 else 1.5
    paired = 20 if number & 16 else 15
    durations = [("warmup", 5), ("normal", 20 if number & 8 else 15),
                 ("elevated", paired), ("settle", 5), ("comparison", paired),
                 ("drain", 5), ("recovery", 20 if number & 32 else 15), ("finish", 5)]
    scheduled = 0
    start = plan["phases"]["warmup"][0]
    phases = {}
    for name, seconds in durations:
        end = start + seconds * SECOND
        phases[name] = [start, end]
        if name != "finish":
            scheduled += round(seconds * rate * (factor if name == "elevated" else 1))
        start = end
    require(plan["rate"] == rate and plan["multiplier"] == factor and phases == plan["phases"],
            "Plan differs from assigned profile")
    require(done["run"] == plan["run"] and done["ended_ns"] >= end and done["skipped"] >= 0
            and done["requests"] == len(client) and len(client) + done["skipped"] == scheduled,
            "Incomplete client run")
    for row in client:
        lo, hi = phases[row["phase"]]
        require(row["run"] == plan["run"] and row["phase"] != "finish"
                and lo <= row["start_ns"] < hi and row["start_ns"] <= row["end_ns"] <= done["ended_ns"],
                "Client request outside assigned interval")
    return phases


def observations(node, audit, run, phases, work):
    """Find a single attachment spanning the exercise and its idle checkpoint.

    Counters and sequences are cumulative. Check the prefix through the
    checkpoint, then reconcile only this exercise with the application.
    """
    begin = phases["warmup"][0]
    lo, hi = phases["finish"]
    head = None
    events = []
    expected = 0
    for row in audit:
        kind = row["kind"]
        if kind == "attached":
            head, events, expected = row, [], 0
            continue
        if head is None:
            continue
        require(row["attachment_id"] == head["attachment_id"] and row["node"] == node,
                "Mixed attachments on " + node)
        if kind == "checkpoint":
            if row["run"] != run or not lo + SECOND <= row["sampled_ns"] < hi:
                continue
            require(head["node"] == node and head["at_ns"] <= begin and row["lost"] == 0
                    and row["observed"] == expected, "No continuous coverage on " + node)
            require((head["bucket_ms"], head["buckets"], head["k"], head["tolerance"], head["quiet_ns"])
                    == (100, 10, 1, 1, 2 * SECOND), "Unexpected detector settings")
            require(events and all(e["stamp"] <= row["sampled_ns"] for e in events),
                    "Missing observations or event beyond checkpoint")
            counts = Counter(r["event"] for r in work)
            require(Counter(e["direction"] for e in events) ==
                    {"I": counts["plan"], "O": counts["attempt"]}, "Socket/work counts differ on " + node)
            return events
        if kind in ("incomplete", "detached"):
            head = None
            continue
        require(kind == "observation" and row["sequence"] == expected, "Audit gap on " + node)
        expected += 1
        stamp = head["start_ns"] + row["elapsed_ns"]
        if stamp < begin:
            continue
        # The first warmup request publishes the ID after its initial read.
        require(stamp < phases["normal"][0] or row["run"] == run, "Stale event on " + node)
        require(row["direction"] in ("I", "O") and not row["expired"], "Unusable observation")
        events.append(dict(row, stamp=stamp))
    raise ValueError("Missing end-of-run checkpoint on " + node)


def verify_windows(events, scoring_start):
    """Replay with absolute bucket numbers. Earlier traffic expires during warmup."""
    counts = Counter()
    latest = 0
    for event in events:
        bucket = event["elapsed_ns"] // BUCKET
        latest = max(latest, bucket)
        require(latest == event["latest"] and latest - bucket < 10, "Invalid bucket history")
        counts[bucket, event["direction"]] += 1
        if event["direction"] == "I":
            require(not event["alert"], "Alert on incoming event")
            continue
        if event["stamp"] < scoring_start:
            continue
        window = range(max(0, latest - 9), latest + 1)
        incoming = sum(counts[b, "I"] for b in window)
        outgoing = sum(counts[b, "O"] for b in window)
        require((event["incoming"], event["outgoing"]) == (incoming, outgoing),
                "Window counts disagree with socket audit")


def delivered(events, receipts, run, first, end):
    """Only an actual opening after the first verified repeat earns credit."""
    last = None
    for event in events:
        if not event["alert"] or event["run"] != run:
            continue
        t = event["stamp"]
        opening = last is None or t - last >= 2 * SECOND
        last = max(last or 0, t)
        if not (opening and first <= t < end):
            continue
        for receipt in receipts:
            report = receipt.get("report")
            if not isinstance(report, dict) or report.get("type") != "incident_opened":
                continue
            keys = ("node", "run", "attachment_id", "sequence", "elapsed_ns", "incoming", "outgoing")
            if (receipt.get("from") == MGMT[event["node"]]
                    and all(report.get(k) == event[k] for k in keys)):
                return True
    return False


def assess(payload, number, logs, audits, receipts, port=8080):
    plan = payload["plan"]
    run = plan["run"]
    phases = timeline(number, plan, payload["completed"], payload["client"])
    logs = {name: [r for r in logs[name] if r["run"] == run] for name in (*A, "lb")}
    logs["client"] = payload["client"]
    all_work = evaluate(logs, port=port)
    truth = {key: evaluate(logs, *phases[key], port=port)
             for key in ("normal", "elevated", "comparison", "recovery")}
    case = truth["comparison"]
    require(all_work["repeated_work"] == case["repeated_work"], "Extra reads outside comparison")

    events = {}
    for node in A:
        events[node] = observations(node, audits[node], run, phases, logs[node])
        verify_windows(events[node], phases["normal"][0])

    def alerts(phase):
        lo, hi = phases[phase]
        return [r for rows in events.values() for r in rows if r["alert"] and lo <= r["stamp"] < hi]

    def rate(phase):
        lo, hi = phases[phase]
        return sum(truth[phase]["requests"].values()) * SECOND / (hi - lo)

    target = "a-green" if number & 1 else "a-blue"
    verified = case["repeated_on_one_node"] and case["affected"] == [target]
    end = phases["comparison"][1]
    first = min((r["first_extra_ns"] for r in case["repeated_work"]), default=end)
    flagged = alerts("comparison")
    localized = bool(flagged) and all(r["node"] == target and r["stamp"] >= first for r in flagged)
    return dict(deviation=verified,
                localized=verified and localized and not alerts("normal") and not alerts("recovery"),
                coexistence=case["coexistence"],
                delivered=verified and delivered(events[target], receipts, run, first, end),
                elevated=rate("elevated") > rate("normal") and not alerts("elevated")
                         and not truth["elevated"]["affected"])


def read_rows(path):
    with path.open() as stream:
        for line in stream:
            # A copy of a continuously appended log can end mid-record.
            if line.endswith("\n"):
                yield json.loads(line)


def grade(folder):
    def logfile(node, name):
        return folder.parent / (LAB + "." + node + ".student") / ".local/result/var/log" / name

    latest = folder.parent / (LAB + ".client.student") / ".local/result/latest.json"
    payload = json.loads(latest.read_text())
    logs = {node: read_rows(logfile(node, "service_a_work.jsonl")) for node in A}
    logs["lb"] = read_rows(logfile("lb", "nginx/work.jsonl"))
    audits = {node: read_rows(logfile(node, "connection-agent.jsonl")) for node in A}
    reports = logfile("orchestrator", "orchestrator_reports.log")
    receipts = list(read_rows(reports)) if reports.exists() else []
    return assess(payload, int(os.environ["LABTAINER_profile"]), logs, audits, receipts)


if __name__ == "__main__":
    results = Path(sys.argv[1]) / ".local/result"
    results.mkdir(parents=True, exist_ok=True)
    facts = results / "outcomes"
    facts.write_text("")
    try:
        checks = grade(Path(sys.argv[1]))
    except (OSError, KeyError, TypeError, ValueError, IndexError) as error:
        (results / "incomplete").write_text(str(error) + "\n")
        print("Incomplete exercise. " + str(error), file=sys.stderr)
    else:
        facts.write_text("complete=yes\n" + "".join(k + "=yes\n" for k, ok in checks.items() if ok))
