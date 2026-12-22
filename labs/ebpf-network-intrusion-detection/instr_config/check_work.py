#!/usr/bin/env python3
"""Reconcile one client's work with A and nginx, independently of eBPF.

Read client.jsonl, a-blue.jsonl, a-green.jsonl and lb.jsonl from a capture.
The client file defines one run. Node logs may also contain older runs.
"""
import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

A = {"a-blue": "10.10.1.11", "a-green": "10.10.1.12"}
B = {"10.10.1.21:8080": "b1", "10.10.1.22:8080": "b2"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_logs(directory):
    logs = {}
    for source in ("client", "lb", *A):
        with (directory / (source + ".jsonl")).open() as stream:
            logs[source] = [json.loads(line) for line in stream]
    return logs


def unique(rows, key, label):
    result = {}
    for row in rows:
        value = row[key]
        require(value and value not in result, f"Missing or reused {label}")
        result[value] = row
    return result


def reconcile(client, records, routes, port):
    """Validate a complete work request before using it as grading evidence."""
    incoming = [r for r in routes if r["path"] == "/a/work"]
    downstream = [r for r in routes if r["path"] == "/b/data"]
    require(len(incoming) == 1 and len(routes) == 1 + len(downstream),
            "Expected one client request and only known routes")
    plans = [r for r in records if r["event"] == "plan"]
    attempts = [r for r in records if r["event"] == "attempt"]
    require(len(plans) == 1 and len(records) == 1 + len(attempts), "Missing or ambiguous plan")
    plan = plans[0]
    node = plan["node"]
    require(plan["planned"] == 1, "This exercise expects one intended read")
    require(incoming[0]["source"] == "203.0.113.10" and
            incoming[0]["upstream"] == f"{A[node]}:{port}", "Wrong client or A upstream")
    require(client["start_ns"] <= plan["at_ns"] <= client["end_ns"], "Plan outside request")
    observed = unique(downstream, "attempt", "nginx attempt ID")
    issued = unique(attempts, "attempt", "A attempt ID")
    require(issued and issued.keys() == observed.keys(), "Incomplete attempt evidence")

    completed = []
    for attempt_id, call in issued.items():
        route = observed[attempt_id]
        require(call["node"] == node and route["source"] == A[node], "Wrong downstream source")
        require(call["position"] == route["position"] == "1", "Unexpected read position")
        require(plan["at_ns"] <= call["at_ns"] <= client["end_ns"], "Attempt outside request")
        require(route["upstream"] in B, "Missing or ambiguous B upstream")
        if route["status"] == 200:
            completed.append((call["at_ns"], B[route["upstream"]]))

    # A failed attempt followed by a successful attempt is insufficient
    # evidence of a repeated successful read. Count separate 200s per work.
    completed.sort()
    success = client["status"] == 200 and incoming[0]["status"] == 200
    if success:
        require(client["a"] == node and any(b == client["b"] for _, b in completed),
                "Client response disagrees with nginx")
    return node, success, [stamp for stamp, _ in completed[1:]]


def evaluate(logs, start_ns=None, end_ns=None, port=8080):
    """Scope by work start, then require the repeated read in the same interval."""
    require((start_ns is None and end_ns is None) or
            (start_ns is not None and end_ns is not None and 0 <= start_ns < end_ns),
            "Supply both monotonic boundaries in increasing order")
    clients = unique(logs["client"], "work", "client work ID")
    require(clients, "Empty client evidence")
    run = next(iter(clients.values()))["run"]
    require(re.fullmatch("[0-9a-f]{32}", run) and all(c["run"] == run for c in clients.values()),
            "Expected one client run")
    require(set(clients) == {str(i + 1) for i in range(len(clients))}, "Gap in client sequence")
    records, routes = defaultdict(list), defaultdict(list)
    for source in (*A, "lb"):
        for row in logs[source]:
            if row["run"] != run:
                continue
            require(row["work"] in clients, "Unmatched work in this run")
            if source == "lb":
                routes[row["work"]].append(row)
            else:
                require(row["node"] == source, "A log attributed to the wrong node")
                records[row["work"]].append(row)

    def inside(t):
        return start_ns is None or start_ns <= t < end_ns

    served, successful = Counter(), Counter()
    repeats = []
    for work, client in clients.items():
        if not inside(client["start_ns"]):
            continue
        try:
            node, ok, extra = reconcile(client, records[work], routes[work], port)
        except ValueError as exc:
            raise ValueError(f"Work {work}: {exc}") from exc
        served[node] += 1
        successful[node] += int(ok)
        times = [t for t in extra if inside(t)]
        if times:
            repeats.append(dict(node=node, work=work, first_extra_ns=times[0], success=ok))

    require(set(served) == set(A), "Interval lacks work through both A instances")
    affected = sorted({r["node"] for r in repeats})
    return dict(run=run, start_ns=start_ns, end_ns=end_ns, requests=dict(served),
                successes=dict(successful), affected=affected, repeated_work=repeats,
                repeated_on_one_node=len(affected) == 1 and len(repeats) >= 2,
                coexistence=len(affected) == 1 and all(successful[n] for n in A)
                and any(r["success"] for r in repeats))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--a-port", type=int, default=8080)
    parser.add_argument("--start-ns", type=int)
    parser.add_argument("--end-ns", type=int)
    args = parser.parse_args()
    try:
        result = evaluate(read_logs(args.directory), args.start_ns, args.end_ns, args.a_port)
    except (OSError, KeyError, TypeError, ValueError) as err:
        parser.error(f"Incomplete evidence: {err}")
    print(json.dumps(result, indent=2, sort_keys=True))
