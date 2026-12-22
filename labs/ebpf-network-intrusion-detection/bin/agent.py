#!/usr/bin/env python3
"""Continuously audit service A and report its first alert in each group."""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time
import uuid

import agent_loader
import incidents

MARKER = Path(os.environ.get("RUN_MARKER", "/run/connection-exercise"))


def audit_run(default, event_ns):
    """Tag an already computed decision. No profile or HTTP data reaches the rule."""
    if not default.startswith("unscored-"):
        return default
    try:
        run, start, end = MARKER.read_text().split()
        if (re.fullmatch("[0-9a-f]{32}", run)
                and int(start) <= event_ns < int(end) <= int(start) + 100_000_000_000):
            return run
    except (FileNotFoundError, ValueError):
        pass
    return default


def ordered(lines, checkpoint=None):
    """Reassemble the lock order. A lost record invalidates this attachment."""
    expected = 0
    pending = {}
    for line in lines:
        kind, *fields = line.split()
        if kind == "idle":
            stamp, total, lost = map(int, fields)
            if lost:
                raise ValueError(f"Lost {lost} observations")
            # An in-flight publication can make the counters run ahead of
            # the pipe. Wait for a later idle poll in that case.
            if checkpoint and not pending and total == expected:
                checkpoint(stamp, total)
            continue
        if kind == "end":
            total, lost = map(int, fields)
            if lost or pending or total != expected:
                raise ValueError(f"received {expected} in order, observed {total}, lost {lost}")
            return
        if kind != "event":
            raise ValueError("Unexpected reader message")
        seq, elapsed, latest, incoming, outgoing, direction, expired, alert = fields
        seq = int(seq)
        if seq < expected or seq in pending or len(pending) >= 1024:
            raise ValueError(f"Duplicate or unresolved sequence at {expected}")
        pending[seq] = dict(elapsed_ns=int(elapsed), latest=int(latest),
                            incoming=int(incoming), outgoing=int(outgoing),
                            direction=direction, expired=int(expired), alert=int(alert))
        while expected in pending:
            yield expected, pending.pop(expected)
            expected += 1
    raise ValueError("Reader exited without final counters")


def attachment(child, group, inode):
    ready = child.stdout.readline().split()
    if len(ready) != 2 or ready[0] != "link":
        raise RuntimeError("Reader failed to attach")
    path = Path(f"/proc/{child.pid}/fdinfo/{int(ready[1])}")
    info = dict(line.split(":", 1) for line in path.read_text().splitlines())
    if (int(info["cgroup_id"]) != inode or agent_loader.service_cgroup() != group
            or group.stat().st_ino != inode
            or agent_loader.socket_programs(group) != [int(info["prog_id"])]):
        raise RuntimeError("Expected one observer on the original service A cgroup")
    return int(info["link_id"])


def monitor(obj, group, start_ns, args):
    inode = group.stat().st_ino
    context = dict(node=socket.gethostname(), run=args.run)

    def audit(kind, **fields):
        print(json.dumps(dict(context, kind=kind, at_ns=time.monotonic_ns(), **fields)),
              flush=True)

    def checkpoint(stamp, total):
        run = audit_run(args.run, stamp)
        if run != args.run:
            audit("checkpoint", sampled_ns=stamp, observed=total, lost=0, run=run)

    def records():
        for sequence, event in ordered(child.stdout, checkpoint):
            event["run"] = audit_run(args.run, start_ns + event["elapsed_ns"])
            audit("observation", sequence=sequence, **event)
            yield sequence, event

    def send(report):
        incidents.post(report, f"orchestrator:{args.port}")

    reader = Path(__file__).with_name("ring_reader")
    child = subprocess.Popen([reader, obj, group], stdout=subprocess.PIPE, text=True)
    # Forward a service stop to the link owner so it can detach and drain.
    def stop(signum, frame):
        child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        context["attachment_id"] = attachment(child, group, inode)
        audit("attached", start_ns=start_ns, cgroup_inode=inode, bucket_ms=args.bucket_ms,
              buckets=10, k=1, tolerance=args.tolerance, quiet_ns=args.quiet_ms * 1_000_000)
        reports = incidents.openings(records(), **context, bucket_ms=args.bucket_ms,
                                     tolerance=args.tolerance, quiet_ns=args.quiet_ms * 1_000_000)
        incidents.forward(reports, send)
        if child.wait(timeout=3):
            raise RuntimeError("Reader failed")
        audit("detached")
    except Exception as error:
        audit("incomplete", reason=str(error))
        raise
    finally:
        child.stdout.close()
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", default=os.environ.get("LAB_RUN") or "unscored-" + uuid.uuid4().hex)
    parser.add_argument("--bucket-ms", type=int, choices=(50, 100, 250, 500), default=100)
    parser.add_argument("--tolerance", type=int, default=1)
    parser.add_argument("--quiet-ms", type=int, default=2000)
    parser.add_argument("--port", type=int, default=9000, help="orchestrator report port")
    args = parser.parse_args()
    if os.geteuid() != 0 or socket.gethostname() not in ("a-blue", "a-green"):
        parser.error("run as root inside a lab A node")
    if not 0 <= args.tolerance <= 0xffffffff or args.quiet_ms <= 0 or not 1 <= args.port <= 65535:
        parser.error("invalid tolerance, quiet interval or port")
    with agent_loader.exclusive_observer(), tempfile.TemporaryDirectory(dir="/run") as tmp:
        group = agent_loader.service_cgroup()
        if agent_loader.socket_programs(group):
            raise RuntimeError("A SOCK_OPS program already covers service A")
        obj = Path(tmp) / "stream.o"
        start_ns = time.monotonic_ns()
        agent_loader.compile_detector(obj, socket.gethostbyname("lb"), start_ns,
                                      args.bucket_ms, args.tolerance)
        monitor(obj, group, start_ns, args)


if __name__ == "__main__":
    main()
