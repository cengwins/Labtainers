#!/usr/bin/python3
"""Paced HTTP transactions, each using a new TCP connection, within this lab."""
import sys
from pathlib import Path as _ConfigPath
sys.path.insert(0, str(_ConfigPath(__file__).resolve().parents[2] / "bin"))
from lab_config import load_config

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import math
from pathlib import Path
import statistics
import time

TARGET, PORT = "10.77.2.10", 8080


def workload_rate(elapsed, pattern, base, burst, start, duration, period):
    phase = elapsed - start
    if period:
        phase %= period
    active = pattern == "burst" and elapsed >= start and phase < duration
    return base + burst if active else base


def request():
    started = time.time()
    begin = time.monotonic()
    ok, error = False, None
    connection = http.client.HTTPConnection(TARGET, PORT, timeout=2)
    try:
        connection.request("GET", "/health", headers={"Connection": "close"})
        response = connection.getresponse()
        data = json.loads(response.read())
        ok = (response.status == 200 and data.get("service") == "synflood-lab"
              and data.get("peer") == "10.77.1.20")
        if not ok:
            error = "Unexpected HTTP response or source identity"
    except (OSError, ValueError, http.client.HTTPException) as exc:
        error = type(exc).__name__ + ": " + str(exc)
    finally:
        connection.close()
    return {"started": started, "elapsed_ms": (time.monotonic() - begin) * 1000,
            "success": ok, "error": error}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pattern", choices=("steady", "burst"), default="steady")
    parser.add_argument("--duration", type=float, default=10)
    parser.add_argument("--rate", type=float, default=2)
    parser.add_argument("--burst-rate", type=float, default=80)
    parser.add_argument("--burst-start", type=float, default=2)
    parser.add_argument("--burst-duration", type=float, default=3)
    parser.add_argument("--burst-period", type=float, default=0)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    global PORT
    PORT = load_config()["port"]
    numbers = (args.duration, args.rate, args.burst_rate, args.burst_start,
               args.burst_duration, args.burst_period)
    if (not all(math.isfinite(x) for x in numbers) or not 1 <= args.duration <= 120
            or not 0 < args.rate <= 100 or not 0 < args.burst_rate <= 100
            or args.burst_start < 0 or args.burst_duration < 0 or args.burst_period < 0):
        parser.error("Use finite duration 1..120 s, component rates 0..100/s, nonnegative burst times")
    started = time.time()
    begin = time.monotonic()
    futures = []
    pending = set()
    scheduled = skipped = 0
    next_request = begin
    with ThreadPoolExecutor(max_workers=32) as pool:
        while next_request < begin + args.duration:
            wait = next_request - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            elapsed = time.monotonic() - begin
            if elapsed >= args.duration:
                break
            scheduled += 1
            pending = {future for future in pending if not future.done()}
            if len(pending) < 64:
                future = pool.submit(request)
                pending.add(future)
                futures.append(future)
            else:
                skipped += 1
            rate = workload_rate(elapsed, args.pattern, args.rate, args.burst_rate,
                                 args.burst_start, args.burst_duration, args.burst_period)
            next_request = max(next_request + 1 / rate, time.monotonic())
    records = [f.result() for f in futures]
    args.output.write_text("".join(json.dumps(row) + "\n" for row in records))
    successes = [row["elapsed_ms"] for row in records if row["success"]]
    ordered = sorted(successes)
    print(json.dumps({
        "target": TARGET, "port": PORT, "pattern": args.pattern,
        "duration_seconds": args.duration, "rate": args.rate,
        "burst_rate": args.burst_rate, "burst_start": args.burst_start,
        "burst_duration": args.burst_duration, "burst_period": args.burst_period, "started": started, "ended": time.time(),
        "requests": len(records), "successful": len(successes),
        "scheduled_requests": scheduled, "skipped_due_to_backpressure": skipped,
        "failed": len(records) - len(successes),
        "success_fraction": len(successes) / len(records) if records else None,
        "median_success_ms": statistics.median(successes) if successes else None,
        "p95_success_ms": ordered[math.ceil(.95 * len(ordered)) - 1] if ordered else None,
        "request_log": str(args.output),
    }, indent=2))


if __name__ == "__main__":
    main()

