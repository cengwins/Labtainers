#!/usr/bin/env python3
"""Simulated C2 beacon generator.

Repeatedly issues harmless HTTP GET requests to a lab-only server at a
configurable interval, optionally with randomized timing jitter. Used to
produce the fixed-interval and jittered beaconing traffic analyzed by the
monitor's detector.
"""
import argparse
import random
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone

# Per-student values, filled in by the lab parameterization at first start.
DEFAULT_TARGET = "10.77.20.SERVER_HOST"
DEFAULT_PORT = C2_PORT
DEFAULT_INTERVAL = BEACON_INTERVAL


def main():
    parser = argparse.ArgumentParser(description="Simulated C2 beacon generator")
    parser.add_argument("--target", default=DEFAULT_TARGET)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--path", default="/poll")
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL, help="nominal seconds between beacons")
    parser.add_argument("--jitter", type=float, default=0.0, help="fractional jitter, e.g. 0.2 for +/-20%%")
    parser.add_argument("--count", type=int, default=0, help="0 = run until stopped")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--log", default="beacon.log")
    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    url = f"http://{args.target}:{args.port}{args.path}"
    mode = "jittered" if args.jitter > 0 else "fixed"
    sent = 0
    pause = threading.Event()
    with open(args.log, "a") as log:
        header = (f"BEACON mode={mode} target={args.target} port={args.port} "
                  f"interval={args.interval} jitter={args.jitter}")
        print(header, flush=True)
        log.write(header + "\n")
        while args.count == 0 or sent < args.count:
            ts = datetime.now(timezone.utc).isoformat()
            try:
                with urllib.request.urlopen(url, timeout=5) as resp:
                    status = resp.status
            except (urllib.error.URLError, OSError) as exc:
                status = f"error: {exc}"
            line = f"{ts} beacon GET {url} -> {status}"
            print(line, flush=True)
            log.write(line + "\n")
            log.flush()
            sent += 1
            jitter_frac = random.uniform(-args.jitter, args.jitter) if args.jitter else 0.0
            sleep_for = max(0.5, args.interval * (1 + jitter_frac))
            # Event.wait rather than time.sleep: it proved more robust against
            # host timer stalls seen on some virtualised lab machines.
            pause.wait(sleep_for)


if __name__ == "__main__":
    main()
