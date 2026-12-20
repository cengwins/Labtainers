#!/usr/bin/env python3
"""Benign traffic generator.

Runs two independent legitimate activities in parallel:

  * browsing   -- HTTP GETs to the web service with human-like think
                  times (log-normal gap, heavy tailed: many short gaps,
                  occasional long pauses);
  * update     -- an automated software-update check to a separate service
                  at a nearly constant interval with only small jitter.

The update check is deliberately periodic: it is the "hard negative" of the
lab. A detector that relies on timing regularity alone will flag it, so the
student must find additional evidence to tell legitimate automation apart
from C2 beaconing. Per-student defaults are filled in by the lab's
parameterization when the container first starts.
"""
import argparse
import math
import random
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

DEFAULT_TARGET = "10.77.20.SERVER_HOST"
CHECK_PORT_DEFAULT = UPDATE_PORT
CHECK_INTERVAL_DEFAULT = UPDATE_INTERVAL

log_lock = threading.Lock()


def request(url, kind, log):
    ts = datetime.now(timezone.utc).isoformat()
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            status = resp.status
    except (urllib.error.URLError, OSError) as exc:
        status = f"error: {exc}"
    line = f"{ts} {kind} GET {url} -> {status}"
    with log_lock:
        print(line, flush=True)
        log.write(line + "\n")
        log.flush()


def browse_loop(args, rng, log, stop):
    url = f"http://{args.target}:{args.port}{args.path}"
    sent = 0
    while not stop.is_set() and (args.count == 0 or sent < args.count):
        request(url, "browse", log)
        sent += 1
        think = rng.lognormvariate(math.log(args.think_median), args.think_sigma)
        stop.wait(min(args.max_interval, max(args.min_interval, think)))


def update_loop(args, rng, log, stop):
    url = f"http://{args.target}:{args.update_port}/update"
    sent = 0
    while not stop.is_set() and (args.count == 0 or sent < args.count):
        request(url, "update", log)
        sent += 1
        jitter = rng.uniform(-args.update_jitter, args.update_jitter)
        stop.wait(max(0.5, args.update_interval * (1 + jitter)))


def main():
    parser = argparse.ArgumentParser(description="Benign HTTP traffic generator (browsing + update check)")
    parser.add_argument("--target", default=DEFAULT_TARGET, help="external server address")
    parser.add_argument("--port", type=int, default=80, help="web (browsing) port")
    parser.add_argument("--path", default="/index.html")
    parser.add_argument("--think-median", type=float, default=6.0, help="browsing: median gap (s)")
    parser.add_argument("--think-sigma", type=float, default=0.8, help="browsing: log-normal sigma")
    parser.add_argument("--min-interval", type=float, default=1.0, help="browsing: shortest gap (s)")
    parser.add_argument("--max-interval", type=float, default=60.0, help="browsing: longest gap (s)")
    parser.add_argument("--update-port", type=int, default=CHECK_PORT_DEFAULT)
    parser.add_argument("--update-interval", type=float, default=CHECK_INTERVAL_DEFAULT,
                        help="update check: nominal seconds between checks")
    parser.add_argument("--update-jitter", type=float, default=0.03,
                        help="update check: fractional jitter, e.g. 0.03 for +/-3%%")
    parser.add_argument("--no-update", action="store_true", help="disable the periodic update check")
    parser.add_argument("--no-browse", action="store_true", help="disable irregular browsing")
    parser.add_argument("--count", type=int, default=0, help="requests per activity, 0 = run until stopped")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--log", default="benign.log")
    args = parser.parse_args()

    stop = threading.Event()
    threads = []
    with open(args.log, "a") as log:
        if not args.no_browse:
            rng = random.Random(args.seed)
            threads.append(threading.Thread(target=browse_loop, args=(args, rng, log, stop), daemon=True))
        if not args.no_update:
            rng = random.Random(None if args.seed is None else args.seed + 1)
            threads.append(threading.Thread(target=update_loop, args=(args, rng, log, stop), daemon=True))
        if not threads:
            parser.error("both activities disabled; nothing to do")
        for t in threads:
            t.start()
        try:
            while any(t.is_alive() for t in threads):
                time.sleep(0.5)
        except KeyboardInterrupt:
            stop.set()


if __name__ == "__main__":
    main()
