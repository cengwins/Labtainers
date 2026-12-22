#!/usr/bin/env python3
"""Benign traffic generator.

Sends GET requests to service A through the load balancer, with random
(exponentially distributed) gaps between requests, and writes one CSV line per
request: start time (epoch seconds), HTTP status (0 = no response), service A
node, service B node, duration in seconds.
"""
import argparse
import csv
import json
import random
import sys
import time
import urllib.error
import urllib.request
import uuid


def perform(request, timeout):
    a_node, b_node = "", ""
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            body = json.load(resp)
            status = resp.status
            a_node = body.get("node", "")
            b_node = body.get("b", {}).get("node", "")
    except urllib.error.HTTPError as err:
        status = err.code
    except (OSError, ValueError):
        status = 0
    return status, a_node, b_node


def main():
    parser = argparse.ArgumentParser(description="Benign traffic generator for the lab.")
    parser.add_argument("--url", default="http://lb:8080/a/work")
    parser.add_argument("--rate", type=float, default=5.0, help="average requests per second")
    parser.add_argument("--duration", type=float, default=0, help="seconds to run; 0 = until stopped")
    parser.add_argument("--timeout", type=float, default=2.0, help="seconds to wait for a response")
    parser.add_argument("--log", default="-", help="CSV file to append to; - = standard output")
    parser.add_argument("--evidence", help="new JSONL file for one tagged lab run")
    args = parser.parse_args()
    if args.evidence and args.duration <= 0:
        parser.error("--evidence requires a bounded --duration")
    evidence = open(args.evidence, "x", buffering=1) if args.evidence else None
    run = uuid.uuid4().hex if evidence else None
    work = 0

    out = sys.stdout if args.log == "-" else open(args.log, "a", buffering=1)
    writer = csv.writer(out)
    end = time.time() + args.duration if args.duration else None
    while end is None or time.time() < end:
        work += 1
        request = args.url
        if evidence:
            request = urllib.request.Request(args.url, headers={
                "X-Lab-Run": run, "X-Lab-Work": str(work)})
            start_ns = time.monotonic_ns()
        start = time.time()
        status, a_node, b_node = perform(request, args.timeout)
        if evidence:
            print(json.dumps(dict(run=run, work=str(work), start_ns=start_ns,
                                  end_ns=time.monotonic_ns(), status=status,
                                  a=a_node, b=b_node)), file=evidence)
        writer.writerow([f"{start:.3f}", status, a_node, b_node, f"{time.time() - start:.3f}"])
        out.flush()
        time.sleep(random.expovariate(args.rate))
    if evidence:
        evidence.close()


if __name__ == "__main__":
    main()
