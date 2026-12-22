#!/usr/bin/env python3
"""Benign traffic: random gaps, retries with backoff. Seeded, so runs repeat."""
import argparse
import json
import os
import random
import time
import types

import experiment_runner as er
import revocation_checker as rc

BENIGN_LOG = os.path.expanduser("~/results/benign_traffic.jsonl")


def main():
    parser = argparse.ArgumentParser(description="Generate benign HTTPS traffic")
    parser.add_argument("--count", type=int, default=20, help="number of connections to attempt")
    parser.add_argument("--mean-interval", type=float, default=3.0, help="mean seconds between connections")
    parser.add_argument("--retries", type=int, default=2, help="retries after a failed connection")
    parser.add_argument("--policy", choices=rc.POLICIES, default="validated")
    parser.add_argument("--host", default="shop.lab.test")
    parser.add_argument("--port", type=int, default=4433)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    os.makedirs(os.path.dirname(BENIGN_LOG), exist_ok=True)
    conn_args = types.SimpleNamespace(scenario="benign", condition="normal", policy=args.policy,
                                      host=args.host, port=args.port)
    ok = 0
    with open(BENIGN_LOG, "a") as sink:
        for seq in range(1, args.count + 1):
            event = er.run_once(conn_args, seq, sink)
            attempt = 0
            while event["decision"] == "error" and attempt < args.retries:
                attempt += 1
                time.sleep(2 ** attempt)
                event = er.run_once(conn_args, seq, sink)
            if event["decision"] == "accept":
                ok += 1
            if seq < args.count:
                time.sleep(rng.expovariate(1.0 / args.mean_interval))
    print(json.dumps({"attempted": args.count, "successful": ok,
                      "success_rate": round(float(ok) / args.count, 3) if args.count else None}, indent=2))


if __name__ == "__main__":
    main()
