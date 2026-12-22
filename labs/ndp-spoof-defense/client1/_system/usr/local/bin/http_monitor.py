#!/usr/bin/env python3

import argparse
import csv
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

parser = argparse.ArgumentParser()
parser.add_argument("--label", required=True)
parser.add_argument("--count", type=int, default=40)
parser.add_argument("--interval", type=float, default=1.0)
parser.add_argument("--server", default="fd42:NDP_SLOT:1::20")
args = parser.parse_args()

url = f"http://[{args.server}]:8080/"

writer = csv.writer(sys.stdout)
writer.writerow([
    "timestamp", "client", "result", "http_code",
    "latency_ms", "neighbor_mac", "neighbor_state"
])
sys.stdout.flush()

for i in range(args.count):
    start = time.monotonic()
    timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")

    response = subprocess.run(
        [
            "curl", "-6", "--noproxy", "*",
            "--max-time", "2",
            "-s", "-o", "/dev/null",
            "-w", "%{http_code},%{time_total}",
            url
        ],
        capture_output=True,
        text=True
    )

    try:
        code, elapsed = response.stdout.strip().split(",")
        latency_ms = round(float(elapsed) * 1000, 2)
    except ValueError:
        code, latency_ms = "000", 0

    result = "OK" if response.returncode == 0 and code == "200" else "FAIL"

    neighbor = subprocess.run(
        ["ip", "-6", "neigh", "show", args.server],
        capture_output=True,
        text=True
    ).stdout.strip()

    mac_match = re.search(r"lladdr\s+([0-9a-f:]+)", neighbor)
    mac = mac_match.group(1) if mac_match else "-"
    state = neighbor.split()[-1] if neighbor else "NONE"

    writer.writerow([
        timestamp, args.label, result, code,
        latency_ms, mac, state
    ])
    sys.stdout.flush()

    if i < args.count - 1:
        time.sleep(max(0, args.interval - (time.monotonic() - start)))
