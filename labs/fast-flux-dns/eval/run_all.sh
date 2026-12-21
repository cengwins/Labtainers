#!/bin/bash
# run_all.sh - the four evaluation scenarios used in the report (~75 min total).
# Run from the VM while the lab is running. Results: eval/results/summary.csv
# Shorten the MINUTES column for a quick test (e.g. all 5).
set -e
cd "$(dirname "$0")"
rm -f results/summary.csv
#                 LABEL          TTL POOL BMIN BMAX MINUTES
./run_scenario.sh S1-baseline     30  15   40   59   20   # as shipped
./run_scenario.sh S2-aggressive   30  15    5   10   10   # high intensity
./run_scenario.sh S3-low-slow    120   6  120  180   25   # small pool, slow beacon
./run_scenario.sh S4-ttl-evasion 300  15   60   90   20   # TTL above MAX_TTL: expected miss
echo; column -s, -t results/summary.csv
