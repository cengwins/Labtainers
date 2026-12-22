#!/bin/bash
# Helper notes for Q6 comparison once the extension topology is wired.
# Collect during-phase success rates and per-backend BusyWorkers.
set -e
echo "1. Run clients.py during against HAProxy VIP with backends unprotected."
echo "2. Record BusyWorkers from each backend /server-status?auto."
echo "3. Enable haproxy.cfg.defend (or backend mitigate_on.sh) and repeat."
echo "4. Append rows to ../eval/results.csv with a run label edge_vs_backend."
