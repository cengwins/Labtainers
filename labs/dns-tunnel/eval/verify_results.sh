#!/bin/sh
# Reproduce all eight CSV tables from archived lab logs without starting a lab.
set -eu
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

tar -xzf live-results/raw.tar.gz -C "$work"
python3 live_evaluate.py score "$work"
for table in detect-runs summary leak-runs leak-summary; do
    cmp "live-results/$table.csv" "$work/$table.csv"
done

tar -xzf live-results/idle-before-rebuild.tar.gz -C "$work"
python3 score_benign_windows.py "$work/idle-before-rebuild/queries.log" > "$work/windows.csv"
cmp live-results/benign-windows.csv "$work/windows.csv"

for study in five-minute ten-minute; do
    mkdir "$work/$study"
    tar -xzf "benign-follow-up/$study/benign-dns-logs.tar.gz" -C "$work/$study"
    python3 benign-follow-up/score_trials.py --study "$study" "$work/$study/results" > "$work/$study.csv"
    cmp "benign-follow-up/$study/benign-results.csv" "$work/$study.csv"
done

python3 benign-follow-up/summarize_trials.py "$work/ten-minute.csv" > "$work/statistics.csv"
cmp benign-follow-up/ten-minute/summary-statistics.csv "$work/statistics.csv"
echo "All eight CSV files match the archived results."
