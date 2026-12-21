#!/bin/bash
# run_scenario.sh - one evaluation run, driven from the Labtainers VM (host side)
# while the lab is running (startlab fast-flux-dns).
#
# Usage: ./run_scenario.sh LABEL FLUX_TTL POOL_SIZE BEACON_MIN BEACON_MAX MINUTES
#   e.g. ./run_scenario.sh S1-baseline 30 15 40 59 20
#
# What it does:
#   1. removes any block on redpill.lab and empties the resolver cache
#   2. restarts the flux server with the given TTL / pool size
#   3. sets the beacon interval (beacon.sh re-reads it every loop) and restarts it
#   4. restarts the detector with empty logs (AUTO_BLOCK off, so the attack keeps going)
#   5. waits MINUTES, then copies the logs to results/LABEL/ and runs evaluate.py
set -e
if [ $# -ne 6 ]; then
    sed -n '4,6p' "$0"; exit 1
fi
LABEL=$1; TTL=$2; POOL=$3; BMIN=$4; BMAX=$5; MIN=$6
LAB=fast-flux-dns
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/results/$LABEL
mkdir -p "$OUT"

find_c() { docker ps --format '{{.Names}}' | grep "^$LAB\.$1\." | head -1; }
C=$(find_c client); R=$(find_c resolver); F=$(find_c flux)
if [ -z "$C" ] || [ -z "$R" ] || [ -z "$F" ]; then
    echo "lab containers not found - is the lab running?  docker ps:"; docker ps --format '{{.Names}}'
    exit 1
fi
echo "[$LABEL] containers: $C $R $F"

# 1. clean resolver state
docker exec -u root "$R" unbound-control local_zone_remove redpill.lab >/dev/null 2>&1 || true
docker exec -u root "$R" unbound-control flush_zone redpill.lab >/dev/null || true
docker exec -u root "$R" unbound-control flush_zone bluepill.lab >/dev/null || true

# 2. flux server
docker exec -u root "$F" bash -c "sed -i -e 's/^TTL=.*/TTL=$TTL/' -e 's/^POOL_SIZE=.*/POOL_SIZE=$POOL/' /etc/fastflux/flux.conf"
docker exec -u root "$F" pkill -f flux_ns.py || true
sleep 1
docker exec -u root -d "$F" bash -c "exec python3 -u /usr/local/bin/flux_ns.py > /tmp/flux_ns.log 2>&1"

# 3. beacon
docker exec -u root "$C" bash -c "sed -i -e 's/^MIN=.*/MIN=$BMIN/' -e 's/^MAX=.*/MAX=$BMAX/' /etc/fastflux/beacon.conf"
docker exec -u root "$C" pkill -f beacon.sh || true
docker exec -u root "$C" bash -c "rm -f /tmp/beacon.run.log"
docker exec -u root -d "$C" bash -c "BEACON_LOG=/tmp/beacon.run.log exec bash /usr/local/bin/beacon.sh"

# 4. detector with fresh logs
docker exec -u root "$R" pkill -f detector.py || true
sleep 1
docker exec -u root "$R" bash -c "rm -f /var/log/fastflux/observations.log /var/log/fastflux/detector.log"
docker exec -u root -d "$R" bash -c "exec python3 -u /usr/local/bin/detector.py > /tmp/detector.out 2>&1"
date +%s > "$OUT/start_epoch"
printf 'label=%s flux_ttl=%s pool=%s beacon=%s-%ss minutes=%s\n' \
    "$LABEL" "$TTL" "$POOL" "$BMIN" "$BMAX" "$MIN" > "$OUT/scenario.txt"

# 5. wait, collect, evaluate
for ((m = 1; m <= MIN; m++)); do
    sleep 60
    alerts=$(docker exec -u root "$R" grep -c '^ALERT' /var/log/fastflux/detector.log 2>/dev/null || true)
    echo "[$LABEL] minute $m/$MIN, alerts so far: ${alerts:-0}"
done
docker cp "$R:/var/log/fastflux/observations.log" "$OUT/"
docker cp "$R:/var/log/fastflux/detector.log" "$OUT/"
docker cp "$C:/tmp/beacon.run.log" "$OUT/beacon.log"
docker cp "$C:/tmp/browse.log" "$OUT/browse.log"
docker cp "$F:/tmp/flux_ns.log" "$OUT/flux_ns.log"

python3 "$HERE/evaluate.py" "$OUT" --label "$LABEL" \
    --csv "$HERE/results/summary.csv" --json "$OUT/metrics.json" | tee "$OUT/report.txt"
python3 "$HERE/evaluate.py" "$OUT" --label "$LABEL" --sweep "$OUT/sweep.csv"
