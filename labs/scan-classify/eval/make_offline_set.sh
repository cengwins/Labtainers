#!/bin/bash
# Recreates the 20 offline captures of experiment B (needs python3-scapy).
OUT=${1:-./offline_set}; mkdir -p $OUT
GEN=$(dirname "$0")/../monitor/_system/usr/local/lib/scanlab/gen_offline.py
for s in $(seq 1 20); do
    n=$(( (s % 5) + 2 ))
    python3 $GEN --nscanners $n --seed $((s*7919+13)) --out $OUT/set$s.pcap --key $OUT/set$s.key
done
