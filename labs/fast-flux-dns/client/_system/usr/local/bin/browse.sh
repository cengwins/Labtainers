#!/bin/bash
NAMES=(www cdn mail api lb geo)
LOG=${BROWSE_LOG:-/tmp/browse.log}
while true; do
    name="${NAMES[RANDOM % ${#NAMES[@]}]}.bluepill.lab"
    ips=$(dig +short +time=2 +tries=1 "$name" A | sort | tr '\n' ' ')
    echo "$(date +%s) $name $ips" >> "$LOG"
    sleep $(( 10 + RANDOM % 10 ))
done
