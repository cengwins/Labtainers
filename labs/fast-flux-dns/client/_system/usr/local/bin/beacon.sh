#!/bin/bash
CONF=/etc/fastflux/beacon.conf
LOG=${BEACON_LOG:-/tmp/beacon.log}
while true; do
    NAME=cdn.redpill.lab; MIN=40; MAX=59
    [ -f "$CONF" ] && . "$CONF"
    out=$(dig +time=2 +tries=1 "$NAME" A)
    rcode=$(echo "$out" | grep -o 'status: [A-Z]*' | awk '{print $2}')
    ips=$(echo "$out" | awk '$4=="A" {print $5}' | sort | tr '\n' ' ')
    echo "$(date +%s) $NAME ${rcode:-TIMEOUT} $ips" >> "$LOG"
    sleep $(( MIN + RANDOM % (MAX - MIN + 1) ))
done
