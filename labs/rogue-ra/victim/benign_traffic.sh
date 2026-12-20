#!/bin/bash
#
# Benign IPv6 traffic generator (runs on the victim).
#
# Each cycle performs three ordinary client operations against the server:
#
#   * HTTP  -- fetch token.txt over IPv6 and compare it with the local token
#   * DNS   -- resolve server.rogue-ra.test (AAAA) against the lab DNS server
#   * ICMP  -- send one ICMPv6 echo request (ping6)
#
# For every cycle the script logs one line per protocol and a single
# "RESULT OK" or "RESULT FAIL" aggregate.  The timestamps and latency fields
# are used by the evaluation harness.
#
set -u

. /home/ubuntu/lab_env.sh

HOME_DIR="/home/ubuntu"
RESULT_DIR="$HOME_DIR/.local/result"
LOG="$RESULT_DIR/benign.log"
TOKEN_FILE="$HOME_DIR/token.txt"
INTERVAL="${BENIGN_INTERVAL:-2}"

mkdir -p "$RESULT_DIR"
EXPECTED=$(tr -d '\r\n' < "$TOKEN_FILE" 2>/dev/null)
echo "start $(date -Is)" >> "$LOG"

now_ms() { date +%s%N; }

while true; do
    stamp=$(date -Is)

    # --- HTTP ---------------------------------------------------------
    t0=$(now_ms)
    BODY=$(wget -q -T 2 -O - "http://[$SERVER6]:$HTTP_PORT/token.txt" 2>/dev/null | tr -d '\r\n')
    t1=$(now_ms)
    if [ -n "$BODY" ] && [ "$BODY" = "$EXPECTED" ]; then
        echo "$stamp HTTP OK latency_ms=$(( (t1 - t0) / 1000000 ))" >> "$LOG"
        http_ok=1
    else
        echo "$stamp HTTP FAIL latency_ms=$(( (t1 - t0) / 1000000 ))" >> "$LOG"
        http_ok=0
    fi

    # --- DNS ----------------------------------------------------------
    t0=$(now_ms)
    ANSWER=$(dig +short +time=1 +tries=1 -6 AAAA "$SERVER_NAME" "@$SERVER6" 2>/dev/null | head -n1)
    t1=$(now_ms)
    if [ -n "$ANSWER" ] && [ "${ANSWER,,}" = "${SERVER6,,}" ]; then
        echo "$stamp DNS OK latency_ms=$(( (t1 - t0) / 1000000 ))" >> "$LOG"
        dns_ok=1
    else
        echo "$stamp DNS FAIL latency_ms=$(( (t1 - t0) / 1000000 ))" >> "$LOG"
        dns_ok=0
    fi

    # --- ICMPv6 -------------------------------------------------------
    t0=$(now_ms)
    if ping -6 -c 1 -W 1 "$SERVER6" >/dev/null 2>&1; then
        t1=$(now_ms)
        echo "$stamp ICMP OK latency_ms=$(( (t1 - t0) / 1000000 ))" >> "$LOG"
        icmp_ok=1
    else
        t1=$(now_ms)
        echo "$stamp ICMP FAIL latency_ms=$(( (t1 - t0) / 1000000 ))" >> "$LOG"
        icmp_ok=0
    fi

    if [ "$http_ok" -eq 1 ] && [ "$dns_ok" -eq 1 ] && [ "$icmp_ok" -eq 1 ]; then
        echo "$stamp RESULT OK" >> "$LOG"
    else
        echo "$stamp RESULT FAIL" >> "$LOG"
    fi

    sleep "$INTERVAL"
done
