#!/bin/bash
#
# Benign IPv6 traffic generator (runs on the victim).
#
# Every second the victim fetches token.txt from the server over IPv6 and
# compares it with its own copy.  A match proves that the request reached
# the real server through the legitimate router.
#
SERVER="2001:db8:1:2::10"
PORT="8080"
HOME_DIR="/home/ubuntu"
RESULT_DIR="$HOME_DIR/.local/result"
LOG="$RESULT_DIR/benign.log"
TOKEN_FILE="$HOME_DIR/token.txt"

mkdir -p "$RESULT_DIR"
EXPECTED=$(tr -d '\r\n' < "$TOKEN_FILE" 2>/dev/null)
echo "start $(date -Is)" >> "$LOG"

while true; do
    BODY=$(wget -q -T 2 -O - "http://[$SERVER]:$PORT/token.txt" 2>/dev/null | tr -d '\r\n')
    if [ -n "$BODY" ] && [ "$BODY" = "$EXPECTED" ]; then
        echo "$(date -Is) RESULT OK" >> "$LOG"
    else
        echo "$(date -Is) RESULT FAIL" >> "$LOG"
    fi
    sleep 1
done
