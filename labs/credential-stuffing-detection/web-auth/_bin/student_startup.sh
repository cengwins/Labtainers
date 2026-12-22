#!/bin/bash
# Runs automatically when the web-auth container starts.
#
# web-auth is the protected login service. It does NOT run the detector or
# mitigator (those live on the monitor container). It runs:
#   app.py         - the login service
#   recv_blocks.py - receives block decisions shipped from the monitor and
#                    writes them to the local blocklist.json that app.py enforces
#   ship_events.py - tails attempts.log and ships each auth event to the monitor
LABHOME=/home/ubuntu
cd "$LABHOME" || exit 0

# Fresh state each run.
rm -f attempts.log blocklist.json ./*.out

# Pre-create attempts.log EMPTY so ship_events.py's tail attaches at offset 0
# and forwards every event (it seeks to end-of-file on open).
: > attempts.log

# Block receiver first, so it is ready when the monitor starts shipping.
nohup python3 recv_blocks.py > recv_blocks.out 2>&1 &
sleep 1
nohup python3 app.py         > app.out         2>&1 &
sleep 1
nohup python3 ship_events.py > ship_events.out 2>&1 &
exit 0
