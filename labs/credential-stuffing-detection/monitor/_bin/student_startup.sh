#!/bin/bash
# Runs automatically when the monitor container starts.
#
# The monitor is the dedicated detection/defense node. It runs:
#   recv_events.py - receives the auth-event feed from web-auth and appends it
#                    to the local attempts.log that the detector/analyzer read
#   detector.py    - the alert-only detector (ships as a STUB; account_aware is
#                    the student's task)
#   mitigate.py    - turns alerts into blocklist.json entries
#   ship_blocks.py - ships blocklist.json back to web-auth for enforcement
#
# detector.py is started here so the pipeline is live out of the box, but it is
# the file the student implements. After editing it, the student runs
# ./run_detector.sh to reload it -- BEFORE generating traffic, since it tails
# attempts.log from its current end.
LABHOME=/home/ubuntu
cd "$LABHOME" || exit 0

# Fresh state each run.
rm -f attempts.log alerts.log blocklist.json mitigate_actions.log assessment_summary.txt ./*.out

# Pre-create the tailed input files EMPTY so detector.py (attempts.log) and
# mitigate.py (alerts.log) attach at offset 0 and catch every subsequent line.
: > attempts.log
: > alerts.log

# Event receiver first, so it is ready for web-auth's feed.
nohup python3 recv_events.py > recv_events.out 2>&1 &
sleep 1
nohup python3 mitigate.py    > mitigate.out    2>&1 &
nohup python3 ship_blocks.py > ship_blocks.out 2>&1 &
nohup python3 detector.py    > detector.out    2>&1 &
exit 0
