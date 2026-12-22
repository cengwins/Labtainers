#!/bin/bash
# Student task: (re)start YOUR detector after editing detector.py.
#
# The lab boots with detector.py already running (the unmodified stub). Once
# you have implemented the account_aware policy, run this script to replace the
# running detector with your edited version. Do this BEFORE generating benign
# traffic or launching the attack -- the detector tails attempts.log from where
# it currently ends, so it must be running before the first login attempt.
#
# Each time you change detector.py, run this script again to reload it.
# It runs in the foreground so you can watch the alerts; stop it with Ctrl+C.
cd "$(dirname "$0")" || exit 1

# Stop whatever detector is currently running (the boot stub, or a previous
# edit of yours). This does not match this script (run_detector.sh).
pkill -f 'python3 detector.py' 2>/dev/null
sleep 1

echo "[run_detector] starting your detector.py (Ctrl+C to stop)"
python3 detector.py
