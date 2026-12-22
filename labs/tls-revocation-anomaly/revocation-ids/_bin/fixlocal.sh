#!/bin/bash
# Fetch CA, then start the detector.
mkdir -p "$HOME/logs"
cd "$HOME" && nohup sh -c './fetch_ca.sh && python3 revocation_ids.py' > "$HOME/logs/revocation_ids.out" 2>&1 &
