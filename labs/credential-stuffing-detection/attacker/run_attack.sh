#!/bin/bash
# Student task: launch the distributed credential-stuffing attack.
# Sends from the 15 real source IPs set up at container start, against the
# victim's login service.
cd "$(dirname "$0")" || exit 1
export TARGET_HOST=172.20.0.2
export TARGET_PORT=PORTPARAM
export BIND_SOURCE=1
export SRC_IPS=$(echo 172.20.0.{10..24} | tr ' ' ',')
python3 attacker.py
