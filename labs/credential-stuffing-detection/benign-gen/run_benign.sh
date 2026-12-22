#!/bin/bash
# Student task: generate legitimate login traffic (one simulated user per
# account, each from its own real source IP) against the victim's login
# service. Runs ~600s (one compressed day).
cd "$(dirname "$0")" || exit 1
export TARGET_HOST=172.20.0.2
export TARGET_PORT=PORTPARAM
export BIND_SOURCE=1
export SRC_IPS=$(echo 172.20.0.{30..49} | tr ' ' ',')
python3 traffic_generator.py
