#!/bin/bash
#
# Start the rogue RA detector.
# Labtainers gives the student passwordless sudo, so no password is needed.
#
exec sudo python3 /home/ubuntu/ra_detector.py "$@"
