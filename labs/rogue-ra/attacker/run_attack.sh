#!/bin/bash
#
# Start the rogue Router Advertisement attack.
# Labtainers gives the student passwordless sudo, so no password is needed.
#
exec sudo python3 /home/ubuntu/rogue_ra.py "$@"
