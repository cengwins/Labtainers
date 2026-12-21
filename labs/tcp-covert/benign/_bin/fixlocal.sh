#!/bin/bash
# Runs once after parameterization on the benign container.
cd /home/benign 2>/dev/null
chmod +x benign_traffic.py 2>/dev/null
touch /var/log/benign_client.log 2>/dev/null
exit 0
