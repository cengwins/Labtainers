#!/bin/bash
#
# Start the benign IPv6 traffic generator in the background.
#
if pgrep -f "benign_traffic.sh" >/dev/null 2>&1; then
    echo "benign traffic is already running"
    exit 0
fi

nohup /home/ubuntu/benign_traffic.sh >/tmp/benign_traffic.out 2>&1 &
echo "benign traffic started; log: /home/ubuntu/.local/result/benign.log"
