#!/bin/bash
# Make analyze runnable. The detector runs on the victim, not here.
#     python3 ~/analyze.py
chmod +x /home/ubuntu/detector.py /home/ubuntu/analyze.py 2>/dev/null
# Writable paths for the root-run detector (ubuntu's home, not /root).
touch /home/ubuntu/detector.log /home/ubuntu/detector.summary
echo "$1" | sudo -S chown ubuntu:ubuntu /home/ubuntu/detector.log /home/ubuntu/detector.summary
echo "$1" | sudo -S chmod 666 /home/ubuntu/detector.log /home/ubuntu/detector.summary
