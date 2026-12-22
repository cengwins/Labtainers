#!/bin/bash
# Remove every block rule (use this to restart an experiment).
iptables -F SCAN_BLOCK && echo "$(date '+%Y-%m-%d %H:%M:%S') FLUSHED all blocks" >> /var/log/scanlab/blocks.log
iptables -S SCAN_BLOCK
