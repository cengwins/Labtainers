#!/bin/bash
cd /home/attacker 2>/dev/null
chmod +x covert_send.py run_attack.sh 2>/dev/null
touch /var/log/covert_send.log 2>/dev/null
exit 0

