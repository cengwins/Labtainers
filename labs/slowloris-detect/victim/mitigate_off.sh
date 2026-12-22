#!/bin/bash
# Revert to the vulnerable baseline: disable mod_reqtimeout and clear the
# per-source connection cap. Useful for comparing before/after.

PORT=LISTEN_PORT
sudo a2dismod reqtimeout >/dev/null 2>&1
sudo timeout 8 systemctl restart apache2 >/dev/null 2>&1 || sudo apache2ctl restart
sudo iptables -D INPUT -p tcp --syn --dport "$PORT" \
    -m connlimit --connlimit-above 12 --connlimit-mask 32 -j REJECT \
    --reject-with tcp-reset 2>/dev/null || true
echo "mitigation disabled (back to vulnerable baseline)"
touch /home/ubuntu/mitigation.log
sudo chown ubuntu:ubuntu /home/ubuntu/mitigation.log
echo "MITIGATION_OFF" >> /home/ubuntu/mitigation.log
