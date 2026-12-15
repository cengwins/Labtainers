#!/bin/bash
PERMLOCKDIR=/var/labtainer/did_param
echo $1 | sudo -S mkdir -p "$PERMLOCKDIR"

echo $1 | sudo -S touch /var/log/client_traffic.log
echo $1 | sudo -S chmod 666 /var/log/client_traffic.log

sleep 3
echo $1 | sudo -S ip route del default 2>/dev/null || true
echo $1 | sudo -S dhclient -r eth0 2>/dev/null || true
echo $1 | sudo -S dhclient -1 eth0
