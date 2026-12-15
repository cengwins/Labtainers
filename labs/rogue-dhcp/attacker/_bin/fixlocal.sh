#!/bin/bash
PERMLOCKDIR=/var/labtainer/did_param
echo $1 | sudo -S mkdir -p "$PERMLOCKDIR"

source /etc/rogue-dhcp/config.env
echo $1 | sudo -S touch /var/log/rogue_attack.log
echo $1 | sudo -S chmod 666 /var/log/rogue_attack.log

echo $1 | sudo -S ip addr add ${ROGUE_SERVER_IP}/24 dev eth0 2>/dev/null || true
echo $1 | sudo -S sysctl -w net.ipv4.ip_forward=1 >/dev/null
