#!/bin/bash
PERMLOCKDIR=/var/labtainer/did_param
echo $1 | sudo -S mkdir -p "$PERMLOCKDIR"

source /etc/rogue-dhcp/config.env
NET_PREFIX=$(echo "$LEGIT_SERVER_IP" | cut -d. -f1-3)

echo $1 | sudo -S touch /var/log/detector.log /var/log/defense.log
echo $1 | sudo -S chmod 666 /var/log/detector.log /var/log/defense.log

echo $1 | sudo -S ip link add name br0 type bridge 2>/dev/null || true
echo $1 | sudo -S ip link set br0 type bridge stp_state 0
echo $1 | sudo -S ip link set eth0 master br0
echo $1 | sudo -S ip link set eth1 master br0
echo $1 | sudo -S ip addr add ${NET_PREFIX}.2/24 dev br0 2>/dev/null || true
echo $1 | sudo -S ip link set br0 up
