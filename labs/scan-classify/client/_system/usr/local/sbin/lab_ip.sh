#!/bin/bash
#
# lab_ip.sh - move this host from its Docker-assigned address to its lab address.
#
# Why: since Docker 28, the host drops packets that are addressed to a
# container IP but arrive on a different Docker bridge ("direct routing"
# protection).  That breaks any lab in which a container routes between
# Docker networks, as our gateway does.  Docker only protects the addresses it
# assigned itself, so each end host is given a helper address by Docker
# (start.config) and switches to its real lab address here, at every boot.
# On older Docker versions this is harmless.
#
CONF=/etc/scanlab/labip.conf
source $CONF            # LAB_IP, PREFIX, LAB_GW, DOCKER_IP
for i in $(seq 1 120); do
    IF=$(ip -o -4 addr show | awk -v a="$DOCKER_IP" '$4 ~ "^"a"/" {print $2; exit}')
    [ -z "$IF" ] && IF=$(ip -o -4 addr show | awk -v a="$LAB_IP" '$4 ~ "^"a"/" {print $2; exit}')
    [ -n "$IF" ] && break
    sleep 1
done
[ -z "$IF" ] && { echo "lab_ip: no interface"; exit 1; }
sysctl -qw net.ipv4.conf.$IF.promote_secondaries=1
ip addr show dev $IF | grep -q " $LAB_IP/" || ip addr add $LAB_IP/$PREFIX dev $IF
ip addr show dev $IF | grep -q " $DOCKER_IP/" && ip addr del $DOCKER_IP/$PREFIX dev $IF
ip route replace default via $LAB_GW dev $IF
echo "lab_ip: $IF now $LAB_IP (docker helper address $DOCKER_IP removed), gw $LAB_GW"
