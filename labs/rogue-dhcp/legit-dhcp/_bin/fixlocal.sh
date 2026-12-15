#!/bin/bash
PERMLOCKDIR=/var/labtainer/did_param
echo $1 | sudo -S mkdir -p "$PERMLOCKDIR"

source /etc/rogue-dhcp/config.env
NET_PREFIX=$(echo "$LEGIT_SERVER_IP" | cut -d. -f1-3)

echo $1 | sudo -S bash -c "cat > /etc/dnsmasq.conf << DNSCONF
interface=eth0
listen-address=${LEGIT_SERVER_IP}
bind-interfaces
dhcp-authoritative
dhcp-range=${NET_PREFIX}.100,${NET_PREFIX}.150,${NETMASK},${LEASE_TIME}s
dhcp-option=3,${LEGIT_GATEWAY}
dhcp-option=6,${LEGIT_DNS}
address=/corp.local/${LEGIT_SERVER_IP}
address=/gateway.local/${LEGIT_GATEWAY}
log-dhcp
log-facility=/var/log/dnsmasq.log
DNSCONF"

echo $1 | sudo -S ip addr add ${LEGIT_SERVER_IP}/24 dev eth0 2>/dev/null || true
echo $1 | sudo -S ip addr add ${LEGIT_GATEWAY}/24 dev eth0 2>/dev/null || true
echo $1 | sudo -S systemctl stop systemd-resolved 2>/dev/null || true
echo $1 | sudo -S killall dnsmasq 2>/dev/null || true
echo $1 | sudo -S dnsmasq -C /etc/dnsmasq.conf
