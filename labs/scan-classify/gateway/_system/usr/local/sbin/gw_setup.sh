#!/bin/bash
#
# gw_setup.sh - router, traffic mirror and block chain for the scan-classify gateway.
# Started by gwsetup.service at every boot of the container.
#
LOG=/var/log/scanlab/gw_setup.log
mkdir -p /var/log/scanlab
exec >>"$LOG" 2>&1
echo "$(date '+%F %T') gw_setup starting"

ifname() {   # interface holding a given IPv4 address
    ip -o -4 addr show | awk -v a="$1" '$4 ~ "^"a"/" {print $2; exit}'
}

# Labtainers attaches the networks after the container boots: wait for all four.
for i in $(seq 1 120); do
    EXT=$(ifname 203.0.113.1); INT=$(ifname 192.168.1.1)
    MGMT=$(ifname 192.168.2.1); MON=$(ifname 10.0.0.1)
    if [ -n "$EXT" ] && [ -n "$INT" ] && [ -n "$MGMT" ] && [ -n "$MON" ]; then
        break
    fi
    sleep 1
done
echo "interfaces: EXT=$EXT INT=$INT MGMT=$MGMT MON=$MON"
if [ -z "$MON" ]; then
    echo "ERROR: interfaces missing"; exit 1
fi

sysctl -w net.ipv4.ip_forward=1
# no ICMP redirects, so hosts keep sending everything through the gateway
for f in /proc/sys/net/ipv4/conf/*/send_redirects; do echo 0 > "$f"; done

iptables -F; iptables -X
iptables -t mangle -F; iptables -t mangle -X
iptables -t nat -F

# Mirror every packet that enters from the EXT, INT or MGMT networks to the monitor.
# (TEE copies the packet and routes the copy to 10.0.0.2; the original is untouched.)
for IF in "$EXT" "$INT" "$MGMT"; do
    iptables -t mangle -A PREROUTING -i "$IF" -j TEE --gateway 10.0.0.2
done

# The monitor is not routed to/from the other networks.
iptables -A FORWARD -i "$MON" -j DROP
iptables -A FORWARD -o "$MON" -j DROP

# Block chain filled by block_agent.py on request of the monitor.
iptables -N SCAN_BLOCK
iptables -I FORWARD 1 -j SCAN_BLOCK
iptables -A FORWARD -j ACCEPT

# keep the docker host routes away from the lab traffic
echo "$(date '+%F %T') gw_setup done"
iptables -S
touch /var/run/scanlab_gw_ready
