#!/bin/bash
#
# D1 host defense -- reject Router Advertisements that do not come from the
# legitimate router's Ethernet address, then restore a static default route.
#
# Usage:  bash harden_host.sh [legit-link-local] [legit-mac]
#
# The defaults match the router MAC in config/start.config:
#   aa:bb:cc:00:00:01  ->  fe80::a8bb:ccff:fe00:1
#
set -u

LEGIT_LL="${1:-fe80::a8bb:ccff:fe00:1}"
LEGIT_MAC="${2:-aa:bb:cc:00:00:01}"
SERVER6="2001:db8:1:2::10"
HOME_DIR="/home/ubuntu"
RESULT_DIR="$HOME_DIR/.local/result"
STATUS="$RESULT_DIR/defense_status.txt"
LOGFILE="$RESULT_DIR/defense.log"

IFACE=$(ip -4 -o addr show | awk '/172\.25\.10\.10\// {print $2}' | head -n1 | cut -d@ -f1)
if [ -z "$IFACE" ]; then
    echo "could not locate the victim interface" >&2
    exit 1
fi

mkdir -p "$RESULT_DIR"
echo "starting defense at $(date -Is)" | tee "$LOGFILE"

# Prefer a selective rule: drop RAs whose Ethernet source is not the real
# router.  If the kernel/container does not provide the ip6_tables filter
# table, fall back to a static host rule: ignore all Router Advertisements
# and keep the default route configured below.
if sudo ip6tables -I INPUT -p icmpv6 --icmpv6-type 134 \
        -m mac ! --mac-source "$LEGIT_MAC" -j DROP 2>/dev/null; then
    echo "installed selective ip6tables RA guard (legit MAC $LEGIT_MAC)" | tee -a "$LOGFILE"
else
    sudo sysctl -w "net.ipv6.conf.${IFACE}.accept_ra=0" >/dev/null
    sudo sysctl -w "net.ipv6.conf.${IFACE}.accept_ra_defrtr=0" >/dev/null
    echo "ip6tables unavailable; disabled RA acceptance (accept_ra=0)" | tee -a "$LOGFILE"
fi

# Remove any route learned from the attacker and restore the legitimate one.
sudo ip -6 route flush default 2>/dev/null
sudo ip -6 route add default via "$LEGIT_LL" dev "$IFACE"
# Pin the legitimate router's link-local address to its real Ethernet address
# so that a spoofed source link-layer option cannot poison the neighbour cache.
sudo ip -6 neigh replace "$LEGIT_LL" lladdr "$LEGIT_MAC" dev "$IFACE" nud permanent 2>/dev/null

sleep 2

ping -6 -c 4 -W 1 "$SERVER6" > "$RESULT_DIR/defense_ping.txt" 2>&1
if grep -q " 0% packet loss" "$RESULT_DIR/defense_ping.txt"; then
    echo "DEFENSE_OK" > "$STATUS"
    echo "defense successful: the server is reachable again" | tee -a "$LOGFILE"
else
    echo "DEFENSE_FAILED" > "$STATUS"
    echo "defense failed: see defense_ping.txt" | tee -a "$LOGFILE"
fi

sudo ip6tables -L INPUT -n -v > "$RESULT_DIR/defense_rules.txt" 2>&1
exit 0
