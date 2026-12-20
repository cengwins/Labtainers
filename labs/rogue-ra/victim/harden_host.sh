#!/bin/bash
#
# D1 host defense -- reject Router Advertisements that do not come from the
# legitimate router's Ethernet address, then restore the legitimate default
# route and verify that normal IPv6 traffic works again.
#
# Usage:  bash harden_host.sh [legit-link-local] [legit-mac]
#
set -u

. /home/ubuntu/lab_env.sh

LEGIT_LL="${1:-$ROUTER_LL}"
LEGIT_MAC="${2:-$ROUTER_MAC}"
HOME_DIR="/home/ubuntu"
RESULT_DIR="$HOME_DIR/.local/result"
STATUS="$RESULT_DIR/defense_status.txt"
LOGFILE="$RESULT_DIR/defense.log"
TOKEN_FILE="$HOME_DIR/token.txt"

IFACE=$(ip -4 -o addr show | awk '/172\.25\.10\.10\// {print $2}' | head -n1 | cut -d@ -f1)
if [ -z "$IFACE" ]; then
    echo "could not locate the victim interface" >&2
    exit 1
fi

mkdir -p "$RESULT_DIR"
echo "starting defense at $(date -Is)" | tee "$LOGFILE"

# Prefer a selective rule: drop RAs whose Ethernet source is not the real
# router.  Try the legacy backend first and then the nft backend, because
# many current kernels/containers provide only one of the two.  If neither
# backend can install the rule, fall back to a static host rule: ignore all
# Router Advertisements and keep the default route configured below.
IPT6=""
if sudo ip6tables -I INPUT -p icmpv6 --icmpv6-type 134 \
        -m mac ! --mac-source "$LEGIT_MAC" -j DROP 2>/dev/null; then
    IPT6="ip6tables"
elif sudo ip6tables-nft -I INPUT -p icmpv6 --icmpv6-type 134 \
        -m mac ! --mac-source "$LEGIT_MAC" -j DROP 2>/dev/null; then
    IPT6="ip6tables-nft"
fi

if [ -n "$IPT6" ]; then
    echo "installed selective $IPT6 RA guard (legit MAC $LEGIT_MAC)" | tee -a "$LOGFILE"
    # The static route below is authoritative.  Ignore default-router
    # information from any later RA so that a rogue RA cannot remove it.
    sudo sysctl -w "net.ipv6.conf.${IFACE}.accept_ra_defrtr=0" >/dev/null
    echo "disabled accept_ra_defrtr on $IFACE" | tee -a "$LOGFILE"
else
    sudo sysctl -w "net.ipv6.conf.${IFACE}.accept_ra=0" >/dev/null
    sudo sysctl -w "net.ipv6.conf.${IFACE}.accept_ra_defrtr=0" >/dev/null
    echo "no usable ip6tables backend; disabled RA acceptance (accept_ra=0)" | tee -a "$LOGFILE"
fi

# Remove any route learned from the attacker and restore the legitimate one.
sudo ip -6 route flush default 2>/dev/null
sudo ip -6 route add default via "$LEGIT_LL" dev "$IFACE"
# Pin the legitimate router's link-local address to its real Ethernet address
# so that a spoofed source link-layer option cannot poison the neighbour cache.
sudo ip -6 neigh replace "$LEGIT_LL" lladdr "$LEGIT_MAC" dev "$IFACE" nud permanent 2>/dev/null

sleep 2

# Verify recovery with the same three protocols used by the benign traffic.
EXPECTED=$(tr -d '\r\n' < "$TOKEN_FILE" 2>/dev/null)
PROBE="$RESULT_DIR/defense_probe.txt"
: > "$PROBE"

PING_OK=0
if ping -6 -c 4 -W 1 "$SERVER6" >> "$PROBE" 2>&1; then
    PING_OK=1
fi

HTTP_OK=0
BODY=$(wget -q -T 2 -O - "http://[$SERVER6]:$HTTP_PORT/token.txt" 2>/dev/null | tr -d '\r\n')
if [ -n "$BODY" ] && [ "$BODY" = "$EXPECTED" ]; then
    HTTP_OK=1
    echo "http probe: OK" >> "$PROBE"
else
    echo "http probe: FAIL" >> "$PROBE"
fi

DNS_OK=0
ANSWER=$(dig +short +time=1 +tries=1 -6 AAAA "$SERVER_NAME" "@$SERVER6" 2>/dev/null | head -n1)
if [ -n "$ANSWER" ] && [ "${ANSWER,,}" = "${SERVER6,,}" ]; then
    DNS_OK=1
    echo "dns probe: OK ($ANSWER)" >> "$PROBE"
else
    echo "dns probe: FAIL" >> "$PROBE"
fi

{
    echo "ping_ok=$PING_OK"
    echo "http_ok=$HTTP_OK"
    echo "dns_ok=$DNS_OK"
} >> "$PROBE"

if [ "$PING_OK" -eq 1 ]; then
    echo "DEFENSE_OK" > "$STATUS"
    echo "defense successful: the server is reachable again" | tee -a "$LOGFILE"
else
    echo "DEFENSE_FAILED" > "$STATUS"
    echo "defense failed: see defense_probe.txt" | tee -a "$LOGFILE"
fi

if [ "$PING_OK" -eq 1 ] && [ "$HTTP_OK" -eq 1 ] && [ "$DNS_OK" -eq 1 ]; then
    echo "RECOVERY_OK" >> "$STATUS"
    echo "recovery verified: ping, HTTP and DNS all succeed" | tee -a "$LOGFILE"
else
    echo "RECOVERY_FAILED" >> "$STATUS"
    echo "recovery incomplete: ping=$PING_OK http=$HTTP_OK dns=$DNS_OK" | tee -a "$LOGFILE"
fi

if [ -n "$IPT6" ]; then
    {
        sudo "$IPT6" -L INPUT -n -v 2>&1
        echo
        sysctl "net.ipv6.conf.${IFACE}.accept_ra_defrtr" 2>/dev/null
        ip -6 route show default
    } > "$RESULT_DIR/defense_rules.txt" 2>&1
else
    {
        echo "selective RA guard could not be installed"
        echo "accept_ra=0 on $IFACE"
        sysctl "net.ipv6.conf.${IFACE}.accept_ra" 2>/dev/null
    } > "$RESULT_DIR/defense_rules.txt"
fi
exit 0
