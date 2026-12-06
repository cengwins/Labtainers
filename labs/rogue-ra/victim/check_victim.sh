#!/bin/bash
#
# Show the victim's IPv6 state.  Use this before, during and after the attack.
#
set -u

. /home/ubuntu/lab_env.sh

IFACE=$(ip -4 -o addr show | awk '/172\.25\.10\.10\// {print $2}' | head -n1 | cut -d@ -f1)

echo "=== IPv6 addresses ($IFACE) ==="
ip -6 addr show dev "$IFACE"
echo
echo "=== IPv6 routing table ==="
ip -6 route
echo
echo "=== route selected for the server ==="
ip -6 route get "$SERVER6" 2>&1
echo
echo "=== ping $SERVER6 (5 packets) ==="
ping -6 -c 5 -W 1 "$SERVER6"
echo
echo "=== DNS lookup $SERVER_NAME via $SERVER6 ==="
dig +short -6 AAAA "$SERVER_NAME" "@$SERVER6"
