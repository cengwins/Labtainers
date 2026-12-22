#!/bin/bash
set -euo pipefail

IFACE=eth0
ADDRESS="$1"

# Docker starts these interfaces with IPv6 disabled.
echo 0 > "/proc/sys/net/ipv6/conf/$IFACE/disable_ipv6"

# Assign the address only if it is not already present.
if ! ip -6 addr show dev "$IFACE" | grep -Fq "inet6 $ADDRESS "; then
    ip -6 addr add "$ADDRESS" dev "$IFACE"
fi

echo "Configured $IFACE with $ADDRESS"
