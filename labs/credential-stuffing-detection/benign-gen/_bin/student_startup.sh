#!/bin/bash
# Runs automatically when the benign container starts.
# Creates one real source address per simulated user (172.20.0.30 .. .49) so
# each legitimate user logs in from its own distinct IP. This is what keeps
# every benign account at source-fanout = 1 -- the reason the account_aware
# detector never raises a false positive against them.
IFACE=$(ip -o -4 addr show | awk '/172\.20\.0\.3\// {print $2; exit}')
IFACE=${IFACE:-eth0}
for i in $(seq 30 49); do
    sudo ip addr add 172.20.0.$i/24 dev "$IFACE" 2>/dev/null
done
exit 0
