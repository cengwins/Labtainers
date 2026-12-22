#!/bin/bash
# Runs automatically when the attacker container starts.
# Creates the 14 additional real source addresses (172.20.0.11 .. .24) so the
# container owns 15 distinct IPs in total (.10 is its primary). attacker.py
# binds each request's socket to one of these, making the attack genuinely
# distributed at layer 3 rather than faked with an X-Forwarded-For header.
IFACE=$(ip -o -4 addr show | awk '/172\.20\.0\.10\// {print $2; exit}')
IFACE=${IFACE:-eth0}
for i in $(seq 11 24); do
    sudo ip addr add 172.20.0.$i/24 dev "$IFACE" 2>/dev/null
done
exit 0
