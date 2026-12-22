#!/bin/bash
#
# Block forwarded traffic from a suspected C2 source to its destination,
# without otherwise disturbing the FORWARD chain.
#
# Usage: sudo ./defend.sh <infected_ip> <server_ip> <port>
#
set -euo pipefail

if [ "$#" -lt 3 ]; then
    echo "Usage: $0 <infected_ip> <server_ip> <port>" >&2
    exit 1
fi

SRC="$1"
DST="$2"
PORT="$3"

iptables -I FORWARD 1 -s "$SRC" -d "$DST" -p tcp --dport "$PORT" -j DROP
echo "Blocked forwarding from $SRC to $DST:$PORT"
iptables -L FORWARD -n --line-numbers
