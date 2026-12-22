#!/bin/bash
# Network-level quarantine on the router (iptables).
# mitigate.sh quarantine|release <ip>
# mitigate.sh list
# Same usage as the resolver's RPZ script, so "nx_detector.py --respond"
# works unchanged here. RPZ only blocks the client's DNS; this rule drops
# everything the client sends through the router.
set -e

log=/home/ubuntu/logs/response.log
action="$1"
ip="$2"

current_ips() {
    # Quarantine rules look like: -A FORWARD -s 172.30.10.103/32 -j DROP
    iptables -S FORWARD | awk '$1 == "-A" && $3 == "-s" && $5 == "-j" && $6 == "DROP" && NF == 6 {
        sub("/32", "", $4); print $4 }'
}

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo."
    exit 1
fi

if [ "$action" = "list" ] && [ "$#" -eq 1 ]; then
    current_ips
    exit 0
fi

if [ "$#" -ne 2 ]; then
    echo "usage: mitigate.sh quarantine|release <ip> | list"
    exit 1
fi
if [ "$action" != "quarantine" ] && [ "$action" != "release" ]; then
    echo "usage: mitigate.sh quarantine|release <ip> | list"
    exit 1
fi

# Ipv4
if [[ ! "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Invalid IPv4 address: $ip"
    exit 1
fi
IFS=. read -r a b c d <<< "$ip"
for part in "$a" "$b" "$c" "$d"; do
    if [[ ! "$part" =~ ^(0|[1-9][0-9]{0,2})$ ]] || [ "$part" -gt 255 ]; then
        echo "Invalid IPv4 address: $ip"
        exit 1
    fi
done

# Open lock file as 9, then wait for exclusive access
exec 9>/run/lock/nxlab-fw.lock
flock -x 9

if [ "$action" = "quarantine" ]; then
    # Insert at the top, before the DNS policy rules; no duplicates.
    if ! iptables -C FORWARD -s "$ip" -j DROP 2> /dev/null; then
        iptables -I FORWARD 1 -s "$ip" -j DROP
    fi
else
    while iptables -D FORWARD -s "$ip" -j DROP 2> /dev/null; do
        :
    done
fi

mkdir -p /home/ubuntu/logs
if [ "$action" = "quarantine" ]; then
    echo "$(date +%s) QUARANTINE $ip" | tee -a "$log"
else
    echo "$(date +%s) RELEASE $ip" | tee -a "$log"
fi
chown ubuntu:ubuntu "$log" 2>/dev/null || true
