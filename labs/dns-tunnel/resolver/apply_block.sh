#!/bin/bash
#
# apply_block.sh - block a domain on the resolver (dns-tunnel lab, step 8).
#
#   apply_block.sh <domain>     block <domain> and every name under it
#   apply_block.sh --list       show the blocked domains
#   apply_block.sh --clear      remove all blocks
#
# How: BIND Response Policy Zone (RPZ). The policy zone "rpz.local" lives in
# /var/lib/bind/db.rpz.local. For a blocked domain it holds two records:
#     sync-cdn.test.rpz.local.    CNAME .
#     *.sync-cdn.test.rpz.local.  CNAME .
# "CNAME ." means: answer NXDOMAIN. Because named.conf.options sets
# qname-wait-recurse no, the resolver answers at once and does NOT send the
# query to the domain's name server, so a blocked tunnel cannot leak more data.
# Every change bumps the SOA serial and reloads only that zone (rndc reload).
# The detector calls this script as root. Result lines go to blocks.log.
set -u
ZONE=rpz.local
ZFILE=/var/lib/bind/db.rpz.local
LOG=/var/log/dns-tunnel/blocks.log
mkdir -p "$(dirname $LOG)"

now() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

write_zone() {      # $@ = blocked domains
    local tmp serial
    serial=$(date -u +%s)
    tmp=$(mktemp)
    {
        echo "\$TTL 60"
        echo "@ IN SOA localhost. root.localhost. ( $serial 3600 600 86400 60 )"
        echo "@ IN NS localhost."
        echo "; blocked domains (written by apply_block.sh)"
        for d in "$@"; do
            echo "$d CNAME ."
            echo "*.$d CNAME ."
        done
    } > "$tmp"
    chown bind:bind "$tmp"; chmod 644 "$tmp"
    mv "$tmp" "$ZFILE"
    rndc reload $ZONE
}

blocked() { grep -E '^[^;*@$].* CNAME \.$' "$ZFILE" 2>/dev/null | awk '{print $1}'; }

case "${1:-}" in
    ""|-h|--help) sed -n '3,8p' "$0"; exit 1 ;;
    --list)  blocked; exit 0 ;;
    --clear) write_zone && echo "$(now) CLEAR" >> $LOG; exit $? ;;
esac

d=$(echo "$1" | tr 'A-Z' 'a-z' | sed 's/\.$//')
if ! echo "$d" | grep -Eq '^[a-z0-9_-]+(\.[a-z0-9_-]+)+$'; then
    echo "bad domain: $1"; exit 2
fi
if blocked | grep -qx "$d"; then
    echo "$d already blocked"; exit 0
fi
if write_zone $(blocked) "$d"; then
    echo "$(now) BLOCK $d" >> $LOG
    echo "blocked $d"
else
    echo "$(now) FAILED $d" >> $LOG
    echo "rndc reload failed for $d"; exit 1
fi
