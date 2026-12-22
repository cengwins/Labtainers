#!/bin/bash
# DNS policy on the router: clients may only use the internal resolver.
# Without it, an infected host could ask another DNS server directly (or the
# router itself) and neither the sensor nor the RPZ quarantine on the
# resolver would see it.
#
#   fwpolicy.sh apply    add the rules (idempotent; run at every boot)
#   fwpolicy.sh status   show the rules with packet counters
#   fwpolicy.sh remove   remove the DNS rules (to show the bypass)
#
# DRYRUN=1 prints the iptables commands instead of running them.

lan=172.30.10.0/24
resolver=172.30.20.10

ipt() { if [ -n "$DRYRUN" ]; then echo "iptables $*"; else iptables "$@"; fi; }

rules() {   # chain protocol port [extra match]
    cat <<RULES
FORWARD udp 53 ! -d $resolver
FORWARD tcp 53 ! -d $resolver
FORWARD tcp 853
INPUT udp 53
INPUT tcp 53
INPUT tcp 853
RULES
}

if [ -z "$DRYRUN" ] && [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo."
    exit 1
fi

case "$1" in
  apply)
    rules | while read -r chain proto port extra; do
        # shellcheck disable=SC2086
        ipt -C "$chain" -s "$lan" -p "$proto" --dport "$port" $extra -j DROP 2>/dev/null ||
            ipt -A "$chain" -s "$lan" -p "$proto" --dport "$port" $extra -j DROP
    done ;;
  remove)
    rules | while read -r chain proto port extra; do
        # shellcheck disable=SC2086
        while ipt -D "$chain" -s "$lan" -p "$proto" --dport "$port" $extra -j DROP 2>/dev/null; do
            [ -n "$DRYRUN" ] && break
        done
    done ;;
  status)
    ipt -L FORWARD -v -n --line-numbers
    ipt -L INPUT -v -n --line-numbers ;;
  *)
    echo "usage: fwpolicy.sh apply|status|remove"; exit 1 ;;
esac
