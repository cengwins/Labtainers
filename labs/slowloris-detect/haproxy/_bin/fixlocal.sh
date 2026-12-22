#!/bin/bash
set -euo pipefail
PW=${1-}
# Labtainers substitutes every occurrence, including in comments.
PORT='LISTEN_PORT'
ALGID='BALANCE_ID'
COUNT='BACKEND_COUNT'

fail() {
    echo "haproxy: $*" >&2
    exit 1
}

case "$PORT" in
    1808[0-9]|18090) ;;
    *) fail "expected a port in 18080..18090" ;;
esac
case "$ALGID" in
    0) ALG=roundrobin ;;
    1) ALG=leastconn ;;
    *) fail "expected balance ID 0 or 1" ;;
esac
case "$COUNT" in
    2|3) ;;
    *) fail "expected 2 or 3 backends" ;;
esac

as_root() {
    printf '%s\n' "$PW" | sudo -S "$@"
}

SERVERS="    server b1 172.25.3.10:${PORT} check
    server b2 172.25.3.11:${PORT} check"
if [ "$COUNT" = "3" ]; then
    SERVERS="${SERVERS}
    server b3 172.25.3.12:${PORT} check"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
write_cfg() {
    local dest="$1"
    local extra="$2"
    cat > "$dest" <<CFG
global
    maxconn 2000
defaults
    mode tcp
    timeout connect 5s
    timeout client 60s
    timeout server 60s
frontend fe_http
    bind *:${PORT}
${extra}
    default_backend be_apache
backend be_apache
    balance ${ALG}
${SERVERS}
CFG
    haproxy -c -f "$dest"
}

write_cfg "$tmp/haproxy.cfg" ""
write_cfg "$tmp/haproxy.cfg.defend" "    stick-table type ip size 100k expire 30s store conn_cur
    tcp-request connection track-sc0 src
    tcp-request connection reject if { sc_conn_cur(0) gt 12 }"

# Validate both variants before replacing any lab files.
cfg=/etc/haproxy/haproxy.cfg
as_root install -o ubuntu -g ubuntu -m 0644 "$tmp"/haproxy.cfg{,.defend} /home/ubuntu/
printf '%s\n' "$PW" | sudo -S cp -T "$tmp/haproxy.cfg" "$cfg"
as_root haproxy -c -f "$cfg" || fail "installed configuration check failed"

listeners() {
    as_root ss -Hlnpt "sport = :$PORT" |
        awk -v port="$PORT" '$4 == "0.0.0.0:" port || $4 == "*:" port'
}

if [ -d /run/systemd/system ]; then
    as_root timeout 8 systemctl enable haproxy
    as_root timeout 8 systemctl restart haproxy
    as_root timeout 8 systemctl is-active --quiet haproxy
else
    # No service manager: don't share a stale frontend or kill another process.
    before=$(listeners)
    [ -z "$before" ] || fail "port $PORT already has a wildcard listener"
    as_root haproxy -f "$cfg" -D || fail "daemon startup failed"
fi
after=$(listeners)
[[ "$after" == *'("haproxy",pid='* ]] || fail "no HAProxy listener on port $PORT"
