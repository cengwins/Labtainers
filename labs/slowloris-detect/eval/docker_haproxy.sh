#!/bin/bash
# Q6: Slowloris through an L4 HAProxy onto two prefork backends.
# Does not use the graded victim. The 172.25.1.0/24 addresses below are
# local to this script, not the lab's SLNET. Requires the slowloris-it
# image from docker_integration.sh (or builds it the same way if missing).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="slowloris-it"
CNET="sl-hclient"
BNET="sl-hback"

log() { printf '\n== %s\n' "$*"; }

cleanup() {
    docker rm -f slh-proxy slh-b1 slh-b2 slh-atk >/dev/null 2>&1 || true
    docker network rm "$CNET" "$BNET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "missing image $IMAGE; run docker_integration.sh once first" >&2
    exit 1
fi

setup_apache() {
    docker exec "$1" bash -c '
set -e
a2dismod -f mpm_event >/dev/null 2>&1 || true
a2dismod -f mpm_worker >/dev/null 2>&1 || true
a2enmod mpm_prefork >/dev/null
a2enmod status >/dev/null
a2dismod reqtimeout >/dev/null 2>&1 || true
cat > /etc/apache2/mods-available/mpm_prefork.conf <<CONF
<IfModule mpm_prefork_module>
    ServerLimit 28
    MaxRequestWorkers 28
    StartServers 5
</IfModule>
CONF
cat > /etc/apache2/mods-available/status.conf <<CONF
<IfModule mod_status.c>
    <Location /server-status>
        SetHandler server-status
        <RequireAny>
            Require local
            Require ip 172.25.0.0/16
        </RequireAny>
    </Location>
    ExtendedStatus On
</IfModule>
CONF
echo "<html><body>ok</body></html>" > /var/www/html/index.html
echo "ServerName localhost" >> /etc/apache2/apache2.conf
apache2ctl restart
'
}

log "networks"
docker network create --subnet 172.25.1.0/24 --gateway 172.25.1.100 "$CNET"
docker network create --subnet 172.25.3.0/24 --gateway 172.25.3.100 "$BNET"
docker run -d --name slh-b1 --network "$BNET" --ip 172.25.3.10 --privileged "$IMAGE" sleep infinity
docker run -d --name slh-b2 --network "$BNET" --ip 172.25.3.11 --privileged "$IMAGE" sleep infinity
docker run -d --name slh-proxy --network "$CNET" --ip 172.25.1.10 --privileged "$IMAGE" sleep infinity
docker network connect --ip 172.25.3.1 "$BNET" slh-proxy
docker run -d --name slh-atk --network "$CNET" --ip 172.25.1.20 "$IMAGE" sleep infinity

log "apache backends"
setup_apache slh-b1
setup_apache slh-b2

log "haproxy open config"
docker exec slh-proxy apt-get update
docker exec slh-proxy apt-get install -y --no-install-recommends haproxy
docker exec slh-proxy bash -c 'cat > /etc/haproxy/haproxy.cfg <<EOF
global
    maxconn 2000
defaults
    mode tcp
    timeout connect 5s
    timeout client 60s
    timeout server 60s
frontend fe
    bind *:80
    default_backend be
backend be
    balance roundrobin
    server b1 172.25.3.10:80 check
    server b2 172.25.3.11:80 check
EOF
haproxy -c -f /etc/haproxy/haproxy.cfg
haproxy -f /etc/haproxy/haproxy.cfg -D
'
sleep 1
docker exec slh-atk curl -fsS -o /dev/null -w "open_http=%{http_code}\n" --max-time 5 http://172.25.1.10/

log "attack through proxy"
docker cp "$ROOT/attacker/slowloris.py" slh-atk:/tmp/slowloris.py
docker exec slh-atk sed -i \
    -e 's/172.25.0.VICTIMHOST/172.25.1.10/' \
    -e 's/NUM_CONNECTIONS/80/' \
    -e 's/DRIP_INTERVAL/10/' \
    -e 's/RAMP_SECONDS/0/' \
    -e 's/LISTEN_PORT/80/' \
    -e 's/LOGSTEM/1/' \
    /tmp/slowloris.py
docker exec -d slh-atk python3 /tmp/slowloris.py
sleep 8
echo "---- busy during attack, edge open ----"
docker exec slh-proxy curl -fsS --max-time 3 http://172.25.3.10/server-status?auto | grep BusyWorkers || true
docker exec slh-proxy curl -fsS --max-time 3 http://172.25.3.11/server-status?auto | grep BusyWorkers || true
docker cp "$ROOT/extension/compare.py" slh-proxy:/tmp/compare.py
docker exec slh-proxy python3 /tmp/compare.py --target 172.25.1.10 --port 80 --label open --count 10 || true

log "backend timeout only"
for b in slh-b1 slh-b2; do
    docker exec "$b" bash -c '
cat > /etc/apache2/mods-available/reqtimeout.conf <<CONF
<IfModule reqtimeout_module>
    RequestReadTimeout header=12-25,MinRate=1 body=10,MinRate=1
</IfModule>
CONF
a2enmod reqtimeout
apache2ctl restart
'
done
sleep 3
docker exec slh-proxy python3 /tmp/compare.py --target 172.25.1.10 --port 80 --label backend_timeout --count 10
for b in slh-b1 slh-b2; do
    docker exec "$b" bash -c 'a2dismod reqtimeout || true; apache2ctl restart'
done
sleep 2

log "edge cap"
docker exec slh-proxy bash -c 'cat > /etc/haproxy/haproxy.cfg <<EOF
global
    maxconn 2000
defaults
    mode tcp
    timeout connect 5s
    timeout client 30s
    timeout server 30s
frontend fe
    bind *:80
    stick-table type ip size 100k expire 30s store conn_cur
    tcp-request connection track-sc0 src
    tcp-request connection reject if { sc_conn_cur(0) gt 12 }
    default_backend be
backend be
    balance roundrobin
    server b1 172.25.3.10:80 check
    server b2 172.25.3.11:80 check
EOF
haproxy -c -f /etc/haproxy/haproxy.cfg
kill $(pidof haproxy) || true
haproxy -f /etc/haproxy/haproxy.cfg -D
'
sleep 2
docker exec slh-proxy python3 /tmp/compare.py --target 172.25.1.10 --port 80 --label edge --count 10

log "HAPROXY PASSED"
