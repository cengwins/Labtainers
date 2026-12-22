#!/bin/bash
# Q6 follow-up: run detector.py on both backends behind the TCP proxy.
# Does not overwrite eval/results_haproxy.csv.
# HAProxy presents 172.25.3.1 as the client address on the backend LAN.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="slowloris-it"
CNET="sl-dclient"
BNET="sl-dback"
OUT="$ROOT/eval/results_haproxy_detector.csv"

log() { printf '\n== %s\n' "$*"; }

cleanup() {
    docker rm -f sld-proxy sld-b1 sld-b2 sld-atk >/dev/null 2>&1 || true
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

install_detector() {
    local container="$1" host_octet="$2"
    docker exec "$container" mkdir -p /home/ubuntu
    docker cp "$ROOT/victim/detector.py" "$container":/home/ubuntu/detector.py
    docker cp "$ROOT/victim/detect_logic.py" "$container":/home/ubuntu/detect_logic.py
    docker exec "$container" sed -i \
        -e "s/172.25.0.VICTIMHOST/172.25.3.${host_octet}/" \
        -e "s/LISTEN_PORT/80/" \
        -e "s/ATTACKERHOST/20/" \
        -e "s/BENIGNHOST/30/" \
        -e "s/CONC_LIMIT/12/" \
        -e "s/SLOW_LIMIT/3/" \
        -e "s/RATE_LIMIT/40/" \
        -e "s/LOGSTEM/1/" \
        /home/ubuntu/detector.py
    docker exec "$container" bash -c 'cat > /home/ubuntu/detector.conf <<EOF
conc_threshold=12
slow_seconds=3
max_byte_rate=40
EOF
chmod 666 /home/ubuntu/detector.conf /home/ubuntu/detector.py'
}

busy_or_unknown() {
    local ip="$1"
    docker exec sld-proxy curl -fsS --max-time 3 "http://${ip}/server-status?auto" 2>/dev/null \
        | awk -F: "/BusyWorkers/{gsub(/ /,\"\",\$2); print \$2; found=1} END{if(!found) print \"timeout\"}"
}

log "networks"
docker network create --subnet 172.25.1.0/24 --gateway 172.25.1.100 "$CNET"
docker network create --subnet 172.25.3.0/24 --gateway 172.25.3.100 "$BNET"
docker run -d --name sld-b1 --network "$BNET" --ip 172.25.3.10 --privileged "$IMAGE" sleep infinity
docker run -d --name sld-b2 --network "$BNET" --ip 172.25.3.11 --privileged "$IMAGE" sleep infinity
docker run -d --name sld-proxy --network "$CNET" --ip 172.25.1.10 --privileged "$IMAGE" sleep infinity
docker network connect --ip 172.25.3.1 "$BNET" sld-proxy
docker run -d --name sld-atk --network "$CNET" --ip 172.25.1.20 "$IMAGE" sleep infinity

log "apache backends"
setup_apache sld-b1
setup_apache sld-b2
install_detector sld-b1 10
install_detector sld-b2 11

log "haproxy open config"
docker exec sld-proxy apt-get update
docker exec sld-proxy apt-get install -y --no-install-recommends haproxy
docker exec sld-proxy bash -c 'cat > /etc/haproxy/haproxy.cfg <<EOF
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
docker exec sld-atk curl -fsS -o /dev/null -w "open_http=%{http_code}\n" --max-time 5 http://172.25.1.10/

log "attack through proxy"
docker cp "$ROOT/attacker/slowloris.py" sld-atk:/tmp/slowloris.py
docker exec sld-atk sed -i \
    -e 's/172.25.0.VICTIMHOST/172.25.1.10/' \
    -e 's/NUM_CONNECTIONS/80/' \
    -e 's/DRIP_INTERVAL/10/' \
    -e 's/RAMP_SECONDS/0/' \
    -e 's/LISTEN_PORT/80/' \
    -e 's/LOGSTEM/1/' \
    /tmp/slowloris.py
docker exec -d sld-atk python3 /tmp/slowloris.py
sleep 8

log "start backend detectors"
docker exec -d sld-b1 python3 /home/ubuntu/detector.py
docker exec -d sld-b2 python3 /home/ubuntu/detector.py
for _ in $(seq 1 20); do
    if docker exec sld-b1 grep -q "DETECTED SLOWLORIS" /home/ubuntu/detector.summary 2>/dev/null \
        && docker exec sld-b2 grep -q "DETECTED SLOWLORIS" /home/ubuntu/detector.summary 2>/dev/null; then
        break
    fi
    sleep 2
done
sleep 4

echo "---- backend1 summary ----"
docker exec sld-b1 cat /home/ubuntu/detector.summary || true
echo "---- backend2 summary ----"
docker exec sld-b2 cat /home/ubuntu/detector.summary || true

docker exec sld-proxy cp /etc/haproxy/haproxy.cfg /root/haproxy.cfg
docker cp "$ROOT/extension/compare.py" sld-proxy:/tmp/compare.py
PROBE="$(docker exec sld-proxy python3 /tmp/compare.py --target 172.25.1.10 --port 80 --label backend_detector --count 10)"
printf '%s\n' "$PROBE"
OK="$(printf '%s\n' "$PROBE" | sed -n 's/.*success=\([0-9][0-9]*\)\/\([0-9][0-9]*\).*/\1/p')"
TOTAL="$(printf '%s\n' "$PROBE" | sed -n 's/.*success=\([0-9][0-9]*\)\/\([0-9][0-9]*\).*/\2/p')"
if [[ -z "$OK" || -z "$TOTAL" ]]; then
    echo "FAIL: probe comparison did not print a success count"
    exit 1
fi
B1_BUSY="$(busy_or_unknown 172.25.3.10)"
B2_BUSY="$(busy_or_unknown 172.25.3.11)"
B1_FLAG=0
B2_FLAG=0
docker exec sld-b1 grep -q "DETECTED SLOWLORIS" /home/ubuntu/detector.summary && B1_FLAG=1 || true
docker exec sld-b2 grep -q "DETECTED SLOWLORIS" /home/ubuntu/detector.summary && B2_FLAG=1 || true
B1_SRC="$(docker exec sld-b1 grep -o 'src=[0-9.]*' /home/ubuntu/detector.summary | head -1 | cut -d= -f2 || true)"
B2_SRC="$(docker exec sld-b2 grep -o 'src=[0-9.]*' /home/ubuntu/detector.summary | head -1 | cut -d= -f2 || true)"
B1_VERIFIED=0
B2_VERIFIED=0
docker exec sld-b1 grep -q MITIGATION_VERIFIED /home/ubuntu/mitigation.log 2>/dev/null && B1_VERIFIED=1 || true
docker exec sld-b2 grep -q MITIGATION_VERIFIED /home/ubuntu/mitigation.log 2>/dev/null && B2_VERIFIED=1 || true

mkdir -p "$ROOT/eval"
{
  echo "label,n_conn,probes_ok,probes_total,backend1_busy,backend2_busy,backend1_detected,backend2_detected,backend1_src,backend2_src,backend1_verified,backend2_verified,source,note"
  echo "backend_detector,80,${OK:-},${TOTAL:-10},${B1_BUSY},${B2_BUSY},${B1_FLAG},${B2_FLAG},${B1_SRC},${B2_SRC},${B1_VERIFIED},${B2_VERIFIED},docker_haproxy_detector,HAProxy presents 172.25.3.1 to the backends"
} > "$OUT"
cat "$OUT"

docker cp sld-b1:/home/ubuntu/detector.summary "$ROOT/eval/docker_haproxy_backend1.summary" || true
docker cp sld-b2:/home/ubuntu/detector.summary "$ROOT/eval/docker_haproxy_backend2.summary" || true

log "HAPROXY DETECTOR RUN FINISHED"
