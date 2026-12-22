#!/bin/bash
# Isolated Docker integration test for slowloris-detect.
# Runs the real client, attack, and detector against Apache prefork.
# The detector sniffs on the victim, which is also where the Labtainers agent runs.
#
# Usage: bash labs/slowloris-detect/eval/docker_integration.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NET="slowloris-it"
IMAGE="slowloris-it"
PHASE="${PHASE_SECONDS:-20}"
SWEEP_CSV="$ROOT/eval/results_docker.csv"
FP_CSV="$ROOT/eval/results_fp.csv"
LOW_SUMMARY="$ROOT/eval/docker_low_threshold.summary"

log() { printf '\n== %s\n' "$*"; }

cleanup() {
  docker rm -f slit-victim slit-attacker slit-benign >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

kill_matching() {
  local container="$1" script="$2"
  docker exec "$container" sh -c \
    "ps -eo pid,args | awk -v s=\"$script\" '\$2==\"python3\" && \$3==s {print \$1}' | xargs -r kill" \
    >/dev/null 2>&1 || true
}

reset_victim() {
  kill_matching slit-victim /home/ubuntu/detector.py
  docker exec slit-victim a2dismod reqtimeout >/dev/null 2>&1 || true
  docker exec slit-victim iptables -F INPUT || true
  docker exec slit-victim apache2ctl restart
  docker exec slit-victim bash -c 'cat > /home/ubuntu/detector.conf <<EOF
conc_threshold=12
slow_seconds=3
max_byte_rate=40
EOF
chmod 666 /home/ubuntu/detector.conf'
}

wait_verified() {
  local i
  for i in $(seq 1 20); do
    if docker exec slit-victim grep -q MITIGATION_VERIFIED /home/ubuntu/mitigation.log 2>/dev/null; then
      return 0
    fi
    sleep 2
  done
  echo "FAIL: detector did not write MITIGATION_VERIFIED"
  docker exec slit-victim cat /home/ubuntu/detector.summary || true
  docker exec slit-victim cat /home/ubuntu/mitigation.log || true
  return 1
}

wait_http() {
  local i
  for i in $(seq 1 15); do
    if docker exec slit-attacker curl -fsS -o /dev/null --max-time 2 http://172.25.0.10/; then
      return 0
    fi
    sleep 2
  done
  return 1
}

parse_during() {
  python3 - <<'PY'
import re, subprocess
log = subprocess.check_output(["docker","exec","slit-benign","cat","/home/ubuntu/benign.log"], text=True)
line = [ln for ln in log.splitlines() if "done phase=during" in ln][-1]
fm = re.search(r"fast_success_rate=([0-9.]+)%", line)
sm = re.search(r"slow_success_rate=([0-9.]+)%", line)
print("%s,%s" % (fm.group(1), sm.group(1)))
PY
}

parse_detector() {
  docker exec slit-victim cat /home/ubuntu/detector.summary 2>/dev/null \
    | python3 "$ROOT/eval/parse_detector_summary.py" -
}

measure_detection() {
  docker exec -d slit-victim python3 /home/ubuntu/detector.py
  local i
  for i in $(seq 1 20); do
    if docker exec slit-victim grep -q "DETECTED SLOWLORIS role=attacker" /home/ubuntu/detector.summary 2>/dev/null; then
      break
    fi
    sleep 2
  done
  sleep 4
}

append_sweep_row() {
  local run="$1" n="$2" drip="$3" rates="$4" det="$5" evidence="$6"
  local row="${run},docker_apache,${n},${drip},during,${rates},${det},${evidence}"
  printf '%s\n' "$row" >> "$SWEEP_CSV"
  printf '%s\n' "$row"
}

log "unit tests"
python3 "$ROOT/eval/test_detect_logic.py"

log "image"
CTX="$(mktemp -d)"
docker build -t "$IMAGE" -f - "$CTX" <<'EOF'
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        apache2 iptables python3 python3-scapy iproute2 curl ca-certificates \
        procps net-tools \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/bash ubuntu \
    && mkdir -p /var/run/apache2 /var/lock/apache2
EOF

log "network"
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.25.0.0/24 --gateway 172.25.0.250 "$NET"

docker run -d --name slit-victim --network "$NET" --ip 172.25.0.10 \
    --privileged "$IMAGE" sleep infinity
docker run -d --name slit-attacker --network "$NET" --ip 172.25.0.20 \
    "$IMAGE" sleep infinity
docker run -d --name slit-benign --network "$NET" --ip 172.25.0.30 \
    "$IMAGE" sleep infinity

log "apache prefork (vulnerable baseline)"
docker exec slit-victim bash -c '
set -e
a2dismod -f mpm_event >/dev/null 2>&1 || true
a2dismod -f mpm_worker >/dev/null 2>&1 || true
a2enmod mpm_prefork >/dev/null
a2enmod status >/dev/null
a2dismod reqtimeout >/dev/null 2>&1 || true
cat > /etc/apache2/mods-available/mpm_prefork.conf <<CONF
<IfModule mpm_prefork_module>
    StartServers             5
    MinSpareServers          5
    MaxSpareServers          10
    ServerLimit              28
    MaxRequestWorkers        28
    MaxConnectionsPerChild   0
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
echo "<html><body><h1>ok</h1></body></html>" > /var/www/html/index.html
echo "ServerName localhost" >> /etc/apache2/apache2.conf
apache2ctl restart
curl -fsS -o /dev/null -w "local_http=%{http_code}\n" --max-time 5 http://127.0.0.1/
'

log "install lab scripts"
docker exec slit-attacker mkdir -p /home/ubuntu
docker exec slit-benign mkdir -p /home/ubuntu
docker exec slit-victim mkdir -p /home/ubuntu
docker cp "$ROOT/attacker/slowloris.py" slit-attacker:/home/ubuntu/slowloris.py
docker cp "$ROOT/benign-gen/clients.py" slit-benign:/home/ubuntu/clients.py
docker cp "$ROOT/victim/detector.py" slit-victim:/home/ubuntu/detector.py
docker cp "$ROOT/victim/detect_logic.py" slit-victim:/home/ubuntu/detect_logic.py
# Substitute the same tokens parameter.config would, using one fixed instance.
TOKENS=(-e 's/VICTIMHOST/10/' -e 's/ATTACKERHOST/20/' -e 's/BENIGNHOST/30/' \
        -e 's/LISTEN_PORT/80/' -e 's/LOGSTEM/1/' -e 's/CONC_LIMIT/12/' \
        -e 's/SLOW_LIMIT/3/' -e 's/RATE_LIMIT/40/' -e 's/RAMP_SECONDS/0/' \
        -e 's/NUM_CONNECTIONS/40/' -e 's/DRIP_INTERVAL/10/')
docker exec slit-attacker sed -i "${TOKENS[@]}" /home/ubuntu/slowloris.py
docker exec slit-benign sed -i "${TOKENS[@]}" /home/ubuntu/clients.py
docker exec slit-benign sed -i "s/PHASE_SECONDS = 30/PHASE_SECONDS = ${PHASE}/" /home/ubuntu/clients.py
docker exec slit-victim sed -i "${TOKENS[@]}" /home/ubuntu/detector.py
docker exec slit-victim bash -c 'cat > /home/ubuntu/detector.conf <<EOF
conc_threshold=12
slow_seconds=3
max_byte_rate=40
EOF
chown -R ubuntu:ubuntu /home/ubuntu
chmod 666 /home/ubuntu/detector.conf'

log "reachability"
docker exec slit-attacker curl -fsS -o /dev/null -w "attacker_http=%{http_code}\n" \
    --max-time 5 http://172.25.0.10/

log "baseline (${PHASE}s)"
docker exec -u ubuntu slit-benign python3 /home/ubuntu/clients.py baseline
docker exec slit-benign grep "RESULT phase=baseline" /home/ubuntu/benign.log

log "attack"
docker exec -d -u ubuntu slit-attacker python3 /home/ubuntu/slowloris.py
sleep 6
docker exec slit-victim curl -fsS --max-time 3 http://127.0.0.1/server-status?auto \
    | grep -E "BusyWorkers|IdleWorkers" || true

log "during (${PHASE}s)"
docker exec -u ubuntu slit-benign python3 /home/ubuntu/clients.py during
docker exec slit-benign grep "RESULT phase=during" /home/ubuntu/benign.log
MAIN_RATES="$(parse_during)"
log "detector applies mitigation after the during-phase measurement"
measure_detection
echo "---- detector summary ----"
docker exec slit-victim cat /home/ubuntu/detector.summary
wait_verified
wait_http || true

log "after (${PHASE}s)"
docker exec -u ubuntu slit-benign python3 /home/ubuntu/clients.py after
docker exec slit-benign grep "RESULT phase=after" /home/ubuntu/benign.log

log "assertions"
docker exec slit-benign grep -q "RESULT phase=baseline verdict=OK" /home/ubuntu/benign.log
docker exec slit-benign grep -q "RESULT phase=during verdict=DEGRADED" /home/ubuntu/benign.log
docker exec slit-benign grep -q "RESULT phase=after fast_verdict=OK" /home/ubuntu/benign.log
docker exec slit-benign grep -q "RESULT phase=after slow_verdict=OK" /home/ubuntu/benign.log
docker exec slit-victim grep -q "DETECTED SLOWLORIS role=attacker" /home/ubuntu/detector.summary
docker exec slit-victim grep -q "BENIGN role=benign" /home/ubuntu/detector.summary
docker exec slit-victim grep -q MITIGATION_VERIFIED /home/ubuntu/mitigation.log
if docker exec slit-victim grep -q "DETECTED SLOWLORIS role=benign" /home/ubuntu/detector.summary; then
    echo "FAIL: benign source was detected with a correct threshold"
    exit 1
fi
MAIN_DET="$(parse_detector)"
docker exec slit-victim cat /home/ubuntu/detector.summary > "$ROOT/eval/docker_main_n40.summary"

log "low threshold should flag benign"
kill_matching slit-victim /home/ubuntu/detector.py
docker exec slit-victim bash -c 'cat > /home/ubuntu/detector.conf <<EOF
conc_threshold=4
slow_seconds=3
max_byte_rate=40
EOF'
docker exec -d slit-victim python3 /home/ubuntu/detector.py
sleep 1
docker exec -d -u ubuntu slit-benign python3 /home/ubuntu/clients.py during
sleep 8
docker exec slit-victim cat /home/ubuntu/detector.summary > "$LOW_SUMMARY"
if docker exec slit-victim grep -q "DETECTED SLOWLORIS role=benign" /home/ubuntu/detector.summary; then
    echo "low threshold flagged benign (expected)"
else
    echo "FAIL: low threshold did not flag benign"
    cat "$LOW_SUMMARY" || true
    exit 1
fi

log "intensity sweep"
kill_matching slit-victim /home/ubuntu/detector.py
kill_matching slit-attacker /home/ubuntu/slowloris.py
reset_victim
if [[ -f "$SWEEP_CSV" ]]; then
  cp "$SWEEP_CSV" "$ROOT/eval/results_docker_retained_before_delay_sweep.csv"
fi
echo "run,source,n_conn,drip_sec,phase,fast_rate,slow_rate,detected_attacker,flagged_benign,detection_delay_s,delay_origin,detection_evidence" > "$SWEEP_CSV"
append_sweep_row "main_N40" 40 10 "$MAIN_RATES" "$MAIN_DET" \
  "same-run during rates and parsed detector summary"

run_sweep() {
  local run="$1" n="$2" drip="$3"
  log "sweep $run N=$n drip=$drip"
  kill_matching slit-attacker /tmp/slowloris.py
  kill_matching slit-victim /home/ubuntu/detector.py
  reset_victim
  docker cp "$ROOT/attacker/slowloris.py" slit-attacker:/tmp/slowloris.py
  docker exec slit-attacker sed -i \
      -e "s/NUM_CONNECTIONS/${n}/" \
      -e "s/DRIP_INTERVAL/${drip}/" \
      -e "s/RAMP_SECONDS/0/" \
      -e "s/LISTEN_PORT/80/" \
      -e "s/VICTIMHOST/10/" \
      -e "s/LOGSTEM/1/" \
      /tmp/slowloris.py
  docker exec -d -u ubuntu slit-attacker python3 /tmp/slowloris.py
  sleep 6
  docker exec -u ubuntu slit-benign python3 /home/ubuntu/clients.py during
  local rates det
  rates="$(parse_during)"
  measure_detection
  det="$(parse_detector)"
  append_sweep_row "$run" "$n" "$drip" "$rates" "$det" \
    "during rates and detector summary from this sweep condition"
  docker exec slit-victim cat /home/ubuntu/detector.summary || true
  kill_matching slit-attacker /tmp/slowloris.py
}

run_sweep sweep_N30 30 10
run_sweep sweep_N50 50 10
run_sweep sweep_N90 90 10
run_sweep sweep_D10 40 10
run_sweep sweep_D20 40 20

log "false-positive conditions"
echo "condition,conc_threshold,slow_seconds,attack,detected_attacker,flagged_benign,detection_delay_s,delay_origin,evidence" > "$FP_CSV"

run_fp() {
  local name="$1" conc="$2" slow="$3" attack="$4"
  log "fp $name"
  kill_matching slit-attacker /tmp/slowloris.py
  kill_matching slit-attacker /home/ubuntu/slowloris.py
  kill_matching slit-victim /home/ubuntu/detector.py
  reset_victim
  docker exec slit-victim bash -c "cat > /home/ubuntu/detector.conf <<EOF
conc_threshold=${conc}
slow_seconds=${slow}
max_byte_rate=40
EOF"
  if [[ "$attack" == "yes" ]]; then
    docker cp "$ROOT/attacker/slowloris.py" slit-attacker:/tmp/slowloris.py
    docker exec slit-attacker sed -i \
        -e "s/NUM_CONNECTIONS/40/" \
        -e "s/DRIP_INTERVAL/10/" \
        -e "s/RAMP_SECONDS/0/" \
        -e "s/LISTEN_PORT/80/" \
        -e "s/VICTIMHOST/10/" \
        -e "s/LOGSTEM/1/" \
        /tmp/slowloris.py
    docker exec -d -u ubuntu slit-attacker python3 /tmp/slowloris.py
    sleep 6
  fi
  docker exec -d -u ubuntu slit-benign python3 /home/ubuntu/clients.py during
  sleep 4
  docker exec -d slit-victim python3 /home/ubuntu/detector.py
  sleep 12
  docker exec slit-victim cat /home/ubuntu/detector.summary || true
  local det
  det="$(parse_detector)"
  local row="${name},${conc},${slow},${attack},${det},observed detector.summary"
  printf '%s\n' "$row" >> "$FP_CSV"
  printf '%s\n' "$row"
  kill_matching slit-benign /home/ubuntu/clients.py
  kill_matching slit-attacker /tmp/slowloris.py
}

run_fp honest_only_correct 12 3 no
run_fp mixed_correct 12 3 yes
run_fp honest_only_threshold4 4 3 no
run_fp mixed_slow_seconds_12 12 12 yes

log "INTEGRATION PASSED"
