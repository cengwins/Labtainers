#!/bin/bash
# End-to-end test of the automated assessment (run on the HOST while the lab
# is running, from any directory). It performs the reference solution through
# real terminals, so Labtainers captures the programs' output exactly as for a
# student, applies the defense, and finally runs checkwork.
#
# Usage: evaluation/grading_test.sh            (takes about 5 minutes)
set -u
LAB=c2-beacon-detection
c() { echo "$LAB.$1.student"; }

# Feed command lines (each followed by a pause in seconds) to an interactive
# login shell on a container, through a pseudo-terminal. "^C" sends Ctrl-C.
# Note: only commands that start with the program (or python3/sudo) are
# captured; "timeout python3 x.py" would not be.
tty_run() {
    local container=$1; shift
    ( sleep 3
      while [ $# -gt 0 ]; do
          if [ "$1" = "^C" ]; then printf '\003'; else printf '%s\r' "$1"; fi
          sleep "$2"; shift 2
      done
      printf 'exit\r'; sleep 2 ) |
        script -q -c "docker exec -it -u ubuntu -w /home/ubuntu $(c "$container") bash -l" /dev/null \
        > /dev/null 2>&1
}

INF=$(docker exec "$(c infected)" hostname -I | awk '{print $1}')
SRV=$(docker exec "$(c infected)" grep -oP 'DEFAULT_TARGET = "\K[0-9.]+' /home/ubuntu/beacon.py)
PORT=$(docker exec "$(c infected)" grep -oP 'DEFAULT_PORT = \K[0-9]+' /home/ubuntu/beacon.py)
echo "instance: infected=$INF server=$SRV c2_port=$PORT"

docker exec "$(c gateway)" /home/ubuntu/reset_defense.sh > /dev/null
docker exec "$(c infected)" pkill -f beacon.py
docker exec "$(c benign)" pkill -f benign.py
docker exec -d -u ubuntu -w /home/ubuntu "$(c benign)" bash -c 'python3 benign.py > /dev/null 2>&1'

echo "[1/4] infected: jittered beacon (20 s) then fixed beacon (200 s), stopped with Ctrl-C"
tty_run infected "python3 ~/beacon.py --jitter 0.4" 20 "^C" 3 \
                 "python3 ~/beacon.py" 200 "^C" 3

echo "[2/4] monitor: live detection, evaluation, incident report"
tty_run monitor \
    "python3 ~/extract_flows.py --last 3.3" 5 \
    "python3 ~/detect.py --allowlist ~/approved_services.txt --cv-threshold 0.35" 4 \
    "python3 ~/evaluate.py --cv-threshold 0.35 --use-allowlist" 12 \
    "python3 ~/submit_incident.py $INF $SRV $PORT" 3
docker exec -u ubuntu "$(c monitor)" bash -c \
    'tail -n 6 $(ls -t ~/.local/result/detect.py.stdout.* | head -1) | grep -v PROGRAM'

echo "[3/4] gateway: block the C2 flow"
docker exec "$(c gateway)" /home/ubuntu/defend.sh "$INF" "$SRV" "$PORT" | head -1

echo "[4/4] checkwork"
cd "${LABTAINER_DIR:-$HOME/labtainer/trunk}/scripts/labtainer-student" && ./bin/checkwork "$LAB"
