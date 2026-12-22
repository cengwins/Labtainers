#!/bin/bash
#
# reference_test.sh - end-to-end test of the scan-classify lab with the reference solution.
#
# Run on the Labtainers host while the lab is running (labtainer scan-classify):
#     cd $LABTAINER_DIR/labs/scan-classify/tests && ./reference_test.sh
# It installs solution/detector.py on the monitor, types the student commands into
# real lab terminals (so Labtainers records the artifacts), and finally runs checkwork.
# Expected result: all six goals "Y".  Takes about 4 minutes.
#
set -u
LAB=scan-classify
HERE=$(cd "$(dirname "$0")" && pwd)
STUDENT_DIR=${LABTAINER_DIR:-$HERE/../../..}/scripts/labtainer-student

term() {  # term <container> <seconds> <command>: type a command into a lab terminal,
            # wait, press Ctrl-C (ends a running detector) and exit
    local c=$LAB.$1.student w=$2; shift 2
    ( printf '%s\n' "$*"; sleep "$w"; printf '\003'; sleep 2; printf 'exit\n' ) | \
        docker exec -i -u ubuntu -w /home/ubuntu -e HOME=/home/ubuntu "$c" script -qfc "bash -i" /dev/null
}

for c in attacker client gateway web fileserver dbserver mgmt monitor; do
    docker ps --format '{{.Names}}' | grep -q "^$LAB.$c.student$" || { echo "lab not running ($c)"; exit 1; }
done

echo "[1/6] installing the reference detector on the monitor"
docker cp "$HERE/../solution/detector.py" $LAB.monitor.student:/home/ubuntu/detector.py
docker exec $LAB.monitor.student chown ubuntu:ubuntu /home/ubuntu/detector.py
docker exec $LAB.monitor.student rm -f /home/ubuntu/alerts.log
docker exec $LAB.gateway.student /usr/local/sbin/unblock_all.sh > /dev/null

echo "[2/6] starting the live detector (130 s) and the basic attack campaign"
term monitor 130 "sudo python3 detector.py" > /tmp/scan-classify-detector.out 2>&1 &
DET=$!
sleep 5
term attacker 85 "./run_campaign.sh basic" | grep -a -E "SCAN_DONE|===" || true
wait $DET
echo "      alerts:"; docker exec $LAB.monitor.student cat /home/ubuntu/alerts.log | sed 's/^/        /'

echo "[3/6] blocking the attacker"
term monitor 6 "python3 blocker.py --once" | grep -a "BLOCK" || true

echo "[4/6] offline analysis of the individual capture"
term monitor 45 "python3 detector.py --pcap offline/traffic.pcap" | grep -a -E "^SCANNER|OFFLINE_SCANNERS" || true

echo "[5/6] gateway state"
docker exec $LAB.gateway.student iptables -S SCAN_BLOCK | sed 's/^/        /'

echo "[6/6] checkwork"
cd "$STUDENT_DIR" && ./bin/checkwork $LAB | grep -E "^ [YN] -"
