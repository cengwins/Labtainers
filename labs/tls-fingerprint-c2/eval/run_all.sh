#!/bin/bash
#
# Reproduces the experimental evaluation of the tls-fingerprint-c2 lab.
#
# Run on the Labtainers host (the Linux VM), while the lab is running:
#     labtainer tls-fingerprint-c2        (or rebuild tls-fingerprint-c2)
#     bash eval/run_all.sh
#
# For every attack condition it captures the traffic at the gateway while the
# beacon and a controlled benign workload run on the workstation, then replays
# each capture through detector.py in every mode and at several timing
# thresholds. Results go to eval/results/.
#
# Tunables (environment): INTERVAL, COUNT, UPDATE_INT, CV_LIST

set -u

LAB=tls-fingerprint-c2
WS=$LAB.workstation.student
GW=$LAB.gateway.student
C2_IP=198.51.100.30
WEB_IP=198.51.100.20
INTERVAL=${INTERVAL:-3}
COUNT=${COUNT:-20}
UPDATE_INT=${UPDATE_INT:-6}
CV_LIST=${CV_LIST:-"0.1 0.2 0.3 0.5"}

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/results
mkdir -p "$OUT/pcaps"

SCENARIOS=(
    "naive|--mode naive"
    "shuffle|--mode shuffle"
    "mimic|--mode mimic"
    "mimic_j25|--mode mimic --jitter 0.25"
    "mimic_j50|--mode mimic --jitter 0.5"
    "mimic_j100|--mode mimic --jitter 1.0"
)

for c in $WS $GW; do
    if [ "$(docker inspect -f '{{.State.Running}}' $c 2>/dev/null)" != "true" ]; then
        echo "container $c is not running; start the lab first"
        exit 1
    fi
done

IFACE=$(docker exec $GW ip -o -4 addr show | awk '$4 ~ /^172\.25\.1\.1\// {sub(/@.*/, "", $2); print $2}')
if [ -z "$IFACE" ]; then
    echo "could not find the gateway's internal interface"
    exit 1
fi
echo "gateway internal interface: $IFACE"

GWPID=$(docker inspect -f '{{.State.Pid}}' $GW)
if command -v python3 >/dev/null 2>&1 && command -v nsenter >/dev/null 2>&1; then
    CAPTURE=host
    echo "capturing with eval/capture.py on the host, inside the gateway's network namespace (needs sudo)"
    sudo -v || exit 1
else
    CAPTURE=container
    echo "capturing with tcpdump inside the gateway container"
fi

start_capture() {
    if [ "$CAPTURE" = host ]; then
        sudo rm -f "/tmp/tlsfp_$1.pcap"
        sudo nsenter -t "$GWPID" -n python3 "$HERE/capture.py" "$IFACE" "/tmp/tlsfp_$1.pcap" >/dev/null 2>&1 &
    else
        docker exec $GW rm -f /tmp/$1.pcap
        docker exec -d $GW tcpdump -i "$IFACE" -U -w /tmp/$1.pcap tcp port 443
    fi
    sleep 2
}

stop_capture() {
    if [ "$CAPTURE" = host ]; then
        sudo pkill -INT -f "[c]apture.py $IFACE /tmp/tlsfp_" >/dev/null 2>&1
        sleep 2
        sudo cp "/tmp/tlsfp_$1.pcap" "$OUT/pcaps/$1.pcap" 2>/dev/null
        sudo chown "$(id -u):$(id -g)" "$OUT/pcaps/$1.pcap" 2>/dev/null
        docker cp "$OUT/pcaps/$1.pcap" $GW:/tmp/$1.pcap >/dev/null
    else
        docker exec $GW pkill -INT tcpdump
        sleep 1
        docker cp $GW:/tmp/$1.pcap "$OUT/pcaps/$1.pcap" >/dev/null
    fi
    if [ ! -s "$OUT/pcaps/$1.pcap" ]; then
        echo "capture failed for $1: no packets were saved; stopping"
        exit 1
    fi
    echo "    saved $(du -h "$OUT/pcaps/$1.pcap" | cut -f1) to results/pcaps/$1.pcap"
}

restore() {
    docker exec $GW pkill -INT tcpdump >/dev/null 2>&1
    if [ "${CAPTURE:-}" = host ]; then
        sudo pkill -INT -f "[c]apture.py $IFACE /tmp/tlsfp_" >/dev/null 2>&1
    fi
    docker exec $WS pkill -f traffic_gen.py >/dev/null 2>&1
    docker exec $WS pkill -f beacon.py >/dev/null 2>&1
    docker exec $WS systemctl start traffic.service >/dev/null 2>&1
}
trap restore EXIT

docker exec $WS systemctl stop traffic.service
docker exec $WS pkill -f traffic_gen.py >/dev/null 2>&1
docker exec $WS pkill -f beacon.py >/dev/null 2>&1
docker exec $GW iptables -F FORWARD 2>/dev/null || sudo nsenter -t "$GWPID" -n iptables -F FORWARD 2>/dev/null
docker exec $GW route del -host $C2_IP reject >/dev/null 2>&1

DURATION=$(( INTERVAL * COUNT + 5 ))

for entry in "${SCENARIOS[@]}"; do
    name=${entry%%|*}
    beacon_args=${entry#*|}
    echo
    echo "=== $name: beacon $beacon_args, interval ${INTERVAL}s x $COUNT"
    start_capture "$name"
    docker exec -d -u ubuntu -w /home/ubuntu $WS \
        python3 /home/ubuntu/traffic_gen.py --update-interval "$UPDATE_INT" --duration "$DURATION"
    docker exec -u ubuntu -w /home/ubuntu $WS \
        python3 /home/ubuntu/beacon.py --interval "$INTERVAL" --count "$COUNT" $beacon_args | tail -n 2
    sleep 5
    docker exec $WS pkill -f traffic_gen.py >/dev/null 2>&1
    docker exec $WS pkill -f beacon.py >/dev/null 2>&1
    stop_capture "$name"
done

echo
echo "=== building the blocklist from the naive capture"
docker exec -w /home/ubuntu $GW python3 fingerprint.py -r /tmp/naive.pcap \
    | grep -- "-> $C2_IP:" | grep -o 'ja[34]=[^ ]*' | cut -d= -f2 | sort -u > "$OUT/blocklist.txt"
cat "$OUT/blocklist.txt"
echo "$WEB_IP" > "$OUT/trusted.txt"
docker cp "$OUT/blocklist.txt" $GW:/tmp/blocklist.txt
docker cp "$OUT/trusted.txt" $GW:/tmp/trusted.txt

PCAPS=""
for entry in "${SCENARIOS[@]}"; do
    PCAPS="$PCAPS /tmp/${entry%%|*}.pcap"
done

run_eval() {
    label=$1
    shift
    echo
    echo "=== evaluate: $label"
    docker exec -w /home/ubuntu $GW python3 evaluate.py $PCAPS \
        --c2 $C2_IP -b /tmp/blocklist.txt --run "$label" -o /tmp/eval_$label.csv "$@"
    docker cp $GW:/tmp/eval_$label.csv "$OUT/eval_$label.csv" >/dev/null
}

for cv in $CV_LIST; do
    run_eval "cv$cv" --cv "$cv"
done
run_eval "cv0.3_trusted" --cv 0.3 -t /tmp/trusted.txt

first=1
for f in "$OUT"/eval_*.csv; do
    if [ $first -eq 1 ]; then
        cat "$f"
        first=0
    else
        tail -n +2 "$f"
    fi
done > "$OUT/summary.csv"
rm -f "$OUT"/eval_*.csv

{
    echo "date: $(date -Iseconds)"
    echo "interval: $INTERVAL s, count: $COUNT, benign update interval: $UPDATE_INT s"
    echo "cv thresholds: $CV_LIST (+ 0.3 with trusted webserver)"
    echo "gateway interface: $IFACE"
} > "$OUT/run_info.txt"

echo
echo "done: $OUT/summary.csv"
echo "next: python3 eval/plot.py   (writes summary.md and the charts)"
