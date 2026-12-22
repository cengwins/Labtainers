#!/bin/bash
#
# Records the live runs for the experimental evaluation (proposal, section 6).
# Run on the Labtainers host while the lab is running:
#
#   bash labs/slow-scan/tests/record_runs.sh <output directory>
#
# Scan runs:   every delay in DELAYS with every seed in SEEDS, next to benign
#              client traffic. The seed sets the port order and the jitter.
# Benign runs: client traffic only, once per seed. Longer than the proposed
#              detector's 600 s window, so that the window fills up.
#
# The defaults take about 2 hours. A finished run is skipped when the script is
# started again with the same directory, so it can be interrupted. Quick trial:
#
#   DELAYS=1 SEEDS=1 BENIGN_SECONDS=30 bash record_runs.sh /tmp/trial
#
# Per run: <run>.conn (the monitor's log), <run>.benign and <run>.scan (what the
# client and the attacker did). runs.csv lists the finished runs with their
# ground-truth labels. evaluate.py turns the directory into metrics.
#
set -u
DELAYS=${DELAYS:-1 10 30}
SEEDS=${SEEDS:-1 2 3 4 5}
BENIGN_SECONDS=${BENIGN_SECONDS:-660}
PORTS=20-35                # 16 ports, of which only 22 is open
PORT_COUNT=16
JITTER=0.3
VICTIM=172.20.0.30
CONN=/var/log/slowscan/conn.log

[ $# = 1 ] || { echo "usage: $0 <output directory>"; exit 2; }
out=$1
die() { echo "FAIL  $*" >&2; exit 1; }
on()  { local user=$1 c=$2; shift 2; docker exec -u "$user" "slow-scan.$c.student" "$@"; }

for c in attacker client victim; do
    [ "$(docker inspect -f '{{.State.Running}}' "slow-scan.$c.student" 2>/dev/null)" = true ] \
        || die "slow-scan.$c.student is not running; start the lab with: rebuild slow-scan"
done
on root victim systemctl is-active --quiet slowscan-monitor || die "the monitor is not running on the victim"
port1=$(on root victim awk '/^ExecStart=/ {print $3}' /etc/systemd/system/testsvc1.service)
port2=$(on root victim awk '/^ExecStart=/ {print $3}' /etc/systemd/system/testsvc2.service)
[ -n "$port1" ] && [ -n "$port2" ] || die "cannot read the personal service ports"
mkdir -p "$out" || die "cannot create $out"
[ -f "$out/runs.csv" ] || echo "run,label,delay,seed" > "$out/runs.csv"

# The client's normal traffic has a fixed seed and no end: replace it during the runs.
cleanup() {
    on root attacker pkill -f scan.py
    on root client pkill -f benign_traffic.py
    on root client systemctl start slowscan-benign
}
trap cleanup EXIT
trap 'exit 130' INT TERM
on root client systemctl stop slowscan-benign || die "cannot stop the client's traffic service"
on root victim /usr/local/bin/slowscan-defense off >/dev/null || die "cannot turn the defense off"

# record <run> <label> <delay or empty> <seed> <seconds of benign traffic>
record() {
    local run=$1 label=$2 delay=$3 seed=$4 seconds=$5 first benign_pid
    if grep -q "^$run," "$out/runs.csv"; then echo "$run: already recorded"; return; fi
    echo "$(date +%T) $run (about $seconds s)"
    first=$(( $(on root victim cat "$CONN" | wc -l) + 1 ))

    on ubuntu client python3 /usr/bin/benign_traffic.py --seed "$seed" --startup-delay 0 \
        --duration "$seconds" --test-ports "$port1" "$port2" > "$out/$run.benign" &
    benign_pid=$!
    if [ "$label" = scan ]; then
        on ubuntu attacker python3 /home/ubuntu/scan.py "$VICTIM" --ports "$PORTS" --delay "$delay" \
            --jitter "$JITTER" --random-order --seed "$seed" > "$out/$run.scan" || die "$run: scan.py failed"
        grep -q 'END status=complete' "$out/$run.scan" || die "$run: the scan did not complete"
    fi
    wait "$benign_pid" || die "$run: benign_traffic.py failed"
    sleep 5      # the monitor writes a TIMEOUT up to 3 s late
    on root victim tail -n "+$first" "$CONN" > "$out/$run.conn" || die "$run: cannot copy $CONN"
    grep -q "src=172.20.0.20 " "$out/$run.conn" || die "$run: the monitor logged no client traffic"
    echo "$run,$label,$delay,$seed" >> "$out/runs.csv"      # last: only complete runs are listed
}

for seed in $SEEDS; do
    for delay in $DELAYS; do
        # a little longer than the slowest scan that the jitter allows
        seconds=$(awk -v d="$delay" -v n="$PORT_COUNT" -v j="$JITTER" 'BEGIN {print int((n - 1) * d * (1 + j / 2)) + 10}')
        record "scan_${delay}s_seed$seed" scan "$delay" "$seed" "$seconds"
    done
    record "benign_seed$seed" benign "" "$seed" "$BENIGN_SECONDS"
done
echo "Done. Next: python3 $(dirname "$0")/evaluate.py $out"
