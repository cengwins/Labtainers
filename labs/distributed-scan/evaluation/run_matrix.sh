#!/bin/bash
# Runs the experiment matrix on a running distributed-scan lab (from the
# Labtainers host) and scores every run with aggregator/evaluate.py.
#
# Usage: evaluation/run_matrix.sh <outdir> [run ...]
# Run ids: n<N>-<port|host|random>-<c2|noc2>[-mit]
#   N=1 uses scan1 only, N=3 all three workers; c2 = benign monitor on;
#   mit = mitigate.py blocks flagged sources during the run.
set -u
OUT=$1; shift
HERE=$(cd "$(dirname "$0")" && pwd)
EVAL=$HERE/../aggregator/evaluate.py
RUNS=${*:-"n3-port-c2 n3-port-noc2 n1-port-c2 n1-port-noc2 n3-host-c2 n3-host-noc2
           n3-random-c2 n3-random-noc2 n3-port-c2-mit n1-host-c2 n1-random-c2"}
BASELINE=40  # s of benign-only traffic before each scan (> monitor period)

u() { docker exec -u ubuntu -w /home/ubuntu distributed-scan.$1.student bash -c "$2"; }
root() { docker exec distributed-scan.$1.student bash -c "$2"; }
now() { u aggregator 'date +%s.%N'; }
cp_out() { docker cp -q distributed-scan.$1.student:$2 $3; }

# keep the lines of a log that fall in [from, to]; JSONL by "ts", text by its UTC timestamp
cut_window() {
    python3 - "$@" <<'EOF'
import calendar, json, sys, time
path, out, lo, hi = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
with open(path) as f, open(out, 'w') as o:
    for line in f:
        if not line.strip():
            continue
        if line.startswith('{'):
            ts = float(json.loads(line)['ts'])
        else:
            ts = calendar.timegm(time.strptime(line[:19], '%Y-%m-%d %H:%M:%S'))
        if lo <= ts <= hi:
            o.write(line)
EOF
}

mkdir -p "$OUT"
u client1 "pgrep -f '[t]raffic_gen.py user' >/dev/null || setsid nohup ./traffic_gen.py user >> /tmp/traffic.log 2>&1 < /dev/null &"

for run in $RUNS; do
    IFS=- read -r n strategy c2 mit <<< "$run"
    case $n in
        n1) workers=203.0.113.11 ;;
        n3) workers=203.0.113.11,203.0.113.12,203.0.113.13 ;;
    esac
    benign=203.0.113.50
    d=$OUT/$run
    mkdir -p "$d"
    echo "== $run ($(date +%H:%M:%S))"

    # fresh detector state on every sensor and the aggregator, empty block list
    for h in web ssh db; do root $h "systemctl restart sensor"; done
    root aggregator "systemctl restart aggregator"
    u aggregator "./mitigate.py --reset" > /dev/null
    u client2 "pkill -f '[t]raffic_gen.py monitor'"
    if [ "$c2" = c2 ]; then
        benign=$benign,203.0.113.51
        u client2 "setsid nohup ./traffic_gen.py monitor >> /tmp/traffic.log 2>&1 < /dev/null &"
    fi
    if [ "${mit:-}" = mit ]; then
        u aggregator "setsid nohup ./mitigate.py --new-only > /tmp/mitigate.log 2>&1 < /dev/null &"
    fi
    sleep $BASELINE

    start=$(now)
    u scan1 "./coordinator.py --workers $workers --strategy $strategy" > "$d/coordinator.txt"
    sleep 15  # let the last events and alerts arrive
    end=$(now)
    [ "${mit:-}" = mit ] && u aggregator "pkill -f '[m]itigate.py'; cat /tmp/mitigate.log" > "$d/mitigate.txt"

    from=$(python3 -c "print($start - $BASELINE - 5)")
    tmp=$(mktemp -d)
    cp_out aggregator /var/log/aggregator/events.jsonl $tmp/events.jsonl
    cp_out aggregator /var/log/aggregator/alerts.jsonl $tmp/alerts.jsonl
    for h in web ssh db; do cp_out $h /var/log/sensor/alerts.log $tmp/local-$h.log; done
    cp_out router /var/log/router/blocks.log $tmp/blocks.log 2>/dev/null || : > $tmp/blocks.log
    cp_out client1 /tmp/traffic.log $tmp/client1.log
    for f in events.jsonl alerts.jsonl local-web.log local-ssh.log local-db.log blocks.log client1.log; do
        cut_window $tmp/$f "$d/$f" "$from" "$end"
    done
    rm -r $tmp
    echo "start=$start end=$end workers=$workers strategy=$strategy benign=$benign" > "$d/run.txt"

    extra=()
    if [ "${mit:-}" = mit ]; then
        probes=$(u scan1 "python3 -c 'exec(open(\"coordinator.py\").read().split(\"def split\")[0]); print(3 * len(PORTS))'")
        extra=(--blocks-log "$d/blocks.log" --expected-probes "$probes")
    fi
    python3 "$EVAL" --events "$d/events.jsonl" --alerts "$d/alerts.jsonl" \
        --local-alerts "$d/local-web.log" "$d/local-ssh.log" "$d/local-db.log" \
        --attackers "$workers" --benign "$benign" --start "$start" --end "$end" \
        --block-latency 1 --utc-logs --json-out "$d/metrics.json" ${extra[@]+"${extra[@]}"} > "$d/report.txt"
    grep -E "^(local|central) " "$d/report.txt"
done
