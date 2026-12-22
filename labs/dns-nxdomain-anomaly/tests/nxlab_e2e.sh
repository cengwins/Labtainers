#!/bin/bash
# nxlab_e2e.sh -- end-to-end test of the dns-nxdomain-anomaly lab, run on the
# Labtainers VM host (not inside a container).
#
# The roles (benign, misconfigured, infected) are random per student; the test
# reads them from /etc/nxlab/role in each client.
#   1. Start the lab yourself:  labtainer -r dns-nxdomain-anomaly   (new email)
#   2. Right away (within 2 minutes) run:  bash labs/dns-nxdomain-anomaly/tests/nxlab_e2e.sh [options]
#
# Options:
#   --quick     skip the detector experiment (tasks 9-11, about 38 minutes)
#   --repeat N  run the experiment N times with different seeds (N x 38 min)
#   --no-edge   skip the edge cases (each restarts the lab once, ~3 min each)
#   --out DIR   where to write the report and evidence (default: ~/nxlab-e2e-<date>)
#
# What it does, automatically, through "docker exec":
#   tasks 1-12 of read_first.txt with checks, then stoplab + checkwork (expects 11/11),
#   then edge cases, each graded by checkwork: swapped labels, DNS policy removed,
#   quarantine released, false alarm in alerts.log. It finishes with a clean run.
# The live detectors run as root inside the containers (no sudo prompt); everything
# else runs as the lab user "ubuntu".
set -u

LAB=dns-nxdomain-anomaly
QUICK=0; EDGE=1; REPEAT=1
OUT="$HOME/nxlab-e2e-$(date +%Y%m%d-%H%M)"
while [ $# -gt 0 ]; do
    case "$1" in
        --quick) QUICK=1 ;;
        --no-edge) EDGE=0 ;;
        --repeat) REPEAT="$2"; shift ;;
        --out) OUT="$2"; shift ;;
        *) echo "unknown option $1"; exit 1 ;;
    esac
    shift
done
mkdir -p "$OUT/evidence"
REPORT="$OUT/report.txt"
: > "$REPORT"
PASS=0; FAIL=0

log()  { echo "[$(date +%H:%M:%S)] $*" | tee -a "$REPORT"; }
ok()   { PASS=$((PASS+1)); log "PASS  $*"; }
bad()  { FAIL=$((FAIL+1)); log "FAIL  $*"; }
check() { # description, command (true = pass)
    local d="$1"; shift
    if "$@"; then ok "$d"; else bad "$d"; fi
}

cname() { docker ps -a --format '{{.Names}}' | grep -E "^${LAB}[.-]$1[.-]" | head -1; }
cx()  { local c; c=$(cname "$1"); shift; docker exec -u ubuntu -e TERM=xterm -e HOME=/home/ubuntu -w /home/ubuntu "$c" bash -lc "$*"; }
# root: no login shell (-c, not -lc). Root's login profile in the Labtainers images
# prints "TERM environment variable not set." and exits before running the command.
RPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
cxr() { local c; c=$(cname "$1"); shift; docker exec -u root -e TERM=xterm -e PATH=$RPATH -e HOME=/home/ubuntu -w /home/ubuntu "$c" bash -c "$*"; }
cxd() { local c; c=$(cname "$1"); shift; docker exec -d -u root -e TERM=xterm -e PATH=$RPATH -e HOME=/home/ubuntu -w /home/ubuntu "$c" bash -c "$*"; }
export LAB RPATH; export -f cname cx cxr   # used inside "bash -c" checks

wait_for() { # seconds, description, command
    local t="$1" d="$2"; shift 2
    local end=$((SECONDS + t))
    while [ $SECONDS -lt $end ]; do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 5
    done
    log "timeout ($t s) waiting for: $d"
    return 1
}

STUDENT_DIR="${LABTAINER_DIR:-$HOME/labtainer/trunk}/scripts/labtainer-student"
[ -d "$STUDENT_DIR" ] || STUDENT_DIR="$(dirname "$(command -v checkwork 2>/dev/null || echo .)")"
run_checkwork() { # label -> prints the student row, saves full output
    local label="$1"
    (cd "$STUDENT_DIR" && checkwork "$LAB") > "$OUT/evidence/checkwork_${label}.txt" 2>&1
    python3 - "$OUT/evidence/checkwork_${label}.txt" "$EMAIL" <<'PY'
import sys
lines = open(sys.argv[1], errors="replace").read().splitlines()
hdr = next((l for l in lines if l.startswith("Student")), None)
student = sys.argv[2].replace("@", "_at_")   # how Labtainers names the student (truncated to 20 chars in table)
row = next((l for l in lines if l.split("|")[0].strip() in (student, student[:20])), None)
if not hdr or not row:
    print("NO_ROW"); sys.exit()
names = [c.strip() for c in hdr.split("|")[1:]]
vals = [c.strip() for c in row.split("|")[1:]]
goals = names[:11]
print(" ".join(f"{n}={'Y' if v == 'Y' else 'N'}" for n, v in zip(goals, vals[:11])))
PY
}
stop_lab() {
    { echo "router DROP rules: $(cxr router '/usr/local/bin/fwpolicy.sh status | grep -c DROP')"
      cx "${BEN:-client1}" 'dig +tcp @172.30.20.20 +time=2 +tries=1 shop.lab 2>&1 | grep -E "status:|timed out|refused|error|unreachable" | head -2'
    } > "$OUT/evidence/prestop_$1.txt" 2>&1
    (cd "$STUDENT_DIR" && stoplab "$LAB") > "$OUT/evidence/stoplab_$1.txt" 2>&1
    for c in client1 client2 client3; do echo "== $c"; docker cp "$(cname $c)":/home/ubuntu/logs/stop_checks.txt - 2>/dev/null | tar -xO 2>/dev/null; done >> "$OUT/evidence/prestop_$1.txt"
}
restart_lab() {
    log "restarting the lab (press Enter if Labtainers asks for the email)"
    (cd "$STUDENT_DIR" && labtainer "$LAB")
    wait_for 180 "containers running" bash -c "[ \$(docker ps --format '{{.Names}}' | grep -c '^${LAB}[.-]') -ge 6 ]"
    # fixlocal runs only at the first start; after a restart wait for the sensor instead
    wait_for 120 "sensor on resolver" bash -c "cx resolver 'systemctl is-active dnsmonitor' | grep -qx active"
    log "after restart: router DNS policy has $(cxr router '/usr/local/bin/fwpolicy.sh status | grep -c DROP') DROP rules"
    wait_for 60 "router DNS policy (6 DROP rules)" cxr router '[ "$(/usr/local/bin/fwpolicy.sh status | grep -c DROP)" -eq 6 ]'
    cxr $INF 'systemctl stop dga' # keep the malware stopped between edge cases
    sleep 5
}
expect_row() { # label, goal that must be N (or "none"), row
    local label="$1" want_n="$2" row="$3"
    log "checkwork [$label]: $row"
    if [ "$row" = NO_ROW ]; then bad "checkwork [$label]: no row for $EMAIL in the checkwork output"; return; fi
    local n_goals; n_goals=$(echo "$row" | tr ' ' '\n' | grep -c '=N')
    if [ "$want_n" = none ]; then
        [ "$n_goals" -eq 0 ] && ok "checkwork [$label]: 11/11 Y" || bad "checkwork [$label]: expected 11/11 Y"
    else
        if echo "$row" | grep -q "${want_n}=N"; then ok "checkwork [$label]: $want_n is N"; else bad "checkwork [$label]: $want_n should be N"; fi
        local others; others=$(echo "$row" | tr ' ' '\n' | grep '=N' | grep -v "^${want_n}=" | tr '\n' ' ')
        [ -z "$others" ] && ok "checkwork [$label]: all other goals Y" || log "NOTE  checkwork [$label]: also N: $others"
    fi
}

# ---------------------------------------------------------------- preconditions
log "=== dns-nxdomain-anomaly end-to-end test, output in $OUT"
for c in router resolver web client1 client2 client3; do
    if [ -z "$(docker ps --format '{{.Names}}' | grep -E "^${LAB}[.-]${c}[.-]")" ]; then
        log "container $c is not running: start the lab first (labtainer -r $LAB)"; exit 1
    fi
done
EMAIL=$(ls -t ~/labtainer_xfer/$LAB/*.lab 2>/dev/null | head -1 | xargs -r basename | cut -d. -f1)
read -r -p "Email (student id) you entered at labtainer start [${EMAIL}]: " ans
EMAIL=${ans:-$EMAIL}
log "student: $EMAIL"
ip_of() { cx "$1" "hostname -I" | awk '{print $1}'; }
C1=$(ip_of client1); C2=$(ip_of client2); C3=$(ip_of client3)
log "client IPs: client1=$C1 client2=$C2 client3=$C3"
if [ "$(cxr router 'echo rootok')" != rootok ]; then log "root commands in the containers do not run; stopping"; exit 1; fi
echo "client1 $C1"$'\n'"client2 $C2"$'\n'"client3 $C3" > "$OUT/evidence/client_ips.txt"
check "client IPs differ and are in 172.30.10.101-199" bash -c "
  for ip in $C1 $C2 $C3; do o=\${ip##*.}; [ \"\${ip%.*}\" = 172.30.10 ] && [ \$o -ge 101 ] && [ \$o -le 199 ] || exit 1; done
  [ $C1 != $C2 ] && [ $C2 != $C3 ] && [ $C1 != $C3 ]"
# Roles are random per student (ROLE_PERM): find which container has which role.
role_of() { cxr "$1" 'cat /etc/nxlab/role' 2>/dev/null | sed -n 's/^ROLE=//p'; }
BEN=""; MIS=""; INF=""
for c in client1 client2 client3; do
    case "$(role_of $c)" in
        benign) BEN=$c ;; misconfigured) MIS=$c ;; infected) INF=$c ;;
    esac
done
log "roles: benign=$BEN misconfigured=$MIS infected=$INF"
if [ -z "$BEN" ] || [ -z "$MIS" ] || [ -z "$INF" ]; then log "could not read the client roles (/etc/nxlab/role); stopping"; exit 1; fi
echo "benign $BEN"$'\n'"misconfigured $MIS"$'\n'"infected $INF" > "$OUT/evidence/client_roles.txt"
CB=$(ip_of $BEN); CM=$(ip_of $MIS); CI=$(ip_of $INF)
check "roles: dga service active only on the infected client" bash -c "cxr $INF 'systemctl is-enabled dga' | grep -qx enabled && ! cxr $BEN 'systemctl is-enabled dga' | grep -qx enabled && ! cxr $MIS 'systemctl is-enabled dga' | grep -qx enabled"
check "router: forwarding on, no default route" cx router '[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] && ! route -n | grep -q "^0.0.0.0"'
check "router: DNS policy has 6 DROP rules (root)" cxr router '[ "$(/usr/local/bin/fwpolicy.sh status | grep -c DROP)" -eq 6 ]'
check "router: fwpolicy.sh without sudo refuses" bash -c "cx router 'fwpolicy.sh status' | grep -q 'Run with sudo'"
check "sensors running on resolver and router" bash -c "cx resolver 'systemctl is-active dnsmonitor' | grep -q active && cx router 'systemctl is-active dnsmonitor' | grep -q active"
check "$BEN (benign) resolves shop.lab to 172.30.20.20" bash -c "cx $BEN 'dig +short shop.lab' | grep -q 172.30.20.20"

# ---------------------------------------------------------------- task 1: live detector
log "task 1: live behavioral detector on the resolver (waits for the infection, up to 10 min)"
cxd resolver 'nx_detector.py --mode behavior --follow --respond > /home/ubuntu/logs/task1_live.txt 2>&1'
if wait_for 600 "ALERT for $INF on the resolver" bash -c "cx resolver 'grep -q \"^ALERT .*client=$CI \" ~/logs/alerts.log'"; then
    ok "task 1: resolver detector alerted on $INF ($CI)"
else
    bad "task 1: no alert for $INF"
fi
wait_for 30 "RPZ quarantine" bash -c "cx resolver 'grep -q \"QUARANTINE $CI\" ~/logs/response.log'" \
    && ok "task 1: RPZ quarantine of $CI logged" || bad "task 1: no RPZ quarantine"
cxr resolver 'chown ubuntu:ubuntu ~/logs/alerts.log ~/logs/task1_live.txt' 2>/dev/null
cx resolver 'cat ~/logs/alerts.log' > "$OUT/evidence/task1_alerts.txt"
check "task 1: no alert for $BEN or $MIS" bash -c "! cx resolver 'grep -E \"client=($CB|$CM) \" ~/logs/alerts.log'"
sleep 3
check "task 2: $INF gets NXDOMAIN for shop.lab" bash -c "cx $INF 'dig +time=2 +tries=1 shop.lab' | grep -q 'status: NXDOMAIN'"
check "task 2: $BEN still gets NOERROR" bash -c "cx $BEN 'dig +time=2 +tries=1 shop.lab' | grep -q 'status: NOERROR'"
check "task 3: malware did not find its C2 name" bash -c "! cx $INF 'grep -q C2_RESOLVED ~/logs/dga.log'"

# ---------------------------------------------------------------- tasks 4-6
cx resolver 'nx_detector.py --stats' > "$OUT/evidence/task5_stats.txt" 2>&1
check "task 4: misconfigured app on $MIS visible (oldbackup-*) from $CM" bash -c "cx resolver 'grep oldbackup ~/logs/dns_log.csv | head -1' | grep -q ',$CM,'"
# the threshold detector needs 20 NXDOMAINs in 60 s, so it fires later than the behavioral one
wait_for 120 "threshold detector flags $INF" bash -c "cx resolver 'nx_detector.py --mode threshold --alerts-file /tmp/t.log >/dev/null; grep -q \"client=$CI \" /tmp/t.log'" \
    && ok "task 5: threshold detector on the saved log flags $INF" || bad "task 5: threshold detector did not flag $INF within 2 min"
check "task 5: exploratory runs left alerts.log untouched (1 ALERT)" bash -c "[ \$(cx resolver 'grep -c ALERT ~/logs/alerts.log') -eq 1 ]"
cx resolver "printf '%s benign\n%s misconfigured\n%s infected\n' $CB $CM $CI > ~/labels.txt"
check "task 6: labels.txt written" bash -c "[ \$(cx resolver 'wc -l < ~/labels.txt') -eq 3 ]"

# ---------------------------------------------------------------- task 7: DNS policy
digr() { cx $INF "dig $1 +time=2 +tries=1 @172.30.20.20 shop.lab" 2>&1 | grep -oE 'timed out|refused|status: [A-Z]+' | head -1; }
r=$(digr +tcp); echo "with policy, tcp: $r" > "$OUT/evidence/task7.txt"
[ "$r" = "timed out" ] && ok "task 7: other DNS server blocked (TCP: $r)" || bad "task 7: TCP to other server not blocked ($r)"
r=$(digr ""); echo "with policy, udp: $r" >> "$OUT/evidence/task7.txt"
[ "$r" = "timed out" ] && ok "task 7: other DNS server blocked (UDP: $r)" || bad "task 7: UDP to other server not blocked ($r)"
cxr router '/usr/local/bin/fwpolicy.sh remove'
r=$(digr +tcp); echo "without policy, tcp: $r" >> "$OUT/evidence/task7.txt"
[ "$r" = "refused" ] && ok "task 7: without policy the query reaches the services segment (refused)" || bad "task 7: without policy expected refused, got $r"
cxr router '/usr/local/bin/fwpolicy.sh apply'
check "task 7: policy re-applied (6 DROP rules)" cxr router '[ "$(/usr/local/bin/fwpolicy.sh status | grep -c DROP)" -eq 6 ]'
check "task 7: DNS to the router itself blocked" bash -c "cx $INF 'dig +time=2 +tries=1 @172.30.10.1 shop.lab' | grep -q 'timed out'"

# ---------------------------------------------------------------- task 8: RPZ vs iptables
http3() { cx $INF "curl -s -m 3 -o /dev/null -w '%{http_code}' http://172.30.20.20" 2>/dev/null; }
r=$(http3); echo "RPZ only: http=$r" > "$OUT/evidence/task8.txt"
[ "$r" = 200 ] && ok "task 8: under RPZ $INF still reaches the web server by IP (HTTP $r)" || bad "task 8: under RPZ expected HTTP 200, got $r"
cxr router 'nx_detector.py --mode behavior --respond' > "$OUT/evidence/task8_router.txt" 2>&1
check "task 8: router detector alerted on $INF" bash -c "cx router 'grep -q \"^ALERT .*client=$CI \" ~/logs/alerts.log'"
check "task 8: router quarantine active" bash -c "cxr router '/usr/local/bin/mitigate.sh list' | grep -qx '$CI'"
r=$(http3); echo "RPZ + firewall: http=$r" >> "$OUT/evidence/task8.txt"
[ "$r" = 000 ] && ok "task 8: under the firewall quarantine $INF is cut off (HTTP $r)" || bad "task 8: expected HTTP 000, got $r"
check "task 8: $BEN unaffected (HTTP 200)" bash -c "[ \"\$(cx $BEN \"curl -s -m 3 -o /dev/null -w '%{http_code}' http://shop.lab\")\" = 200 ]"

# ---------------------------------------------------------------- tasks 9-11: experiment
if [ $QUICK -eq 0 ]; then
    log "tasks 9-11: stop the malware, lift both quarantines, run dga_experiment.sh ($REPEAT x ~38 min)"
    cxr resolver 'pkill -f "[n]x_detector.py --mode behavior --follow" || true'
    cxr $INF 'systemctl stop dga'
    cxr resolver "/usr/local/bin/mitigate.sh release $CI" >/dev/null
    cxr router "/usr/local/bin/mitigate.sh release $CI" >/dev/null
    check "task 9: both quarantines lifted" bash -c "! cxr resolver '/usr/local/bin/mitigate.sh list' 2>/dev/null | grep -qx '$CI' && ! cxr router '/usr/local/bin/mitigate.sh list' 2>/dev/null | grep -qx '$CI'"
    cxd router 'sleep 300; timeout 60 tcpdump -ni any -w /home/ubuntu/logs/sample.pcap udp port 53'
    if [ "$REPEAT" -gt 1 ]; then XARG="--repeat $REPEAT"; NRUNS=$((8 * REPEAT)); else XARG=""; NRUNS=8; fi
    cx $INF "dga_experiment.sh $XARG" > "$OUT/evidence/experiment_run.txt" 2>&1
    check "task 9: experiment finished ($NRUNS runs)" bash -c "[ \$(grep -c ' end$' '$OUT/evidence/experiment_run.txt') -eq $NRUNS ]"
    cx resolver 'nx_eval.py --csv ~/logs/eval_default.csv' > "$OUT/evidence/eval_default.txt" 2>&1
    cx resolver 'nx_eval.py --detector-args "--nx-threshold 5" --csv ~/logs/eval_thr5.csv' > "$OUT/evidence/eval_thr5.txt" 2>&1
    cx resolver 'nx_eval.py --detector-args "--window 300" --csv ~/logs/eval_win300.csv' > "$OUT/evidence/eval_win300.txt" 2>&1
    cx router 'nx_eval.py --csv ~/logs/eval_router.csv' > "$OUT/evidence/eval_router.txt" 2>&1
    RUNRE='^(r2|r10|r30|r60|dict30|ramp|drip|benign)(x[0-9]+)? '
    check "task 10: nx_eval found $((3 * NRUNS)) rows (3 detectors)" bash -c "[ \$(grep -cE '$RUNRE' '$OUT/evidence/eval_default.txt') -eq $((3 * NRUNS)) ]"
    check "task 10: r30, r60, dict30 detected by all three detectors" bash -c "[ \$(grep -E '^(r30|r60|dict30)(x[0-9]+)? ' '$OUT/evidence/eval_default.txt' | grep -c ' yes ') -eq $((9 * REPEAT)) ]"
    check "task 10: CUSUM detects the 10/min run" bash -c "grep -E '^r10(x[0-9]+)? +cusum ' '$OUT/evidence/eval_default.txt' | grep -q ' yes '"
    check "task 10: no false alarms at default settings (incl. benign-only run)" bash -c "! grep -E '$RUNRE' '$OUT/evidence/eval_default.txt' | grep -qv ' none *$'"
    check "task 10: router sensor gives the same detections" bash -c "[ \$(grep -E '^(r30|r60|dict30)(x[0-9]+)? ' '$OUT/evidence/eval_router.txt' | grep -c ' yes ') -eq $((9 * REPEAT)) ]"
    check "task 10: classification summary written" bash -c "cx resolver 'test -s ~/logs/eval_default_summary.txt'"
    log "nx_eval (default):"; cat "$OUT/evidence/eval_default.txt" | tee -a "$REPORT"
    # task 12: graded final state
    cxr resolver "/usr/local/bin/mitigate.sh quarantine $CI" >/dev/null
    cxr router "/usr/local/bin/mitigate.sh quarantine $CI" >/dev/null
else
    log "tasks 9-11 skipped (--quick)"
    cxr resolver 'pkill -f "[n]x_detector.py --mode behavior --follow" || true'
    cxr $INF 'systemctl stop dga'
fi
check "task 12: $INF quarantined on resolver and router" bash -c "cxr resolver '/usr/local/bin/mitigate.sh list' | grep -qx '$CI' && cxr router '/usr/local/bin/mitigate.sh list' | grep -qx '$CI'"
check "task 12: exactly one ALERT on each host" bash -c "[ \$(cx resolver 'grep -c ALERT ~/logs/alerts.log') -eq 1 ] && [ \$(cx router 'grep -c ALERT ~/logs/alerts.log') -eq 1 ]"
check "task 12: malware never found the C2 name" bash -c "! cx $INF 'grep -q C2_RESOLVED ~/logs/dga.log'"

# ---------------------------------------------------------------- grading: clean run
log "stoplab + checkwork (clean run)"
mkdir -p "$OUT/evidence/old-results"; mv ~/labtainer_xfer/$LAB/* "$OUT/evidence/old-results/" 2>/dev/null
stop_lab clean
for c in resolver router client1 client2 client3; do docker cp "$(cname $c)":/home/ubuntu/logs "$OUT/evidence/$c-logs" 2>/dev/null; done
docker cp "$(cname resolver)":/home/ubuntu/labels.txt "$OUT/evidence/resolver-labels.txt" 2>/dev/null
cp ~/labtainer_xfer/$LAB/*.lab "$OUT/evidence/" 2>/dev/null
expect_row clean none "$(run_checkwork clean)"

# ---------------------------------------------------------------- edge cases
if [ $EDGE -eq 1 ]; then
    log "=== edge cases (each: restart, change one thing, stoplab, checkwork)"
    restart_lab
    cxr router "/usr/local/bin/mitigate.sh quarantine $CI" >/dev/null   # rc.local clears it at boot
    cx resolver "printf '%s misconfigured\n%s benign\n%s infected\n' $CB $CM $CI > ~/labels.txt"
    stop_lab labels; expect_row swapped-labels labels_ok "$(run_checkwork labels)"

    restart_lab
    cxr router "/usr/local/bin/mitigate.sh quarantine $CI" >/dev/null
    cx resolver "printf '%s benign\n%s misconfigured\n%s infected\n' $CB $CM $CI > ~/labels.txt"
    cxr router '/usr/local/bin/fwpolicy.sh remove'
    stop_lab policy; expect_row policy-removed dns_policy_ok "$(run_checkwork policy)"

    restart_lab    # rc.local re-applies the policy
    cxr resolver "/usr/local/bin/mitigate.sh release $CI" >/dev/null
    stop_lab release; expect_row released contained "$(run_checkwork release)"

    restart_lab
    cxr resolver "/usr/local/bin/mitigate.sh quarantine $CI" >/dev/null
    cxr router "/usr/local/bin/mitigate.sh quarantine $CI" >/dev/null
    cxr resolver 'cp ~/logs/alerts.log ~/.alerts.keep; nx_detector.py --mode threshold --nx-threshold 3 >/dev/null 2>&1; true'
    cx resolver 'cat ~/logs/alerts.log' > "$OUT/evidence/edge_falsealarm_alerts.txt"
    stop_lab falsealarm; expect_row false-alarm no_false_alarm "$(run_checkwork falsealarm)"

    log "restoring the clean state for the final archive"
    restart_lab
    cxr resolver 'cp ~/.alerts.keep ~/logs/alerts.log 2>/dev/null || true'
    cxr router "/usr/local/bin/mitigate.sh quarantine $CI" >/dev/null
    stop_lab final; expect_row final none "$(run_checkwork final)"
fi

log "=== done: $PASS passed, $FAIL failed. Report: $REPORT"
