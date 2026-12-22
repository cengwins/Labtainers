#!/bin/bash
#
# Reference solution: plays one complete student session in the running lab,
# collects it with stoplab, grades it with gradelab and checks the grade.
# Run on the Labtainers host, as the user who started the lab:
#
#   rebuild slow-scan                  # or: labtainer slow-scan
#   bash labs/slow-scan/tests/solve.sh
#
# Takes about 10 minutes, nearly all of it in the two slow scans and the evasion
# scan. They cannot be much shorter: a scan only counts as slow from 8 s between
# probes, it has to reach the student's detector threshold (up to 14 ports), and
# in step 3 some probes have to follow the block.
#
# Exit status 0 = gradelab passed every objective in goals.config.
#
set -u
LAB=slow-scan
VICTIM=172.20.0.30
SLOW_SCAN="--ports 20-36 --delay 10"       # 17 ports, of which only 22 is open
# The same ports, each behind a connection to one of three open ports. 5 s apart,
# every minute sees at most 9 distinct ports: too few for any student's baseline.
EVASION_SCAN="--ports 20-36 --delay 5 --evade 80,7001-7002"
here=$(cd "$(dirname "$0")" && pwd)
export LABTAINER_DIR="${LABTAINER_DIR:-$(cd "$here/../../.." && pwd)}"
export PATH="$PATH:./bin"                  # Labtainers' commands call each other this way
XFER="$HOME/labtainer_xfer/$LAB"
started=$(date +%s)

step() { printf '\n== %s  %s\n' "$(date +%T)" "$*"; }
die()  { echo "FAIL  $*" >&2; exit 1; }
# written_now <file>: stoplab and gradelab can fail and still exit 0, leaving an old file behind
written_now() { [ "$(stat -c %Y "$1" 2>/dev/null || echo 0)" -ge "$started" ]; }
# on <container> <command>: run it as the student, in the student's home directory
on() {
    echo "$1\$ $2"
    docker exec -u ubuntu -w /home/ubuntu "$LAB.$1.student" bash -c "$2"
}
evidence() {
    on victim 'grep -hE "ALERT|BLOCK|RESET" /var/log/slowscan/*.log | sort -u'
    on victim '.local/bin/prestop'
}

for c in attacker client victim; do
    [ "$(docker inspect -f '{{.State.Running}}' "$LAB.$c.student" 2>/dev/null)" = true ] \
        || die "$LAB.$c.student is not running; start the lab with: rebuild $LAB"
done
student=$(docker exec "$LAB.victim.student" cat /home/ubuntu/.local/.email)
id="${student//@/_at_}.$LAB"

step "1. Fast scan: finds the personal services, the baseline detector alerts"
on attacker "python3 scan.py $VICTIM --ports 1-9999 --delay 0.005 | tail -n 2"
evidence

step "2. Slow scan: the baseline stays quiet, the proposed detector alerts"
on victim "sudo slowscan-reset"
on attacker "python3 scan.py $VICTIM $SLOW_SCAN"
evidence

step "3. Slow scan with the defense on: the attacker is cut off, the client is not"
on victim "sudo slowscan-reset; sudo slowscan-defense on"
on attacker "python3 scan.py $VICTIM $SLOW_SCAN"
evidence

step "4. Evasion scan, defense still on: the proposed detector misses it, the TRW detector alerts"
on victim "sudo slowscan-reset"
on attacker "python3 scan.py $VICTIM $EVASION_SCAN"
evidence

step "5. stoplab"
(cd "$LABTAINER_DIR/scripts/labtainer-student" && stoplab "$LAB")
written_now "$XFER/$id.lab" || die "stoplab did not write $XFER/$id.lab"

step "6. gradelab"
(cd "$LABTAINER_DIR/scripts/labtainer-instructor" && gradelab "$LAB")
written_now "$XFER/$LAB.grades.json" || die "gradelab did not write $XFER/$LAB.grades.json"
python3 - "$XFER/$LAB.grades.json" "$id" <<'EOF'
import json
import sys

with open(sys.argv[1]) as report:
    grades = json.load(report)[sys.argv[2]]['grades']
missed = [goal for goal, passed in grades.items() if passed is not True]
print('\n%s: %d/%d objectives passed' % (sys.argv[2], len(grades) - len(missed), len(grades)))
if missed or not grades:
    sys.exit('FAIL  missed: ' + ', '.join(missed))
EOF
