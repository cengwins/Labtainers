#!/bin/bash
# Local static verification (runs on any host; does NOT replace Linux rebuild).
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
LAB="$(cd "$(dirname "$0")/.." && pwd)"
echo "Lab path: $LAB"

fail=0
need() {
  if [[ ! -f "$1" ]]; then echo "MISSING $1"; fail=1; else echo "OK $1"; fi
}

echo "=== Required files ==="
for f in \
  config/start.config config/parameter.config config/about.txt config/keywords.txt \
  instr_config/goals.config instr_config/results.config instr_config/pregrade.sh \
  docs/instructor-guide.pdf docs/slowloris-detect-slides.pdf docs/slowloris-detect-slides.pptx \
  attacker/slowloris.py benign-gen/clients.py victim/detector.py monitor/analyze.py \
  victim/mitigate_on.sh victim/mitigate_off.sh victim/_bin/fixlocal.sh \
  attacker/_system/etc/rc.local benign-gen/_system/etc/rc.local \
  victim/_system/etc/rc.local monitor/_system/etc/rc.local \
  docs/slowloris-detect.pdf docs/read_first.txt docs/instructor-guide.md docs/report.pdf \
  dockerfiles/Dockerfile.slowloris-detect.attacker.student \
  dockerfiles/Dockerfile.slowloris-detect.benign-gen.student \
  dockerfiles/Dockerfile.slowloris-detect.monitor.student \
  dockerfiles/Dockerfile.slowloris-detect.victim.student
 do
  need "$LAB/$f"
done

echo "=== Topology sanity ==="
if grep -q 'CLIENT_NET\|SERVER_NET' "$LAB/config/start.config"; then
  echo "stale two-network names in start.config"; fail=1
fi
grep -q 'VICTIMHOST' "$LAB/config/start.config" || { echo "victim host token missing"; fail=1; }
grep -q 'SLNET' "$LAB/config/start.config" || { echo "single LAN missing"; fail=1; }
grep -q 'BACKEND_NET' "$LAB/config/start.config" || { echo "backend net missing"; fail=1; }
test -x "$LAB/instr_config/pregrade.sh" || { echo "grading hook not executable"; fail=1; }
grep -q 'victim:assessment.txt' "$LAB/instr_config/results.config" || { echo "grading hook output not used"; fail=1; }

echo "=== Parameterization tokens ==="
# RHS tokens must exist; must not self-assign the same identifier.
if grep -n 'DRIP_SECONDS = DRIP_SECONDS\|CONC_THRESHOLD = CONC_THRESHOLD\|SLOW_THRESHOLD = SLOW_THRESHOLD' \
    "$LAB"/attacker/slowloris.py "$LAB"/monitor/detector.py 2>/dev/null; then
  echo "self-assign token bug present"; fail=1
else
  echo "OK no self-assign tokens"
fi
grep -q 'NUM_CONNECTIONS' "$LAB/attacker/slowloris.py" || { echo "missing NUM_CONNECTIONS"; fail=1; }
grep -q 'DRIP_INTERVAL' "$LAB/attacker/slowloris.py" || { echo "missing DRIP_INTERVAL"; fail=1; }

echo "=== Assessment fail-closed ==="
grep -q '_benign_labelled' "$LAB/instr_config/goals.config" || { echo "benign label not required"; fail=1; }
grep -q 'and_not _flagged_benign' "$LAB/instr_config/goals.config" || { echo "FP goal missing"; fail=1; }
grep -q 'slowloris.log' "$LAB/instr_config/pregrade.sh" || { echo "home-relative log missing"; fail=1; }
if grep -q '/var/log' "$LAB/instr_config/results.config"; then
  echo "results still reference /var/log"; fail=1
else
  echo "OK home-relative logs"
fi

echo "=== Parameter tokens appear once ==="
python3 - <<PY
from pathlib import Path
src = Path("$LAB/attacker/slowloris.py").read_text()
for tok in ("NUM_CONNECTIONS", "DRIP_INTERVAL"):
    n = src.count(tok)
    print(tok, n)
    if n != 1:
        raise SystemExit("token %s appears %d times" % (tok, n))
PY

echo "=== Detector unit tests ==="
cmp "$LAB/victim/detect_logic.py" "$LAB/monitor/detect_logic.py"
cmp "$LAB/victim/analyze.py" "$LAB/monitor/analyze.py"
python3 -m unittest discover -s "$LAB/eval" -p 'test_*.py' -q

echo "=== Python AST ==="
python3 - <<PY
import ast, pathlib, sys
lab = pathlib.Path("$LAB")
for p in lab.rglob("*.py"):
    if "extension" in str(p):
        continue
    ast.parse(p.read_text())
    print("AST OK", p.relative_to(lab))
PY

echo "=== Defense tuning ==="
grep -q 'MinRate=1' "$LAB/victim/mitigate_on.sh" || { echo "MinRate not safe for honest-slow"; fail=1; }
grep -q 'connlimit-above 12' "$LAB/victim/mitigate_on.sh" || { echo "connlimit missing"; fail=1; }
if [[ -d "$LAB/victim/_system/sbin" ]]; then
  echo "ubuntu20 image must not ship _system/sbin (it replaces /sbin)"; fail=1
else
  echo "OK no _system/sbin"
fi
grep -q 'role=' "$LAB/monitor/analyze.py" || { echo "analyze.py still keys off a fixed IP"; fail=1; }
grep -q 'sudo -S cp' "$LAB/haproxy/_bin/fixlocal.sh" || { echo "haproxy config is still written without sudo"; fail=1; }
grep -q 'haproxy -c' "$LAB/haproxy/_bin/fixlocal.sh" || { echo "haproxy config is not checked"; fail=1; }
# A second copy of a parameter token is replaced too, so a grep for the
# token name becomes a grep for the live value and rejects a good config.
for tok in LISTEN_PORT BALANCE_ID BACKEND_COUNT; do
  copies=$(awk -v tok="$tok" '{n+=gsub(tok, "")} END{print n+0}' "$LAB/haproxy/_bin/fixlocal.sh")
  if [[ "$copies" -ne 1 ]]; then
    echo "haproxy fixlocal.sh contains $tok $copies times"; fail=1
  fi
done
grep -q '172.25.3.12' "$LAB/haproxy/_bin/fixlocal.sh" || { echo "third backend missing"; fail=1; }
grep -q 'leastconn' "$LAB/haproxy/_bin/fixlocal.sh" || { echo "second balance algorithm missing"; fail=1; }
grep -q 'refusing to guess' "$LAB/haproxy/compare.py" || { echo "compare.py still guesses a port"; fail=1; }
for role in attacker benign-gen victim monitor haproxy backend1 backend2 backend3; do
  need "$LAB/dockerfiles/Dockerfile.slowloris-detect.${role}.student"
done
if grep -q ': 30 : 90 : 5' "$LAB/config/parameter.config"; then
  echo "parameter.config still claims a step of 5"; fail=1
fi

echo "=== Grading hook, saved evidence and randomized configurations ==="
python3 "$LAB/eval/labtainer_grade_check.py" || fail=1

if [[ "$fail" -ne 0 ]]; then
  echo "LOCAL VERIFY FAILED"
  exit 1
fi
echo "LOCAL VERIFY PASSED"
