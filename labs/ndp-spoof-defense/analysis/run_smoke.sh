#!/usr/bin/env bash
# Developer-only test. Executes real in-container student commands and leaves their
# evidence inside the respective Labtainers homes. No docker cp or timestamp hacks.
set -euo pipefail
if [ "${1:-}" = --classification ]; then
    exec python3 "$(dirname "$0")/na_classification.py" --trials "${2:-5}" --count "${3:-100}"
fi
LAB=ndp-spoof-defense
C1=$LAB.client1.student
C2=$LAB.client2.student
ATTACK=$LAB.attacker.student
SWITCH=$LAB.switch.student
SERVER=$LAB.server.student

for container in "$C1" "$C2" "$ATTACK" "$SWITCH" "$SERVER"; do
    [ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" = true ] || {
        echo "$container is not running. Rebuild/start the laboratory first." >&2
        exit 1
    }
done

p1= p2= current= changed=0
cleanup() {
    if [ -n "$p1" ]; then kill "$p1" 2>/dev/null || true; fi
    if [ -n "$p2" ]; then kill "$p2" 2>/dev/null || true; fi
    if [ -n "$current" ]; then docker exec -u 0 "$SWITCH" ndp-scenario "$current" stop >/dev/null 2>&1 || true; fi
    if [ "$changed" = 1 ]; then docker exec -u 0 "$SERVER" ndp-mac restore >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

run_trial() {
    local scenario="$1"
    echo "===== $scenario ====="
    current="$scenario"
    docker exec -u 0 "$SWITCH" ndp-scenario "$scenario" start
    if [ "$scenario" = mac-change ]; then
        docker exec -u 0 "$SERVER" ndp-mac change
        changed=1
    fi
    docker exec -u 0 "$C1" ndp-measure "$scenario" & p1=$!
    docker exec -u 0 "$C2" ndp-measure "$scenario" & p2=$!
    if [ "$scenario" != mac-change ]; then
        sleep 4
        docker exec -u 0 "$ATTACK" ndp-attack "$scenario" 12
    fi
    wait "$p1"; p1=
    wait "$p2"; p2=
    docker exec -u 0 "$SWITCH" ndp-scenario "$scenario" stop
    current=
    if [ "$scenario" = mac-change ]; then
        docker exec -u 0 "$SERVER" ndp-mac restore
        changed=0
    fi
}

run_trial targeted
run_trial detect
run_trial defended
run_trial mac-change

echo 'All four experiments recorded inside their corresponding student containers.'
echo 'Next: stoplab ndp-spoof-defense; gradelab ndp-spoof-defense'
