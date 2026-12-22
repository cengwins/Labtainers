#!/bin/sh
set -eu
case "$2" in
  */monitor|*/synflood-detection.monitor.student)
    result="$1/$2/.local/result"
    mkdir -p "$result"
    # Fail closed even if Python cannot import or start the reference validator.
    printf '%s\n' 'REACHABILITY FAIL' 'ATTACK FAIL' 'DETECTION FAIL' 'DISCRIMINATION FAIL' 'DEFENSE FAIL' > "$result/assessment.out"
    exec python3 "$(dirname "$0")/validate_evidence.py" "$1/$2"
    ;;
esac

