#!/usr/bin/env bash
# Instructor-only native Labtainers hook: combine distinct container archives.
set -u
homedir="$1"
destdir="$2"
case "$(basename -- "$destdir")" in client1|*.client1.student) ;; *) exit 0 ;; esac
script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$homedir/$destdir" || exit 1
mkdir -p .local/result
# Do not accept host-copied consolidated evidence: require originals from each archived container.
python3 "$script_dir/assemble_evidence.py" \
    --student-dir "$(dirname "$PWD")" \
    --out "$PWD/.local/result/ndp-input" \
    > .local/result/ndp_assemble.log 2>&1
python3 "$script_dir/grade_evidence.py" \
    --evidence .local/result/ndp-input \
    --output .local/result/ndp_grade.txt \
    > .local/result/ndp_grade.log 2>&1
