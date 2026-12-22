#!/bin/sh
set -eu
case "$2" in
 */analyst|*/syn-review.analyst.student)
  result="$1/$2/.local/result"
  mkdir -p "$result"
  set -- invalid invalid invalid invalid
  if [ -f "$result/answers.txt" ]; then
    read -r a b c d < "$result/answers.txt" && set -- "$a" "$b" "$c" "$d"
  fi
  {
    if [ "$1" = "470" ]; then echo "baseline_misses PASS"; else echo "baseline_misses FAIL"; fi
    if [ "$2" = "1358" ]; then echo "handshake_detections PASS"; else echo "handshake_detections FAIL"; fi
    if [ "$3" = "457" ]; then echo "lower_threshold_false_alarms PASS"; else echo "lower_threshold_false_alarms FAIL"; fi
    if [ "$4" = "3760" ]; then echo "handshake_true_negatives PASS"; else echo "handshake_true_negatives FAIL"; fi
  } > "$result/review.out"
  ;;
esac
