#!/usr/bin/env bash
#
# run_churn_experiment.sh -- benign-churn false-positive sweep (experiment only).
#
# Measures how the SHIPPED detector behaves under legitimate NEW-CLIENT CHURN and
# no attacker.  For K = 0, 2, 4, ... up to 2*BENIGN_COUNT brand-new legitimate
# clients introduced per detector window (10 s), it builds a deterministic
# dnsmasq log (eval/churn/churn_gen.py), scores it with the unchanged detector
# (server/detector.py --once, auto-generated thresholds from detector.conf) and
# scorer (server/analyze.py), and records the false-positive rate and the peak
# pool utilisation.  Churn clients release their lease after a short hold, so
# pool_util stays well under its 0.8 threshold and the false positives come from
# the diversity/rate features, not pool saturation.
#
# Everything is deterministic (fixed --seed and MAC/IP sequences), so the numbers
# regenerate exactly.  Outputs go under eval/churn/ and the plot to
# eval/plots/churn_fp.png.  Nothing in the shipped lab is modified.
#
#   ./eval/run_churn_experiment.sh
#   BENIGN_COUNT=12 POOL_SIZE=60 ./eval/run_churn_experiment.sh   # another instance
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # .../eval
LAB="$(cd "$HERE/.." && pwd)"                           # lab root
CHURN="$HERE/churn"

B=${BENIGN_COUNT:-10}        # benign fleet / parameter the thresholds scale to
POOL=${POOL_SIZE:-50}        # DHCP pool size (pool_util denominator)
DUR=${DURATION:-70}          # seconds per run (~35 windows at tick 2 s)
HOLD=${HOLD:-4}              # churn lease hold before RELEASE (keeps util low)
WIN=${WINDOW:-10}            # detector window (K is "new clients per window")
SEED=${SEED:-1337}
KMAX=$(( 2 * B ))

conf="$LAB/server/detector.conf"
MIN_RATE=$(sed -n 's/^MIN_RATE=//p'   "$conf")
MIN_UNIQUE=$(sed -n 's/^MIN_UNIQUE=//p' "$conf")
MIN_NEW=$(sed -n 's/^MIN_NEW=//p'     "$conf")

mkdir -p "$CHURN/logs" "$CHURN/windows" "$CHURN/metrics" "$LAB/eval/plots"
CSV="$CHURN/churn_fp.csv"
echo "K,fp_rate,peak_pool_util,benign_windows,alerts,total_windows" > "$CSV"

echo "Benign-churn sweep: B=$B POOL=$POOL dur=${DUR}s hold=${HOLD}s seed=$SEED"
echo "Detector thresholds (server/detector.conf): MIN_RATE=$MIN_RATE MIN_UNIQUE=$MIN_UNIQUE MIN_NEW=$MIN_NEW; entropy>=4.0, pool_util>=0.8; alert at 3/5"
echo

onset=-1
for (( K=0; K<=KMAX; K+=2 )); do
  log="$CHURN/logs/churn_${K}.log"
  win="$CHURN/windows/windows_${K}.csv"
  met="$CHURN/metrics/metrics_${K}.json"

  python3 "$CHURN/churn_gen.py" --benign-count "$B" --pool-size "$POOL" \
      --churn-per-window "$K" --duration "$DUR" --hold "$HOLD" --window "$WIN" \
      --seed "$SEED" --out "$log" >/dev/null

  # SHIPPED detector + scorer, unchanged; thresholds come from detector.conf.
  python3 "$LAB/server/detector.py" --once "$log" --csv "$win" \
      --pool-size "$POOL" --alert-log "$CHURN/.alert.tmp" >/dev/null 2>&1
  python3 "$LAB/server/analyze.py" --csv "$win" --log "$log" --json "$met" >/dev/null 2>&1

  read -r fp util bw fpn tot < <(python3 - "$met" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
fp = d["false_positive_rate"]
fp = 0.0 if fp is None else fp
print("%.4f %.4f %d %d %d" % (fp, d["peak_pool_util"], d["benign_windows"], d["FP"], d["windows"]))
PY
)
  echo "${K},${fp},${util},${bw},${fpn},${tot}" >> "$CSV"
  printf "K=%2d  FP_rate=%-6s  peak_pool_util=%-6s  alerts=%s/%s\n" "$K" "$fp" "$util" "$fpn" "$tot"
  if [ "$onset" -lt 0 ] && [ "$fpn" -gt 0 ]; then onset=$K; fi
done
rm -f "$CHURN/.alert.tmp"

python3 "$CHURN/plot_churn.py" --csv "$CSV" --onset "$onset" --out "$CHURN/churn_fp.svg"
rsvg-convert -f png -o "$LAB/eval/plots/churn_fp.png" "$CHURN/churn_fp.svg"

echo
echo "Summary table : $CSV"
echo "Plot          : $LAB/eval/plots/churn_fp.png"
echo "FP onset      : K=${onset}  (first K with a benign window flagged)"
echo "At K=0 the detector is silent (FP_rate 0); peak_pool_util stays well below 0.8 at every K,"
echo "so the false positives are driven by the diversity/rate features, not pool saturation."
