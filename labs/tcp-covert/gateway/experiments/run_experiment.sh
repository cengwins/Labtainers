#!/bin/bash
#
# run_experiment.sh  --  reproducible evaluation for the technical report.
#
# Part A (deterministic, one command): sweeps the attacker's covert rate and
# records precision / recall / F1 / detection delay using the real detector
# logic.  Produces CSVs under experiments/ that back the report's figures.
#
# Part B (live): prints the procedure for repeating the measurement end-to-end
# over the real network, which should reproduce Part A's trend.
#
cd "$(dirname "$0")/.."
OUT=experiments
mkdir -p "$OUT"

echo "############################################################"
echo "# Part A: deterministic rate sweep (uses detector.conf)"
echo "############################################################"
# Use the instance's own (parameterized) threshold from detector.conf.
python3 sweep_eval.py --out "$OUT/sweep_default.csv"

echo
echo "############################################################"
echo "# Part A2: sensitivity to the detector threshold"
echo "############################################################"
for T in 8 15 24; do
    echo "--- threshold = $T ---"
    python3 sweep_eval.py --threshold "$T" --out "$OUT/sweep_t$T.csv"
done

echo
echo "############################################################"
echo "# Part B: live end-to-end trials (manual, reproduces the trend)"
echo "############################################################"
cat <<'EOF'
  1. gateway : sudo ./detector.py            (leave running; detect only)
  2. attacker: for P in 1 4 16 32 64; do
                 sudo ./covert_send.py --stego-period $P
               done
  3. gateway : Ctrl-C the detector, then  ./analyze.py
     -> compare the live TP/FP/FN and detection delay to sweep_default.csv.

  Mitigation trial:
  1. gateway : sudo ./detector.py --mitigate
  2. attacker: sudo ./covert_send.py           (gets flagged + blocked)
  3. attacker: sudo ./covert_send.py           (dropped at the gateway now)
  4. target  : the second secret does NOT reach received_secret.txt.
EOF
echo
echo "Wrote: $(ls -1 $OUT/*.csv 2>/dev/null | tr '\n' ' ')"
