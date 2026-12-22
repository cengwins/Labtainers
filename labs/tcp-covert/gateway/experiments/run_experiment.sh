#!/bin/bash
cd "$(dirname "$0")/.."
OUT=experiments
mkdir -p "$OUT"

echo "############################################################"
echo "# Part A: deterministic rate sweep (uses detector.conf)"
echo "############################################################"
python3 sweep_eval.py --out "$OUT/sweep_default.csv"

echo
echo "############################################################"
echo "# Part A2: sensitivity to the detector threshold"
echo "############################################################"
for T in 30 40 50; do
    echo "--- threshold = $T ---"
    python3 sweep_eval.py --threshold "$T" --out "$OUT/sweep_t$T.csv"
done

echo
echo "############################################################"
echo "# Part A3: RL benchmark (Stat vs Linear Q vs DQN)"
echo "############################################################"
python3 rl_env.py --benchmark --episodes 1500 --eval-episodes 300 --out-dir "$OUT"
python3 sweep_eval.py --policy "$OUT/linear_policy.json" --out "$OUT/sweep_linear.csv"
python3 sweep_eval.py --policy "$OUT/dqn_policy.json" --out "$OUT/sweep_dqn.csv"

echo
echo "############################################################"
echo "# Part B: live end-to-end trials (manual, reproduces the trend)"
echo "############################################################"
cat <<'EOF'
  1. gateway : sudo ./detector.py            (leave running; detect only)
               (or: sudo ./detector.py --policy experiments/rl_policy.json)
  2. attacker: for P in 1 2 4 8 16; do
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
