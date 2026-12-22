# Benign-churn false-positive experiment

Measures how the **shipped** DHCP-starvation detector behaves under legitimate
new-client **churn** with **no attacker**, to quantify the "dependence on benign
traffic without new-client churn" limitation discussed in the report.

## What it does

For `K = 0, 2, 4, ... , 2*BENIGN_COUNT` brand-new legitimate clients introduced
per 10 s detector window, the driver:

1. builds a deterministic `dnsmasq` log (`churn_gen.py`) — the normal benign
   fleet plus `K` brand-new clients per window, each leasing then **releasing**
   after a short hold so pool utilisation stays low;
2. scores it with the unchanged detector and scorer
   (`../../server/detector.py --once` + `../../server/analyze.py`), using the
   auto-generated thresholds from `../../server/detector.conf`;
3. records the false-positive rate and peak pool utilisation per `K`.

All traffic is legitimate (benign `02:bb`, churn `02:cc`; never the attacker
`02:aa`), so every flagged window is a false positive.

## Run

```
./eval/run_churn_experiment.sh                       # BENIGN_COUNT=10, POOL=50
BENIGN_COUNT=12 POOL_SIZE=60 ./eval/run_churn_experiment.sh   # another instance
```

Deterministic (fixed `--seed` and address sequence), so the numbers regenerate
exactly.

## Outputs

| path | contents |
|------|----------|
| `logs/churn_<K>.log`        | generated dnsmasq log per K |
| `windows/windows_<K>.csv`   | detector per-window features/verdict |
| `metrics/metrics_<K>.json`  | analyze.py metrics per K |
| `churn_fp.csv`              | summary: K, fp_rate, peak_pool_util, ... |
| `churn_fp.svg`              | plot source |
| `../plots/churn_fp.png`     | the plot used in the report |

## Result (BENIGN_COUNT=10 instance)

False positives first appear at an **onset of K=10** new clients per window and
rise to ~0.81 by K=20; peak pool utilisation stays ≤ 0.36 (well under the 0.8
threshold) throughout, so the false positives come from the diversity/rate
features, not pool saturation. `unique_chaddr` (MIN_UNIQUE=13) is the binding
diversity threshold; `new_chaddr` stays below MIN_NEW=12 because the detector
folds each window into its "seen" set every tick. See the report's
"Benign-Churn Experiment" section.
