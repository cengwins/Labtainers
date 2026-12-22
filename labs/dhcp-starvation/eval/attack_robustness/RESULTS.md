# Attack-robustness sweep

Nine attacks, each launched on a freshly-cleaned pool (`dnsmasq.log` truncated,
server + monitor restarted) on the `BENIGN_COUNT=10`, `POOL_SIZE=44` instance,
scored with the shipped `detector.py --once` + `analyze.py`. Five fast floods and
two paced ("low-and-slow") attacks ran on a **quiet** network (no benign generator)
for clean, comparable delay/util numbers; the two paced attacks were then **re-run
with the benign generator running throughout** (rows `*_benign`), so the pool
reaches full utilisation as it does in Scenario B. The quiet runs are kept for
comparison; nothing was discarded. Per-run metrics and the attacker's own stdout are
saved alongside this file as `metrics_<run>.json` and `attack_<run>.out`.

The detector evaluates every 2 s tick, so detection delay is reported in ticks:
"1st tick" = detected in the same 2 s tick the forged burst begins; "2nd tick" =
the next one.

| run                | gap | traffic | detected | delay    | peak util | attack win | TP | FN |
|--------------------|----:|:-------:|:--------:|:--------:|----------:|-----------:|---:|---:|
| fast1              | 0 s | quiet   | **yes**  | 2nd tick |     0.886 |          6 |  5 |  1 |
| fast2              | 0 s | quiet   | **yes**  | 1st tick |     0.886 |          6 |  6 |  0 |
| fast3              | 0 s | quiet   | **yes**  | 1st tick |     0.886 |          6 |  6 |  0 |
| fast4              | 0 s | quiet   | **yes**  | 2nd tick |     0.886 |          6 |  5 |  1 |
| fast5              | 0 s | quiet   | **yes**  | 1st tick |     0.886 |          6 |  6 |  0 |
| slow_gap2          | 2 s | quiet   | **no**   |    —     |     0.886 |         49 |  0 | 49 |
| slow_gap5          | 5 s | quiet   | **no**   |    —     |     0.886 |        101 |  0 |101 |
| slow_gap2_benign   | 2 s | **on**  | **no**   |    —     |     1.000 |         56 |  0 | 56 |
| slow_gap5_benign   | 5 s | **on**  | **no**   |    —     |     1.000 |         97 |  0 | 97 |

## Findings

- **Fast floods: 5/5 detected.** Every gap-0 run alerts in the first or second 2 s
  tick. Pool utilisation peaks at 0.886 (≈39/44) on a quiet network — the attacker
  alone cannot reach 1.0.

- **Slow drip: 0/4 detected, quiet and with traffic.** At a 2 s or 5 s spacing the
  per-window client-diversity features (unique, new, entropy) never cross their
  thresholds, so the score never reaches the 3-of-5 alert. On the quiet network only
  pool_util fires, so the max score is **1/5** (peak util 0.886). With the benign
  generator running, the paced attacker drains the pool to **full utilisation
  (1.000)** and a benign fleet round can lift the request rate over threshold
  alongside it, so the max score is **2/5** — measured on slow_gap5_benign
  (`windows_slow_gap5_benign.csv`): over its 97 attack windows, req_rate crossed in
  35, pool_util in 36, and unique/new/entropy in 0; the top windows score 2
  (req_rate + pool_util). Still short of 3/5, so undetected. (slow_gap2_benign's
  per-window CSV was not retained and its log was overwritten; its `detected=false`
  confirms its max is likewise ≤ 2/5.) The slow attack is therefore a **successful
  stealthy denial of service**: the pool is fully drained without ever tripping the
  behavioural detector. This motivates the future-work directions in the report
  (cumulative new-MAC accounting over a longer horizon, or weighting sustained pool
  exhaustion more heavily).

## Runs discarded

None. All nine runs are reported. The attacker's scapy send path was already warm
from the Scenario B attack, so no cold-start warm-up run was needed or discarded.
The delay difference within the fast group (1st vs 2nd tick) is window alignment,
not a failed run.
