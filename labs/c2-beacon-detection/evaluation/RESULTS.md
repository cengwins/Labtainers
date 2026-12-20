# Experimental evaluation: c2-beacon-detection

Two complementary experiments answer the questions from the project
proposal:

1. How accurately can periodic C2 beaconing be identified from connection
   timing alone?
2. How does timing jitter affect detection?
3. How do the detection thresholds trade false positives against false
   negatives and detection delay?
4. Can the C2 channel be blocked without disrupting legitimate traffic, and
   at what cost?

| Experiment | What | Where |
|---|---|---|
| **Offline** | the detector's exact classification logic on labelled synthetic scenarios (34 flows each, 20 scenarios = 680 flows per data point) | `monitor/evaluate.py --sweep`, results in `results/*_sweep.csv` |
| **Live** | the full lab: tap capture → `extract_flows.py` → `detect.py` → `defend.sh`, with real benign and beacon traffic | `live_experiment.py`, results in `results/live_results.csv` |

Reproduce:

```
# offline (any machine with Python 3; the seed fixes the scenarios)
sed 's/EVAL_SEED/1/' ../monitor/evaluate.py > /tmp/evaluate.py && cp ../monitor/detect.py /tmp/
python3 /tmp/evaluate.py --sweep --runs 20 --seed 1 --outdir results
# live (on the host, lab running; about 17 minutes)
python3 live_experiment.py --observe 240 --probes 30 --out results/live_results.csv
# automated-assessment end-to-end test (about 5 minutes)
./grading_test.sh
```

## 1. Offline scenario

Each scenario is observed for 30 minutes.

| Label | Class | Count | Timing model |
|---|---|---|---|
| malicious | fixed beacon | 6 | interval U(5, 60) s, jitter ≤ 5 %; two miss 5 % of check-ins |
| malicious | jittered beacon | 8 | jitter 10–50 % (uniform ±j) |
| benign | browsing | 8 | log-normal think time, median 4–15 s, σ 0.6–1.0 |
| benign | bursty API | 4 | bursts of 3–8 requests, exponential idle 60–180 s |
| benign | approved update agent | 4 | periodic (20–90 s, jitter ≤ 5 %), listed in the allowlist |
| benign | unapproved keep-alive | 1 | periodic (25–40 s, jitter 30 %), **not** allow-listed |
| benign | short-lived | 3 | 1–3 connections |

Positives are malicious flow groups flagged `suspicious`.

## 2. Results

### 2.1 Accuracy vs. CV threshold and allowlist (`threshold_sweep.csv`)

min_observations = 5, outlier factor 3.

| CV threshold | allowlist | TP | FP | TN | FN | precision | recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|---|
| 0.15 | no | 163 | 80 | 320 | 117 | 0.671 | 0.582 | 0.623 | 0.200 |
| 0.25 | no | 236 | 100 | 300 | 44 | 0.702 | 0.843 | 0.766 | 0.250 |
| 0.35 | no | 278 | 100 | 300 | 2 | 0.735 | 0.993 | 0.845 | 0.250 |
| 0.15 | yes | 163 | 0 | 400 | 117 | 1.000 | 0.582 | 0.736 | 0.000 |
| 0.25 | yes | 236 | 20 | 380 | 44 | 0.922 | 0.843 | 0.881 | 0.050 |
| **0.35** | **yes** | **278** | **20** | **380** | **2** | **0.933** | **0.993** | **0.962** | **0.050** |
| 0.45 | yes | 280 | 20 | 380 | 0 | 0.933 | 1.000 | 0.966 | 0.050 |
| 0.55 | yes | 280 | 38 | 362 | 0 | 0.881 | 1.000 | 0.936 | 0.095 |
| 0.60 | yes | 280 | 91 | 309 | 0 | 0.755 | 1.000 | 0.860 | 0.228 |

* **Timing alone is not enough.** Without the allowlist, FPR never drops
  below 0.20: the approved update agents are as regular as a beacon. The
  network owner's inventory of sanctioned services removes them (FPR 0.25 →
  0.05) at no cost to recall.
* **The remaining 20 FPs are the unapproved keep-alive** (one per scenario).
  It is periodic and not inventoried, so it cannot be distinguished by
  timing. It is the irreducible false positive of a timing-only detector.
* **Usable threshold range: 0.35–0.50.** Below 0.35, jittered beacons are
  missed. Above 0.50, the most regular human browsing sessions start to be
  flagged.
* The default configuration (0.25, no allowlist) fails the lab's targets on
  200/200 random per-student scenarios. 0.35 with the allowlist passes
  200/200.

### 2.2 Effect of jitter (attack intensity / evasion; `jitter_sweep.csv`)

Detection rate of beacons (10 per point × 20 scenarios):

| jitter j | mean CV (theory j/√3) | th 0.15 | th 0.25 | th 0.35 | th 0.45 |
|---|---|---|---|---|---|
| 0.0 | 0.000 (0.000) | 1.00 | 1.00 | 1.00 | 1.00 |
| 0.2 | 0.114 (0.115) | 1.00 | 1.00 | 1.00 | 1.00 |
| 0.3 | 0.172 (0.173) | 0.04 | 1.00 | 1.00 | 1.00 |
| 0.4 | 0.228 (0.231) | 0.00 | 0.95 | 1.00 | 1.00 |
| 0.5 | 0.286 (0.289) | 0.00 | 0.05 | 1.00 | 1.00 |
| 0.6 | 0.345 (0.346) | 0.00 | 0.01 | 0.52 | 1.00 |
| 0.7 | 0.403 (0.404) | 0.00 | 0.00 | 0.05 | 0.92 |
| 0.8 | 0.455 (0.462) | 0.00 | 0.00 | 0.01 | 0.42 |

The measured CV follows the analytical value j/√3 closely. A threshold *T*
therefore detects beacons up to j ≈ √3·T: about 0.6 for T = 0.35, and
about 0.78 for T = 0.45. Evading the detector requires large jitter. That
makes the channel less responsive (worst-case command latency (1 + j) ×
interval) and moves its timing towards that of human traffic, which is
exactly where the false positives come from.

### 2.3 Detection delay vs. evidence (`min_obs_sweep.csv`)

Threshold 0.35, allowlist on:

| min_observations | recall | FPR | mean delay (s) | mean delay (beacons) |
|---|---|---|---|---|
| 3 | 0.993 | 0.060 | 65.0 | 3.0 |
| 5 | 0.993 | 0.050 | 130.6 | 5.1 |
| 10 | 0.993 | 0.050 | 293.6 | 10.0 |
| 20 | 0.993 | 0.050 | 618.5 | 20.1 |

Delay grows linearly with the evidence required (≈ min_observations ×
interval). Below 5 observations, CV estimates from 2–3 gaps are noisy and
the FPR rises. Five observations is the knee of the curve.

### 2.4 Missed check-ins (`missed_checkin_sweep.csv`)

Fixed beacons whose check-ins are skipped at random (host asleep, outage),
threshold 0.35:

| miss rate | detected, plain CV | detected, trimmed CV |
|---|---|---|
| 0 % | 1.000 | 1.000 |
| 5 % | 0.965 | 0.990 |
| 10 % | 0.780 | 0.880 |
| 15 % | 0.415 | 0.530 |

Ignoring up to 10 % of gaps longer than 3 × the median makes the detector
noticeably more robust and does not hurt the browsing class: the lowest
trimmed CV of 200 browsing sessions was 0.49. Missed check-ins mattered in
practice: during development one 55 s host stall in a 15 s beacon raised its
plain CV from 0.003 to 0.54 and hid it completely.

### 2.5 Live run in the lab (`live_results.csv`)

Instance: beacon interval 15 s, update agent 22 s, browsing log-normal.
Each mode ran for 240 s with benign traffic in parallel. Mitigation was
measured with 30 active requests per service before and after `defend.sh`.

| beacon | alerts | correct | false | CV | detection delay | C2 blocked after rule | legitimate success before → after | legitimate latency before → after |
|---|---|---|---|---|---|---|---|---|
| fixed | 1 | ✓ | 0 | 0.271 | 66.7 s | 30/30 (100 %) | 100 % → 100 % | 1.31 → 1.51 ms |
| jitter 0.3 | 1 | ✓ | 0 | 0.169 | 52.2 s | 30/30 (100 %) | 100 % → 100 % | 1.33 → 1.46 ms |
| jitter 0.5 | 1 | ✓ | 0 | 0.207 | 62.4 s | 30/30 (100 %) | 100 % → 100 % | 1.38 → 1.34 ms |

* **Detection:** the C2 flow was the only alert in every mode. The approved
  update agent (CV ≈ 0.01) was suppressed by the allowlist, and browsing
  (CV ≈ 0.6–1.0) was classified benign. Delay ≈ 4–5 beacon intervals, as
  predicted by min_observations = 5.
* **Mitigation:** the (src, dst, port) rule stopped 100 % of C2 attempts.
  Every legitimate request, to the web portal and to the update service on
  the same server, still succeeded, so precision mattered: blocking the
  server address would have broken both. The rule's latency overhead was
  within measurement noise (±0.2 ms).
* **Observation:** in the fixed run the beacon series contained one doubled
  gap (max gap 2.1 × median: one check-in fell outside the capture window or
  was delayed), so the measured CV was 0.27 rather than about 0. That is
  below the trim factor of 3, so it was not ignored. The flow was still
  detected, but it shows why the threshold needs margin above the CV of an
  ideal beacon. The small number of gaps in a 4-minute window (14–18) also
  explains why the jittered CVs scatter around j/√3.

## 3. Threats to validity

* The offline traffic models are synthetic, with parameter ranges chosen to
  resemble the lab's generators and common descriptions of human browsing
  and beaconing. Real traffic (NAT, shared proxies, many hosts) is more
  varied.
* The live experiment is one run per mode on one instance, a demonstration
  of the end-to-end pipeline rather than a statistical sample. The offline
  experiment supplies the statistics.
* The test VM rebooted and stalled several times during development. Runs
  affected by stalls were discarded, and `beacon_max_gap_ratio` in the CSV
  flags such disturbances.
