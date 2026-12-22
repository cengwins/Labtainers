# Experimental evaluation of scan-classify

`evaluate.py` replays a capture through a detector (default: `../solution/detector.py`) and
scores the alerts against ground truth: TP/FP/TN/FN, precision, recall, F1, false-positive
rate, type accuracy and detection delay. `--sweep` varies one parameter at a time.

| Experiment | How to reproduce | Data in `data/` |
|---|---|---|
| A - live lab, 15 labelled scans + benign traffic | start the lab, run `./scenario_a.sh` (about 22 min), then `./evaluate.py --pcap results/expA.pcap --runs results/expA_runs.csv --benign results/expA_client.log results/expA_mgmt.log --per-run` | `expA_runs.csv`, `expA_client.log`, `expA_mgmt.log`, `sweep_expA.csv` |
| B - 20 offline captures | `./make_offline_set.sh offline_set && ./evaluate.py --offline-dir offline_set` | `offline_keys/` (answer keys), `sweep_offline.csv` |
| C - blocking | start the lab, install the reference detector, run `./scenario_c.sh` | `expC/` |

Results with the default parameters (W=30 s, long window 300 s, V=15, H=10, fail >= 0.6):

* A: TP=15 FP=0 TN=90 FN=0, precision = recall = F1 = 1.00, type accuracy 1.00, median delay 1.1 s
* B: TP=80 FP=0 TN=5277 FN=0, precision = recall = F1 = 1.00, type accuracy 1.00
* C: attacker blocked about 1 s after its first probe; 4,644 of 5,000 probes (93 %) dropped;
  all 61 legitimate client connections in the same period succeeded.

Requirements on the host: python3 with scapy (`pip install scapy`).
