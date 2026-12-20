# dhcp-starvation — experimental evaluation

Detection-only evaluation of the DHCP starvation detector. Two scenarios are
run inside the Labtainers lab; the raw evidence (monitor pcap, server dnsmasq
log) and the derived results (per-window CSV, labelled CSV, metrics, plots) are
collected here.

## Scenarios

| Scenario | Traffic | Ground truth |
|----------|---------|--------------|
| **A** | 10 benign virtual clients (`traffic_gen.py`), no attacker | all windows benign |
| **B** | benign fleet, then a DHCP starvation flood (`attack.py`) | windows containing attacker (`02:aa`) packets are attack windows |

The detector decides from behaviour alone (request rate, unique/new client
hardware addresses, chaddr entropy, pool utilisation). It **never** inspects the
MAC prefix. The `02:aa` (attacker) / `02:bb` (benign) prefixes are used *only by
`analyze.py`* to assign ground-truth labels for scoring.

## Results

Per-window classification (window = 10 s, evaluated every 2 s):

| Metric | Scenario A (benign only) | Scenario B (benign + attack) |
|--------|--------------------------|------------------------------|
| Windows (total / attack / benign) | 74 / 0 / 74 | 90 / 8 / 82 |
| TP / FP / TN / FN | 0 / 0 / 74 / 0 | 6 / 0 / 82 / 2 |
| Precision | n/a (no attack) | **1.000** |
| Recall | n/a (no attack) | **0.750** |
| F1 | n/a (no attack) | **0.857** |
| False-positive rate | **0.000** | **0.000** |
| Detection delay | — | **1.0 s** |
| Attack detected | — | yes |
| Peak pool utilisation | 0.20 (10/50) | 1.00 (50/50) |

Confusion matrix, Scenario B:

```
                 attack(truth)   benign(truth)
  alert           TP = 6          FP = 0
  no-alert        FN = 2          TN = 82
```

**Headline findings**

- **Zero false positives** across **156 benign windows** (74 in A + 82 in B),
  i.e. ~26 minutes of realistic benign lease/renew churn produced no false
  alarm. FPR = 0.000 in both scenarios.
- The active flood is detected in **1 second** and the pool is driven to **100 %
  exhaustion** (40 attacker leases + 10 benign = 50/50).
- Precision 1.000, F1 0.857 on Scenario B.

## Misclassified windows (for the limitations discussion)

All misclassifications are **false negatives in Scenario B**; there are no false
positives anywhere.

- **2 FN, both at the burst's trailing edge** (see `scenarioB/labeled.csv`, the
  last two attack-labelled rows). By then the flood's packets have aged out of
  the 10 s sliding window (request rate falls to ~10 then ~6, unique chaddrs to
  ~5 then ~3), so the score drops to 1/5 — only `pool_util = 1.0` remains high.
  Ground truth still flags these windows because a few attacker packets fall
  inside them. This is a **sliding-window boundary effect**, not a real miss:
  the active flood was alerted on continuously (6 consecutive true positives),
  and the pool is still exhausted — the attack has already succeeded.
- **Onset latency** contributes the 1 s detection delay: the very first window
  must accumulate enough unique/new chaddrs before the score crosses 3/5.

Two design implications worth noting in the report:

1. The per-window diversity features (unique / new / entropy) require roughly
   `min_unique` (15) distinct chaddrs *within one window*. A fast flood packs
   them together and is caught immediately; a **deliberately slow ("low and
   slow") attack** that introduces chaddrs below this rate would evade those
   features and be caught, if at all, only later via `pool_util`. This is the
   expected weakness of a windowed statistical detector and is a natural
   extension (a second, stealthy attack condition).
2. Because sustained exhaustion (`pool_util = 1.0`) is itself ongoing denial of
   service, a future refinement could keep the alert asserted while utilisation
   stays maxed, removing the trailing-edge FNs.

## Files

```
scenarioA/ , scenarioB/
  dnsmasq.log    raw server DHCP transaction log (ground-truth evidence)
  dhcp.pcap      monitor packet capture (udp/67,68)
  windows.csv    detector.py --once output: one row per 10 s window
  labeled.csv    analyze.py --out: each window + ground-truth label + TP/FP/TN/FN
  metrics.json   analyze.py --json: the summary metrics above
plots/
  B_score.svg    detector score per window, alert threshold, attack window shaded
  B_features.svg request rate and unique-chaddr count per window
  A_score.svg , A_features.svg   same views for the benign-only baseline
```

## Reproduce from a clean build

```bash
# 1. Build and start the lab (clean DHCP state is enforced on startup:
#    the server clears its lease file before dnsmasq starts).
rebuild -L -b dhcp-starvation
labtainer -q dhcp-starvation
#    The monitor auto-captures DHCP to /home/ubuntu/pcap/dhcp.pcap.

# 2a. Scenario A — benign only (run ~2 min, then stop):
#     on the client:   sudo python3 traffic_gen.py --renew 12

# 2b. Scenario B — benign baseline, then the flood:
#     on the client:   sudo python3 traffic_gen.py --renew 12
#     after ~40 s, on the attacker:
#                       sudo python3 attack.py -c 50 --gap 0 --stop-when-drained

# 3. Score each scenario on the server (offline replay of the captured log):
sudo python3 detector.py --once /var/log/dnsmasq.log --csv windows.csv
sudo python3 analyze.py  --csv windows.csv --log /var/log/dnsmasq.log \
     --out labeled.csv --json metrics.json

# 4. Plot (host or server; pure stdlib, no matplotlib needed):
python3 plot_eval.py --windows windows.csv --labeled labeled.csv \
     --prefix plots/B --title "Scenario B (benign + attack)"
```

Scripts: `attack.py` (attacker), `traffic_gen.py` (client), `detector.py`,
`analyze.py`, `plot_eval.py` (server). All are pure Python 3 standard library
except the Scapy-based traffic generators.
