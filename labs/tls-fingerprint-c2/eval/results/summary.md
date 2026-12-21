# tls-fingerprint-c2: experimental results

```
date: 2026-12-21T23:11:13+03:00
interval: 3 s, count: 20, benign update interval: 6 s
cv thresholds: 0.1 0.2 0.3 0.5 (+ 0.3 with trusted webserver)
gateway interface: eth0
```

Ground truth: a handshake is malicious when it goes to the C2 address.
Metrics are per handshake. Delay is the number of C2 handshakes seen
before the first alert on the C2 flow.

## Detection by mode (run `cv0.3_trusted`)

| Condition | ja3 | ja4 | timing | combined |
|---|---|---|---|---|
| naive | caught (F1 1.00, FP 0) | caught (F1 1.00, FP 0) | caught (F1 0.89, FP 0) | caught (F1 1.00, FP 0) |
| shuffle | **missed** (F1 0.00, FP 0) | caught (F1 1.00, FP 0) | caught (F1 0.89, FP 0) | caught (F1 1.00, FP 0) |
| mimic | **missed** (F1 0.00, FP 0) | **missed** (F1 0.00, FP 0) | caught (F1 0.89, FP 0) | caught (F1 0.89, FP 0) |
| mimic_j25 | **missed** (F1 0.00, FP 0) | **missed** (F1 0.00, FP 0) | caught (F1 0.89, FP 0) | caught (F1 0.89, FP 0) |
| mimic_j50 | **missed** (F1 0.00, FP 0) | **missed** (F1 0.00, FP 0) | caught (F1 0.57, FP 0) | caught (F1 0.57, FP 0) |
| mimic_j100 | **missed** (F1 0.00, FP 0) | **missed** (F1 0.00, FP 0) | caught (F1 0.33, FP 0) | caught (F1 0.33, FP 0) |

## Timing detector across thresholds

R = recall on C2 handshakes, FP = benign handshakes flagged.

| Run | naive | shuffle | mimic | mimic_j25 | mimic_j50 | mimic_j100 |
|---|---|---|---|---|---|---|
| cv0.1 | R 0.80 / FP 7 / delay 5 | R 0.80 / FP 7 / delay 5 | R 0.80 / FP 7 / delay 5 | R 0.05 / FP 7 / delay 13 | R 0.00 / FP 6 / delay – | R 0.00 / FP 7 / delay – |
| cv0.2 | R 0.80 / FP 7 / delay 5 | R 0.80 / FP 7 / delay 5 | R 0.80 / FP 7 / delay 5 | R 0.80 / FP 7 / delay 5 | R 0.00 / FP 6 / delay – | R 0.00 / FP 7 / delay – |
| cv0.3 | R 0.80 / FP 7 / delay 5 | R 0.80 / FP 7 / delay 5 | R 0.80 / FP 7 / delay 5 | R 0.80 / FP 7 / delay 5 | R 0.40 / FP 6 / delay 13 | R 0.20 / FP 7 / delay 5 |
| cv0.3_trusted | R 0.80 / FP 0 / delay 5 | R 0.80 / FP 0 / delay 5 | R 0.80 / FP 0 / delay 5 | R 0.80 / FP 0 / delay 5 | R 0.40 / FP 0 / delay 13 | R 0.20 / FP 0 / delay 5 |
| cv0.5 | R 0.80 / FP 8 / delay 5 | R 0.80 / FP 7 / delay 5 | R 0.80 / FP 8 / delay 5 | R 0.80 / FP 7 / delay 5 | R 0.80 / FP 6 / delay 5 | R 0.80 / FP 7 / delay 5 |
