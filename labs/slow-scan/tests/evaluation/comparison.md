Threshold: 12 distinct ports (not used by trw)

Recorded runs, one decision per source and run:

| Detector | TP | FN | FP | TN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| baseline | 5 | 10 | 0 | 20 | 1.00 | 0.33 | 0.50 |
| proposed | 15 | 0 | 0 | 20 | 1.00 | 1.00 | 1.00 |
| failed-ports | 15 | 0 | 0 | 20 | 1.00 | 1.00 | 1.00 |
| trw | 15 | 0 | 0 | 20 | 1.00 | 1.00 | 1.00 |

Scans detected, and mean time from the first probe to the alert:

| Scan delay | baseline | proposed | failed-ports | trw |
| --- | --- | --- | --- | --- |
| 1 s, recorded | 5/5, 11 s | 5/5, 11 s | 5/5, 12 s | 5/5, 4 s |
| 10 s, recorded | 0/5 | 5/5, 111 s | 5/5, 118 s | 5/5, 38 s |
| 30 s, recorded | 0/5 | 5/5, 333 s | 5/5, 353 s | 5/5, 113 s |
| 10 s, cover connections to port 80, simulated | 0/5 | 0/5 | 5/5, 246 s | 5/5, 105 s |
| 70 s, simulated | 0/5 | 0/5 | 0/5 | 5/5, 263 s |
| 10 s, cover connections to 16 open ports, simulated | 0/5 | 0/5 | 5/5, 246 s | 0/5 |
| 70 s, cover connections to 16 open ports, simulated | 0/5 | 0/5 | 0/5 | 0/5 |
| 10 s, cover connections to 16 open ports, 32 ports scanned, simulated | 0/5 | 0/5 | 5/5, 241 s | 5/5, 411 s |

False alarms: runs in which the client was flagged, and mean time from its first connection to the alert:

| Client traffic | baseline | proposed | failed-ports | trw |
| --- | --- | --- | --- | --- |
| normal, recorded | 0/20 | 0/20 | 0/20 | 0/20 |
| cluster fails after 10 min, simulated | 0/5 | 0/5 | 5/5, 950 s | 0/5 |
| cluster down from the start, simulated | 0/5 | 0/5 | 5/5, 334 s | 5/5, 206 s |
