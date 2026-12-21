Threshold: 12 distinct ports

| Scan delay | Detector | Detection rate | Detection delay: mean (min-max) |
| --- | --- | --- | --- |
| 1 s | baseline | 5/5 (100%) | 11 s (10-12) |
| 1 s | long-window | 5/5 (100%) | 11 s (10-12) |
| 1 s | proposed | 5/5 (100%) | 11 s (10-12) |
| 10 s | baseline | 0/5 (0%) | - |
| 10 s | long-window | 5/5 (100%) | 111 s (107-125) |
| 10 s | proposed | 5/5 (100%) | 111 s (107-125) |
| 30 s | baseline | 0/5 (0%) | - |
| 30 s | long-window | 5/5 (100%) | 333 s (321-374) |
| 30 s | proposed | 5/5 (100%) | 333 s (321-374) |

| Detector | False-positive rate (benign runs) | Client flagged during scan runs |
| --- | --- | --- |
| baseline | 0/5 (0%) | 0/15 (0%) |
| long-window | 5/5 (100%) | 5/15 (33%) |
| proposed | 0/5 (0%) | 0/15 (0%) |
