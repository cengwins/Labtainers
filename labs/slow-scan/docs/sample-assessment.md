# Sample assessment output

`gradelab slow-scan` report for two real lab sessions, run on 19 December 2026.
Each student started from a newly built lab (`rebuild slow-scan -f -p`). All
traffic, alerts and firewall blocks were live.

| Objective | Full session | Fast scan only |
|---|---|---|
| Both personal services reached | Pass | Pass |
| Baseline detected a fast episode | Pass | Pass |
| Qualifying slow episode observed | Pass | |
| Baseline was running and stayed quiet during the slow episode | Pass | |
| Proposed detector alerted during the slow episode within the expected delay | Pass | |
| Client used HTTP successfully and stayed unflagged | Pass | Pass |
| Connection attempts went unanswered after the responder blocked their source | Pass | |
| Legitimate client traffic succeeded during the block | Pass | |
| **Total** | **8/8** | **3/8** |

A **Pass** is a `Y` in the grader report. A blank cell means the evidence did
not satisfy the objective.

- **Full session:** a fast scan, a slow scan, and a slow scan with the defense
  on.
- **Fast scan only:** a control. The grader gives no credit for the slow-scan
  and defense steps that this student skipped.

| Student | Inventory port | Backup port | Detector threshold |
|---|---:|---:|---:|
| Full session | 8129 | 9310 | 14 |
| Fast scan only | 8245 | 9066 | 11 |

## Evidence in the full session

Shortened lines from the victim's logs (`src=172.20.0.10` is the attacker):

```text
20:40:01 ALERT mode=baseline src=172.20.0.10 ports=14 attempts=14 fail=1.00 delay=0      fast scan
20:43:17 ALERT mode=proposed src=172.20.0.10 ports=14 attempts=14 fail=0.93 delay=130    slow scan, no baseline alert
20:45:59 ALERT mode=proposed src=172.20.0.10 ports=14 attempts=14 fail=0.93 delay=130    slow scan, defense on
20:46:00 BLOCK src=172.20.0.10                                                           last 3 of 17 probes unanswered
```

While the block was active, all 11 of the client's connections succeeded.

The containers ran under amd64 emulation in Docker on an Apple Silicon Mac.
