# Sample assessment output

Labtainers `stoplab` collected the session archives and `gradelab` evaluated
all eight goals in the isolated Docker test. A **Pass** corresponds to `Y` in
the grader report. A blank cell means the evidence did not satisfy
the objective.

| Objective | Complete synthetic fixture | Live service checks |
|---|---|---|
| Both personal services reached | Pass | Pass |
| Baseline detected a fast episode | Pass | No credit |
| Qualifying slow episode observed | Pass | No credit |
| Baseline was running and stayed quiet during the slow episode | Pass | No credit |
| Proposed detector alerted during the slow episode within the expected delay | Pass | No credit |
| Client used HTTP successfully and stayed unflagged | Pass | Pass |
| Connection attempts went unanswered after the responder blocked their source | Pass | No credit |
| Legitimate client traffic succeeded during the block | Pass | No credit |
| **Total** | **8/8** | **2/8** |

The complete fixture supplied synthetic connection, alert, and firewall logs.
It verifies grading behavior. The live run checked the known personal
services and client HTTP activity. Its missing episode and defense evidence
earned no credit.

| Verification identity | Inventory port | Backup port | Detector threshold |
|---|---:|---:|---:|
| Live service checks | 8499 | 9468 | 13 |
| Complete synthetic fixture after live startup checks | 8491 | 9443 | 14 |
