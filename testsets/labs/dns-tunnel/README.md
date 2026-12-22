# DNS tunnel assessment fixtures

The `GOLD` directory holds three minimal Labtainers archives with made-up student identifiers (`*_at_example.test`). They contain only what the grader reads: the resolver's `assessment.txt` and, where present, the collected RPZ log. The markers are the same for the live-log analysis (`lab_check.py analysis WINDOW RESULTS` on a window cut from the resolver's real query log) as for the earlier trace-based flow, so the fixtures did not need new content; `dns-tunnel.grades.txt` was re-checked with `gradelab` after the change.

- `baseline`: `assessment.txt` records only the baseline (ordinary and case answers), as after `lab_check.py baseline`.
- `verified`: a completed exercise (baseline, live-window analysis, block, verify). `assessment.txt` has every marker and the collected resolver RPZ log (`.local/result/var/log/dns-tunnel/blocks.log`) has a `BLOCK` line for the fixture's case zone.
- `forged`: every marker in `assessment.txt` but no RPZ log. It shows that the aggregate goal needs the root-written block log as well as the student-writable marker file. (It reuses the verified watermark, so the grader also lists it under "Source" as a copy.)

`dns-tunnel.grades.txt` is the expected `gradelab` output for the three archives. To reproduce it, copy the three `.lab` files into `~/labtainer_xfer/dns-tunnel/` (move any real submissions aside first) and run `gradelab dns-tunnel`. `regresstest.py` and `validate.py` in this Labtainers checkout do not run under Python 3.
