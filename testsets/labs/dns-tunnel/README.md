# DNS tunnel assessment fixtures

The `GOLD` directory holds three minimal Labtainers archives with synthetic student identifiers.

- `baseline`: `assessment.txt` records only the baseline (ordinary and case answers).
- `verified`: a completed exercise. `assessment.txt` has every marker and the collected resolver RPZ log (`.local/result/var/log/dns-tunnel/blocks.log`) has a `BLOCK` line for the fixture's case zone.
- `forged`: every marker in `assessment.txt` but no RPZ log. It shows that the aggregate goal needs the root-written block log as well as the student-writable marker file. (It reuses the verified watermark, so the grader also lists it under "Source" as a copy.)

`dns-tunnel.grades.txt` is the expected `gradelab` output for the three archives. To reproduce it, copy the three `.lab` files into `~/labtainer_xfer/dns-tunnel/` (move any real submissions aside first) and run `gradelab dns-tunnel`. `regresstest.py` and `validate.py` in this Labtainers checkout do not run under Python 3.
