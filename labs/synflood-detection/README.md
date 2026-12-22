# TCP SYN Flood Detection

This four-container Labtainers study compares two ways to distinguish a surge in legitimate HTTP requests from incomplete TCP connections. Across 50 evaluation trials, checking handshake outcomes raised recall from 66.67% to 96.31%. Neither calibrated rule raised a false alarm in the 3,760 scored benign intervals.

## Verification status

On 22 December 2026 we cloned the repository on an Ubuntu 24.04 host and built revision `333fd1d` without the Docker cache. All 49 source tests, the network checks and the demonstration passed. `checkwork` rejected all five objectives without evidence and passed all five with newly generated evidence, using the reference rule. The results are in [clean-checkout-validation.json](data/clean-checkout-validation.json).

The 60 original study trials were not repeated. The original demonstration counted 838 blocked packets and the 22 December run counted 811. Both served 60 of 60 HTTP requests. The recorded five-goal pass used the reference solution. The starter exercise intentionally leaves the student rule unfinished.

## Student defense task

Students complete `student_rule.py` on the monitor. A 40-second trial turns SYN cookies off, so the attack causes a real outage, and checks whether the rule restores service. In five trials with the reference rule, all 222 requests in the recovery period succeeded while the attack continued. See [defense-trials.json](data/defense-trials.json), which also records an unfinished rule and two alternative rules. The rate-only rule failed. The fraction-only rule passed once despite an ambiguous choice, so the instructor guide also calls for a justification.

After updating the lab files, build with `rebuild synflood-detection -f`.

## Reports and results

- [Milestone 3 technical summary](docs/milestone3-summary.pdf)
- [Full technical report](docs/technical-report.pdf)
- [Presentation](docs/synflood-beamer.pdf)
- [Beamer source](docs/synflood-beamer.tex)
- [Detector](monitor/_bin/syn_detector.py) and [live monitor](monitor/_bin/live_monitor.py)
- [Results by condition](data/condition-summary.csv)

## Offline analysis

Run `python3 tests/report_statistics.py` to check the per-trial counts and regenerate the statistical table. With Python, NumPy and Matplotlib installed, run the following from this directory to check the recorded confusion counts and regenerate the figures.

    python tests/reproduce_analysis.py

The reports include the study limitations. See [acknowledgments](ACKNOWLEDGMENTS.txt) for sources and preparation details.
