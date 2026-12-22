# TCP SYN Flood Detection

This four-container Labtainers study compares two ways to distinguish a surge in legitimate HTTP requests from incomplete TCP connections. Across 50 evaluation trials, checking handshake outcomes raised recall from 66.67% to 96.31%. Neither calibrated rule raised a false alarm in the 3,760 scored benign intervals.

## Verification status

[Revision cbde12d](https://github.com/ertugrulkalmaz/Labtainers/commit/cbde12dcb030cbc1f3f7fb813503a2f137316964) includes the startup and parameterization files, four container definitions and four Dockerfiles. A fresh Ubuntu checkout passed all 38 tests we ran and reproduced the recorded trial statistics. The grading hook rejected all four objectives when evidence was absent.

The four passing assessment results in the reports come from the local study on 12 December 2026. A clean four-container build and a positive end-to-end assessment remain unverified for this revision.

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
