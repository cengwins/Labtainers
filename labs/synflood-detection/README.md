# TCP SYN Flood Detection

For a runnable two-container exercise, see [syn-review](../syn-review/README.md). Use that lab name for the recorded-data exercise. The original four-container experiment described in the reports is not deployable from this directory.

This review copy contains the academic reports, defensive monitor, evidence validator, and experimental data. It excludes the traffic attack generator and live experiment controllers. The build and grading results in the reports refer to the full local lab. This branch is suitable for reviewing the work and reproducing the analysis offline.

- [Milestone 3 technical summary](docs/milestone3-summary.pdf)
- [Full technical report](docs/technical-report.pdf)
- [Presentation](docs/synflood-beamer.pdf)
- [Beamer source](docs/synflood-beamer.tex)
- [Detector](monitor/_bin/syn_detector.py) and [live monitor](monitor/_bin/live_monitor.py)
- [Results by condition](data/condition-summary.csv)

With Python, NumPy and Matplotlib installed, run the following from this directory to check the recorded confusion counts and regenerate the figures.

    python tests/reproduce_analysis.py

The reports include the study limitations. See [acknowledgments](ACKNOWLEDGMENTS.txt) for sources and preparation details.
