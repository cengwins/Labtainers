# TCP SYN Flood Detection

This four-container Labtainers study compares two ways to distinguish a surge in legitimate HTTP requests from incomplete TCP connections. Across 50 evaluation trials, checking handshake outcomes raised recall from 66.67% to 96.31%. Neither calibrated rule raised a false alarm in the 3,760 scored benign intervals.

## Verification status

On 22 December 2026 we cloned [revision 312f60e](https://github.com/ertugrulkalmaz/Labtainers/commit/312f60e9ec506a4f9523f937e360582a38aada72) on an Ubuntu 24.04 host and built the four containers without the Docker cache. All 45 source tests and the network checks passed. `checkwork` rejected all four objectives without evidence and passed all four with newly generated evidence.

That run also exposed a startup race in the demonstration script. After the fix, the demonstration passed. The recorded results are in [clean-checkout-validation.json](data/clean-checkout-validation.json). The 60 study trials come from the original December measurements and were not repeated.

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
