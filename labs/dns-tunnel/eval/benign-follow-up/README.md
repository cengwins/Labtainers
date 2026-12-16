# Benign DNS trials

Each study used five clients with seeds 51901–51905. Each client had a fresh
BIND resolver. The clients ran in parallel and shared a single authority on
an isolated network. The [BIND settings](trial-config/) document that setup.

| Study | Paired windows from each log | Data |
| --- | --- | --- |
| Five minutes | First 120 seconds and full 300 seconds | [Counts by seed](five-minute/benign-results.csv) |
| Ten minutes | First 300 seconds and full 600 seconds | [Counts by seed](ten-minute/benign-results.csv) and [summary statistics](ten-minute/summary-statistics.csv) |

The studies reuse the same seeds. Analyze them separately. Within each study
the shorter window is part of the longer window. The scorer matches the
client and resolver logs by query name and type, then starts the detector
with empty state for each window.

Method A counts flagged queries. Method B counts distinct client and parent
domain pairs that triggered an alert. These logs contain only benign traffic,
so they measure false positives. Recall requires the separate incident data.

The ten-minute summary gives each seed equal weight. It reports the mean
and sample standard deviation across five seeds. For paired changes, subtract
the first five minutes from the full ten minutes for each seed before
summarizing. Rate changes are in percentage points.

## Reproduce the tables

From the repository root, run the [offline verification script](../verify_results.sh).
It extracts both log archives into separate temporary directories and compares
the recomputed tables with the published CSV files.

```sh
sh labs/dns-tunnel/eval/verify_results.sh
```
