# Live results: short pass (about 5 minutes)

**This is a short demonstration pass, not a full study.** It has one run per condition and a 1-minute benign-only window. The numbers show how the detector behaves on real lab traffic; they are not accuracy estimates. A longer study uses the same commands with larger counts (see `../README.md`).

The original measurements ran on 2026-12-09 from 20:28:11 to 20:32:09 UTC
on one lab instance (case domain `sync-cdn-692032.test`). See the [measurement
plan](plan.json) and [offline verification instructions](../README.md).

| Phase | Runs | Pacing (`--interval`) | Transfer |
|---|---|---|---|
| benign | 1 window, 1 minute | - | none |
| detect | 1 fast, 1 medium, 1 slow | 0.25 s, 1 s, 10 s | 315 B (16 chunks + manifest); slow: first 100 B (5 chunks + manifest) |
| manual | 1 fast, 1 medium | 0.25 s, 1 s | 315 B |
| auto | 1 medium | 1 s | 315 B |

Files:

- `raw.tar.gz`: every saved log slice per run (`queries.log` from the resolver, `live-alerts.log`, `blocks.log`, `exfil.log` from `evil-ns`, `client.log` from `victim`, `meta.json`). `score` on an extracted copy reproduces the four CSVs byte for byte.
- `detect-runs.csv`: one row per detection window (benign and detect phases).
- `summary.csv`: pooled per condition. Method A per query and per episode, Method B per episode, first-alert delay.
- `leak-runs.csv`, `leak-summary.csv`: manual and automatic blocking; what reached `evil-ns` before the block.

Labels are by client address (`192.168.50.10` = tunnel). An episode is one (client, parent domain) pair in one window.

Main observations, all from these files:

- Method B alerted on the fast and medium tunnels at the victim's 10th query (2.27 s and 9.05 s after its first query) and raised no alert for any benign pair in any window (0 FP of 16 benign episodes). It did not alert on the slow tunnel (1 FN).
- Method A flagged every tunnel query (recall 1.00) and 15 of 99 benign queries across the four windows (6 of 42 in the benign-only minute, FPR 0.14).
- Blocking always came after part of the file had left. With a scripted reaction of about 0.6 s to the live alert, 11 of 16 chunks (fast) and 9 of 16 (medium) reached `evil-ns`. The automatic instance blocked 5.3 s after its alert, after 14 of 16 chunks. No blocked run completed the file. The slow tunnel raised no alert in its detect run; blocking runs at that pacing were not part of this pass.

## Supplementary: 84 minutes of idle lab traffic

`idle-before-rebuild.tar.gz` holds the resolver's whole query log and the live service's `alerts.log` from the lab instance that ran before the rebuild used for the pass above (same generator, detector and thresholds), 18:50:44 to 20:14:46 UTC on 2026-12-09. It contains 3,216 queries: the 17 queries of the boot-time tunnel run on `victim` and 3,199 benign queries. Re-scored with

```
python3 labs/dns-tunnel/resolver/detector.py --batch --file idle-before-rebuild/queries.log --log-dir idle-scored
```

it gives `queries=3216 method_a_flags=569 method_b_alerts=1`. The one window alert is the boot-time tunnel (192.168.50.10, at its 10th query); no benign client or domain alerted in 84 minutes. Method A flagged the 17 tunnel queries and 552 of 3,199 benign queries (17.3%).

## Benign windows

[benign-windows.csv](benign-windows.csv) covers the first 16 complete five-minute
windows starting at the first benign query in the idle recording.
[The scorer](../score_benign_windows.py) selects the benign client, discards
the incomplete tail and starts a fresh detector for each window. These
windows share one recording. See the [separate trials](../benign-follow-up/README.md)
for the comparison across five seeds.
