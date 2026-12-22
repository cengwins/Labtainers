# Scenario A (benign + churn, no attack) — run log

All runs use the shipped `traffic_gen.py --renew 15` benign+churn generator for
~240 s on the `BENIGN_COUNT=10`, `POOL_SIZE=44` instance, scored with the shipped
`detector.py --once` + `analyze.py`. No attacker runs in Scenario A, so the correct
result is **zero alerts / FP = 0**. "Active window" = a 10 s detector window with
`req_rate > 0` or `unique > 0` (i.e. the detector could in principle fire);
remaining windows are idle and are correctly counted as true negatives.

| run  | windows | active | empty | empty % | FP | no-OFFER | status      |
|------|--------:|-------:|------:|--------:|---:|---------:|-------------|
| run1 |     124 |    115 |     9 |   7.3 % |  0 |  n/a     | superseded  |
| run2 |     726 |    199 |   527 |  72.6 % |  0 |  n/a     | **discarded** |
| run3 |     117 |    101 |    16 |  13.7 % |  0 |  **0**   | **canonical** |

Peak per-window features (all runs well inside the FP=0 margin):
`req_rate` 18–20 (≥ `MIN_RATE`=15), `unique` 9 (< `MIN_UNIQUE`=13),
`new` 2–3 (< `MIN_NEW`=12), `pool_util` 0.318 (< 0.80). Benign traffic *does*
cross the rate threshold but never the diversity thresholds, so at most one of
five features fires and the score never reaches the alert level (3/5).

## Why runs were discarded / superseded

- **run2 — discarded (measurement artifact, not a detector result).**
  The server `rc.local` clears the lease file and the detector outputs at boot
  but does **not** truncate `/var/log/dnsmasq.log`, and dnsmasq *appends*. run2
  was started with `docker restart` while run1's log was still present, so run2's
  traffic was appended onto run1's, with a multi-minute idle gap in between. The
  detector emits one window per 2 s tick across the whole log span, so the idle
  gap produced 527 empty windows (72.6 %) and 726 windows total. FP is still 0,
  but the window counts are not a faithful picture of one 240 s run. Its pcap is
  clean (the monitor restart truncates the capture), so the log and pcap here are
  mismatched. Fixed in run3 by truncating `dnsmasq.log` before the run — this
  reproduces the clean-rebuild log state exactly.

- **run1 — superseded (clean, but no matched pcap).**
  run1 is a clean single run (9 empty windows, FP=0) produced in an earlier
  session, but no DHCP pcap was captured alongside it, so the log and a packet
  capture cannot be cross-checked. Kept for the record; replaced as canonical by
  run3, which has a matched log + pcap pair.

- **run3 — canonical.**
  Clean slate (log truncated, server + monitor restarted), scapy pre-warmed with
  four `--probe` calls, one 240 s benign+churn run, matched DHCP pcap. **no-OFFER
  = 0** (no client-side stalls at all). The 16 empty windows are *not* stalls:
  they are the generator's natural burst-then-idle pattern — a ~20 s fleet round
  followed by a ~15 s renew idle in which only sparse churn fires, giving a
  longest inter-packet gap of 25.4 s (pcap-verified). All empty windows are
  correctly true negatives.

## Note on the old 90 s gap (earlier committed Scenario A)

The previously committed Scenario A had a ~90 s dead gap (t≈20–108 s). Parsing its
pcap shows **zero DISCOVER packets on the wire** during the gap — not
DISCOVERs-without-replies. Because the pcap is captured at the monitor,
independent of the client's scapy stack, this proves the stall was on the client
**send** side (the generator stopped transmitting, so the server had nothing to
answer). The pcap confirms *that* the generator stalled but cannot by itself prove
*why* the Python process blocked; pre-warming scapy (the four `--probe` calls)
eliminates the stall, which points to scapy first-call socket/filter
initialisation as the probable cause — reported as probable, not pcap-proven.

`no-OFFER` for run1/run2 is "n/a": the client generator's log was overwritten by
the next run and was not retained. The empty-window count is the stall proxy for
those runs (and for run2 the empties are the log-accumulation artifact above, not
stalls).
