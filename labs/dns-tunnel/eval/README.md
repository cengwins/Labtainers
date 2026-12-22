# DNS detector evaluation

## Verify the archived results

Run this command from the repository root with Python 3.8 or later, tar and cmp.
It works offline, extracts the logs into a temporary directory and compares
eight regenerated CSV files byte for byte with the checked-in tables.

```sh
sh labs/dns-tunnel/eval/verify_results.sh
```

- [Original evaluation](live-results/README.md) covers one run per condition and four detection and blocking tables.
- [Sixteen five-minute windows](live-results/benign-windows.csv) measure variation within one archived idle recording.
- [Paired benign trials](benign-follow-up/README.md) include two sets of five runs and the ten-minute study's means and sample standard deviations.

## Original lab measurements

There is no synthetic traffic. `live_evaluate.py` measures the lab's detector on the resolver's real query log (`/var/log/named/queries.log`) while the lab's own programs run: the tunnel client on `victim` (`tunnel_client.py`), the tunnel server on `evil-ns` (`tunnel-server.service`, which logs one `CHUNK` line per received chunk), and the benign generator on `benign-client`.

## Commands

Run from the repository root on the host, with the lab running (`rebuild dns-tunnel`) and no RPZ block in place. Python 3.8+ and the `docker` command are needed; the script uses `docker exec` and the standard library only.

```
python3 labs/dns-tunnel/eval/live_evaluate.py run /path/to/new-dir
python3 labs/dns-tunnel/eval/live_evaluate.py score /path/to/new-dir
```

`run` saves raw log slices under `new-dir/raw/<run>/`; `score` re-runs `resolver/detector.py --batch` on every saved window and writes the CSVs. `score` needs only the raw logs, so the checked-in numbers can be recomputed from `live-results/raw.tar.gz` without the lab:

```
tar -xzf labs/dns-tunnel/eval/live-results/raw.tar.gz -C /path/to/copy
python3 labs/dns-tunnel/eval/live_evaluate.py score /path/to/copy
```

The defaults are the short pass checked in under `live-results/` (about 5 minutes). Every count is a parameter, so a longer study uses the same commands, for example:

```
python3 labs/dns-tunnel/eval/live_evaluate.py run /path/to/new-dir --benign-minutes 10 \
    --detect fast=5,medium=5,slow=3 --manual fast=3,medium=3,slow=2 \
    --auto fast=3,medium=3,slow=2 --slow-bytes 0
```

The run writes `BLOCK` and `CLEAR` lines to the resolver's `blocks.log`. Use a lab instance that will not be graded and rebuild it afterwards.

## Phases

- `benign`: one window with no tunnel (benign-only false alarms).
- `detect`: tunnel runs without any block at three pacings: fast (`--interval 0.25`, the default client), medium (`--interval 1.0`) and slow (`--interval 10`). By default the slow run sends only the first 100 bytes of `secret.txt` (`--secret-file`, 5 data chunks + manifest) to keep it short; its queries have the same shape as the full transfer.
- `manual`: the alert-only `detector.service` is restarted (no window state from earlier runs) and the tunnel starts. As soon as that service writes an alert for the victim, the script runs `apply_block.sh <domain>` as root, as a student would with `sudo`. The scripted reaction takes about half a second, so it is a best case for a human analyst.
- `auto`: a second detector instance without `--no-block` (default `--sustain 5`) blocks on its own.

Each tunnel run has 5 seconds of background before and after it (`--pre`, `--post`).

## Labels and metrics

Every query is labelled by client address: `192.168.50.10` (`victim`) is tunnel traffic, every other client is benign. During these runs the victim sends nothing but the tunnel, so the label is exact for the measured windows; it would not be in general.

- Method A, per query: TP/FP/TN/FN of `query-flags.log` against the labels; precision, recall, F1, FPR.
- Method A and B, per episode: one episode is one (client, parent domain) pair inside one saved window. It is positive if the client is the victim. A method predicts it positive if it flags or alerts on any query of that pair. Repeated alerts count once.
- Delay: log time from the victim's first query in the window to the first Method B alert for it, and the number of tunnel queries up to that alert.
- Benign-only: the same counts, plus false-positive Method B episodes per hour.
- Leakage (`manual`, `auto`): from the `evil-ns` exfil log, the data chunks and bytes of that run's session that reached the authority, whether the file was completed, and the times of the alert and the `BLOCK` line relative to the first tunnel query.

Summary rows pool the counts of all runs of a condition before computing rates. An empty cell is undefined (for example recall with no positives).
