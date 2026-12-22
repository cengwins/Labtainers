# Replay the installed lab measurements

From the repository root, use Python 3.8 or later. No containers, root
privileges or third-party Python packages are needed.

```sh
python3 -IB labs/ebpf-network-intrusion-detection/docs/evaluation/replay.py
```

[replay.py](replay.py) loads three gzip-compressed JSON captures and uses
the [same assessment code](../../instr_config/assess.py) as the grader. It
rejects incomplete evidence or failed objectives, checks the recorded
outgoing alert bits against the installed predicate after warmup and
compares alternative rules at the same decision points. It reads the
recorded events without generating traffic or attaching a BPF program.

## Evidence and scope

The files contain the client plan and results, assigned number, nginx
routes, per-node work and agent logs, and incident receipts extracted from
the submissions. Student accounts, full submission archives and host logs
are excluded. The two text files show the original [checkwork output](cleanup-checkwork.txt)
and [instructor grade](cleanup-instructor.txt) for the third run.

All three runs used profile 39 on Docker Desktop with emulated amd64
images on an ARM Mac. Each scheduled 85 seconds, 5 client requests per
second at baseline and 10 during elevated demand. Each completed 475/475
requests with zero skipped slots and one matched receipt. Runs 1 and 2
shared the same agent attachments. The second audit therefore includes
earlier history. The third followed a rebuild after removing the temporary
observers. Use the timestamps of each exercise to avoid double counting.

| Capture | Green elevated I / O | Green comparison I / O | Work IDs with extra reads | Comparison alerts | First trigger delay |
|---|---:|---:|---:|---:|---:|
| [Installed 1](installed-1.json.gz) | 75 / 75 | 38 / 76 | 38 | 73 | 425.227 ms |
| [Installed 2](installed-2.json.gz) | 75 / 75 | 37 / 74 | 37 | 71 | 376.351 ms |
| [After cleanup](cleanup.json.gz) | 75 / 75 | 37 / 74 | 37 | 71 | 416.989 ms |

One additional alert occurred during each unscored drain. The previous
window can still include repeated reads after ordinary traffic resumes.
Both nodes stayed quiet in normal, elevated and recovery intervals.

## What changes if we ignore incoming demand?

The [work checker](../../instr_config/check_work.py) uses the application
plan and successful nginx routes to establish when a node first repeated
a planned read. Score one outcome per A node per phase for normal,
elevated, comparison and recovery. A hit on an affected node must occur
at or after that first extra attempt and before the interval ends. Any
alert on a benign node in a scored interval is a false positive.

| Rule | True positives | False positives | True negatives | False negatives |
|---|---:|---:|---:|---:|
| Installed, O > I + 1 | 3 | 0 | 21 | 0 |
| Replay, O > I | 3 | 4 | 17 | 0 |
| Replay, O > 5 | 3 | 4 | 17 | 0 |
| Replay, O > 6 | 0 | 0 | 21 | 3 |

Each entry uses ten 100 ms buckets, including the current partial bucket.
The phase table prints both whole-phase counts and peak window O. The
affected intervals all peaked at six. Four benign elevated intervals
also peaked at six. A single fixed outgoing cutoff cannot separate them
in these traces. This is a paired offline comparison on one workload
profile. The 24 node intervals share conditions and history. They cannot
establish accuracy across the 64 possible profiles or real deployments.

## Which latency did we measure?

* **Detection delay** starts at the application timestamp of the first
  extra attempt later confirmed by nginx. It ends at the kernel timestamp
  of the first qualifying alert. The mean was 406.189 ms. Replaying with
  zero tolerance reduces the mean to 0.294 ms but flags four benign
  intervals.
* **Kernel observation to Python audit** subtracts the attachment origin
  plus event elapsed time from the Python monotonic timestamp. Across 215
  comparison alerts, the median was 0.351 ms and the nearest-rank 95th
  percentile was 0.707 ms. These timings include the window calculation,
  event delivery, reader and part of the Python processing.
* **Delivery** is confirmed separately by matching receipts. The receiver
  records only whole seconds of wall time. These measurements cannot
  isolate BPF execution time or establish HTTP reporting latency.

For a new deployment, follow the [instructor guide](../instructor.md).
Preserve the profile, run IDs and grading output with the environment
details. Exact counts and alert timings can vary.
