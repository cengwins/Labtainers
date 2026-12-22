# Detect excess outbound connections on service A

The [continuous agent](agent.md) sees A play two roles. As a TCP server it accepts
connections from nginx. As a client it starts connections back to nginx.
For each ordinary work request A makes one downstream call. The detector
checks this relationship on each node independently.

## What the detector counts

The lab routes both legs of a work request through [nginx](../lb/_system/etc/nginx/conf.d/lab.conf).
This keeps the measurement simple. Each A instance has the same peer for
incoming work and downstream calls, whichever B replica nginx chooses.
Within the service A cgroup, the [SOCK_OPS program](../bin/count_sockops.c)
counts two kinds of IPv4 TCP events.

| Counter | Event |
|---|---|
| I | A connection from nginx becomes established on A's local port 8080. |
| O | A starts a connection to nginx's service address on port 8080. |

A direct connection from A to B falls outside this measurement. The
detector cannot determine which backend nginx selects or which HTTP
operation a connection carries. If the application changes how it reaches
B, revisit the endpoint filter and verify the normal ratio of outgoing
attempts to incoming connections before applying the same threshold.

## When the detector raises an alert

The [loader](../bin/agent_loader.py) compiles the program when the agent
starts. By default, the window has ten 100 ms buckets, including the
current partial bucket. The first observed connection starts contributing
immediately. Each outgoing attempt is counted before testing **O > I + 1**.
The extra allowance of one accommodates small timing differences as older
connections leave the window.

A retransmitted SYN belongs to the same active open. A failed connection
attempt still counts toward O. An incoming TCP handshake alone cannot
establish whether A handled an HTTP request. The lab uses a fresh connection
for each call, so the counts approximate the workload. Reusing connections
would change that relationship. The detector only observes traffic.

## Follow an event through the code

1. [count_sockops.c](../bin/count_sockops.c) identifies the event, samples
   the monotonic clock and looks up the single shared detector state for A.
2. In `observe_connection`, a CPU takes the spinlock and obtains the next
   sequence number. While locked, [update_window](../bin/detector.h) advances
   the newest bucket number only if the event moves time forward.
3. If the event is already ten or more buckets behind, the program marks it
   expired **before touching the slot**. Otherwise it counts it in its own
   bucket. Each slot stores the full bucket number so several idle rotations
   cannot make old data appear current.
4. On an outgoing attempt the CPU sums only slots within nine buckets of the
   newest bucket. This takes at most ten checks. No timer or full reset is
   needed after a long idle period. The CPU records its decision before unlocking.
5. After unlocking, [publish](../bin/publish.h) writes the observation and
   its sequence number to the ring. A separate counter tracks failed
   publications. The [agent](../bin/agent.py) restores sequence order and
   checks the observed and lost counts before recording a checkpoint.

### Why keep both time and sequence?

For example, one CPU samples bucket 9 but another CPU processes bucket 10 first.
The callback from 9 still belongs in 9. The window stays at 10 and the next
decision includes both events. When the latest bucket reaches 19, bucket 9 has
expired. An even later callback from 9 must never reset slot 9, which now belongs
to bucket 19. A decision already made cannot include an event that was still
waiting for the lock. The program does not revise earlier decisions.

The [BPF spinlock rules](https://docs.ebpf.io/linux/helper-function/bpf_spin_lock/)
require helper calls such as timestamps, map lookups and publication to occur
outside the lock. The critical section contains inlined arithmetic and memory
accesses. There is one lock for the whole window so the scan cannot mix parts
of two different updates.

## Read an observation

In the [agent log](agent.md#interpreting-the-audit), select rows with
`kind` equal to `observation`. The counters in these rows are the values
used to make the decision while holding the lock.

| Field | Meaning |
|---|---|
| `sequence` | Order of updates within one attachment, starting at zero |
| `elapsed_ns` | Time since the agent's monotonic clock origin |
| `latest` | Newest absolute bucket number seen by the detector |
| `direction` | Incoming establishment (`I`) or outgoing attempt (`O`) |
| `expired` | One if the event arrived too late to count |
| `incoming`, `outgoing` | Window totals for a nonexpired outgoing attempt |
| `alert` | One if the attempt exceeded the allowance |

An incoming or expired observation carries zero totals and no alert. Its
zeros do not imply an empty detector window. An alert identifies the A
instance and connection imbalance. It cannot establish intent or identify
which individual request was redundant.

## Group alerts into incidents

The [userspace reporting module](../bin/incidents.py) accepts one node's
observations in sequence order. Each run and attachment starts a new stream.
The first alert opens an incident. Each later alert opens another only if
at least two seconds have elapsed since the previous alert. The quiet
interval is configurable independently of the detector window.

For example, alerts at 10.0, 11.5 and 13.5 seconds produce reports at 10.0
and 13.5. A normal decision at 11.6 has no effect. The first detected
interval runs from 10.0 to 11.5. Silence adds no time to that interval.
The end of the underlying abnormal behavior is unknown to the detector.

The [agent](../bin/agent.py) passes observations to the reporting module
in sequence order. A late observation cannot rewind the last alert time.
A missing final record may leave no sequence gap, so the reader checks the
kernel loss counter as well.

The worker sends one POST to the orchestrator per queued opening. It logs
unconfirmed deliveries and full-queue failures locally. The receiver log
establishes receipt. There are no retries or closing messages.
