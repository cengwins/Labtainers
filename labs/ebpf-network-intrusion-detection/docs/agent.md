# Continuous monitoring on A

The A images install a root-owned copy of the agent and enable
[connection-agent.service](../bin/connection-agent.service). The service
starts after service A. Each node monitors only its own service cgroup.
There is no measurement deadline.

On either A node, check that the unit has started and observations are
arriving. The first log contains JSON lines. The second contains errors.

```sh
systemctl status connection-agent.service
sudo tail -n 5 /var/log/connection-agent.jsonl
sudo tail -n 5 /var/log/connection-agent.log
```

### How the parts fit together

1. [agent.py](../bin/agent.py) uses the [loader](../bin/agent_loader.py)
   to verify the service cgroup and compile [count_sockops.c](../bin/count_sockops.c).
   A local lock excludes a second agent. The loader also checks for existing
   SOCK_OPS programs on the service. Each instance has one [detector window](detector.md),
   a 64 KiB ring and two counters for observations and failed publications.
2. The [native reader](../bin/ring_reader.c) owns the unpinned link.
   The [kernel producer](../bin/publish.h) publishes after releasing
   the detector lock. The reader waits for notifications and checks for
   loss, a changed cgroup or a missing parent even during idle periods.
3. The Python agent consumes the pipe in sequence order, buffering records
   if CPUs publish out of order. It writes each observation before passing
   it to the [incident rule](detector.md#group-alerts-into-incidents).
   The reporting worker sends the first alert in each group to
   `orchestrator:9000/report` on the management network.
4. An idle poll returns counters and a monotonic timestamp. The agent writes
   a checkpoint during a coordinated run only when all published records
   are accounted for in sequence order and the loss count is zero. This
   gives the [grader](assessment.md) a way to verify a live attachment
   during the quiet finish. Monitoring continues through assessment.
5. On a clean stop the reader closes its link, drains the ring and sends
   final counters. The agent checks its received count against those totals.
   A restart begins with empty buckets and sequence zero. A restart during
   a scored exercise invalidates coverage.

### Interpreting the audit

Use the run, node and attachment ID together. The attached row records
the clock origin and detector settings. Add `start_ns` to an observation's
`elapsed_ns` to recover its monotonic event time. The `at_ns` field
records when the agent wrote that row. The first and last alert times
describe the observed interval. A group can extend across normal decisions.

Default run IDs begin with `unscored-`. During [a timed exercise](exercise.md),
service A publishes an opaque run ID and its start and end times in
`/run/connection-exercise`. The agent adds the ID to decisions after
the kernel makes them. Early warmup events can precede this marker.
Use the attachment ID and uninterrupted sequence numbers across the
entire audit, including those early events. Each change of run ID starts
a new reporting group. The link and detector window remain live.

An explicit diagnostic `LAB_RUN` in `/run/connection-agent.env` overrides
automatic tagging. Leave that override unset for a student exercise.
Require independent application evidence and matching management
receipts before awarding credit.
