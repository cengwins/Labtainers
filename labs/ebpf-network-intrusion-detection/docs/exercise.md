# One timed connection exercise

After rebuilding and starting the lab, confirm that both A instances have
[active agents](agent.md). In the client terminal run

```sh
sudo lab-exercise
```

The client pauses the background workload if active and restores it when
the command finishes, including after a keyboard interrupt. A lock keeps
two exercises from overlapping. If an exercise is interrupted, discard its
incomplete run directory. Keep both agents running throughout the exercise.

Once the client says it has finished, return to the **Labtainers host**
and run `checkwork`. It assesses the latest attempt. Starting a new exercise
replaces the previous selection immediately, including when you interrupt
the new attempt. See the [five objectives and troubleshooting](assessment.md).

## What to compare

Does a rise in outgoing connection attempts follow a similar rise in incoming
work? Measure both on each A node. Use only TCP events to decide which
node to investigate. Then check the application and nginx evidence, and
match the first alert in each group with the orchestrator's records.

| Phase | Seconds | Work |
|---|---:|---|
| Warmup | 5 | Register this run and fill the initial window |
| Normal | 15 or 20 | One B read per request at the baseline rate |
| Elevated | 15 or 20 | More client requests, still one B read per request |
| Settle | 5 | Baseline traffic before the comparison |
| Comparison | Same as elevated | Baseline traffic, one instance repeats a read for some or all of its requests |
| Drain | 5 | Baseline traffic while old observations expire |
| Recovery | 15 or 20 | Confirm a return to ordinary behavior |
| Finish | 5 | No new requests, allow time for outstanding reports |

The schedule takes 80–100 seconds. The command also needs a little time to
stop and start the background client. Only normal, elevated, comparison and
recovery are scored. A skipped slot stays skipped. The single client never
tries to catch up with a burst of overdue requests.

## How the workload varies

[Labtainers](../config/parameter.config) writes one instance number into
`/etc/connection-case` on the client, both A instances and the orchestrator.
The low six bits select 64 [profiles](../bin/exercise.py).

| Bit | Clear | Set |
|---|---|---|
| 0 | A-blue | A-green |
| 1 | 4 requests/s | 5 requests/s |
| 2 | 1.5× | 2× |
| 3 | 15 s normal | 20 s normal |
| 4 | 15 s each for elevated and comparison | 20 s each |
| 5 | 15 s recovery | 20 s recovery |

The multiplier ties two phases together. In elevated traffic it increases
client demand. In the comparison it changes how often the selected A instance
checks the same read-only value a second time. At 1.5×, the first four
of each eight work IDs are eligible. At 2×, all are eligible. Only the
selected A instance performs the additional check. Each request still has
one planned read. There is at most one extra read, always to the same B
service. Traffic continues on both instances.

One nginx worker alternates the two A instances. This gives the selected
instance approximately equal downstream volume in the two phases. Rounding,
routing, timing and skipped requests can change achieved counts. Use the
measurements. The kernel window remains ten 100 ms buckets with k = 1
and tolerance 1 for every profile.

## Follow the evidence

* **Client.** Under `/var/log/connection-exercise/<run>/`, use
  `plan.json` for half-open monotonic time intervals, `client.jsonl` for
  requests and outcomes, and `completed.json` to confirm completion.
* **A nodes.** Use `/var/log/service_a_work.jsonl` for the planned read and
  distinct attempt IDs. In `/var/log/connection-agent.jsonl`, use the
  attachment ID, sequence and kernel event time. The agent adds the run ID
  after each decision. No profile, phase or HTTP data enters the eBPF rule.
* **Load balancer.** Match `/var/log/nginx/work.jsonl` by run, work ID
  and attempt ID. Two successful reads of the same planned position establish
  an actual repeat. See the [independent checker](../instr_config/check_work.py).
* **Orchestrator.** In `/var/log/orchestrator_reports.log`, match the
  management source address, node, run, attachment and opening sequence.
  You can also inspect the recorded reports from the orchestrator terminal
  with `wget -qO- http://127.0.0.1:9000/reports`. Select the current run ID
  because this view includes earlier runs. The grader reads the log directly.
  One sustained deviation can produce several groups when the alerts
  are at least two seconds apart.

## What the exercise establishes

A positive result identifies the instance exhibiting excess connections.
The evidence cannot establish intent or distinguish a dependency compromise
from an application regression. Legitimate work and redundant reads share
the same connection path. The detector cannot tell which individual
connection to block. The orchestrator records the incident for investigation.
The exercise schedule ends the extra reads. Recovery demonstrates that the
detector becomes quiet again after the workload returns to normal.

The exercise assumes a trusted kernel, monitoring agent, reporting path and
evaluation logs. The application and agent run in different cgroups on each
A node, so the detector can observe just the application. They share the
node's network namespace and both run as root inside the container.
Matching a report's source address and audit fields verifies consistency
within this experiment. It does not authenticate the sending process or
demonstrate resistance to tampering by a compromised workload.
