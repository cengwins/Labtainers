# Instructor guide and reference solution

**eBPF network intrusion detection · CENG519 Network Security**

Use the [quick start](../README.md#quick-start) to build the lab, run one
experiment and grade its archive.

Give learners the [student guide](student.md). This guide explains how to
interpret their evidence. They run the supplied detector and investigate
its behavior. Their written reasoning is for discussion. The automatic
grade covers five observable lab outcomes.

## Prepare a fresh run

Use an x86-64 Linux Labtainers installation configured for this course
fork. The containers use the host kernel, or the Linux VM kernel under
Docker Desktop. The A images include an amd64 bpftool binary and compile
against x86-64 headers. Building needs the course base image, package
archives and the pinned bpftool release. The Dockerfile checks its digest.

The loader looks for cgroup v2 at `/sys/fs/cgroup` or, on hybrid systems,
`/sys/fs/cgroup/unified`. Docker can report v1 on a hybrid host. Inside
each A container, systemd must put `service-a.service` in its own v2
cgroup. The loader checks the exact service path and PID before attaching.
The kernel must support cgroup SOCK_OPS links, BPF map spinlocks and ring
buffers, and the lab containers must be able to load and attach the program.

1. In the configured Labtainers host shell, check that the checkout contains
   this lab and that `LABTAINER_DIR` points to the same installation.
   Record the commit, architecture, kernel and cgroup filesystem.
2. Build in a clean lab environment. Rebuilding can replace a running
   instance of this lab. Save any existing results first.

```sh
cd "$LABTAINER_DIR"
git rev-parse HEAD
uname -m
uname -r
mount -t cgroup2
cd scripts/labtainer-student
rebuild ebpf-network-intrusion-detection
```

3. Confirm that the client, two A nodes and orchestrator terminals open.
   In each A terminal check `systemctl is-active service-a connection-agent`
   and `sudo tail -n 3 /var/log/connection-agent.jsonl`. Wait for events
   from the ordinary background workload. Confirm both hosts have the
   current assignment before timing the exercise.
4. In the client terminal run `sudo lab-exercise` once. Save its run ID.
   Leave the agents running through assessment. The student guide includes
   optional queries for examining the evidence.
5. On the host, in `scripts/labtainer-student`, run
   `checkwork ebpf-network-intrusion-detection`. Preserve the output.
   Run `stoplab ebpf-network-intrusion-detection` to collect the submission
   when finished. In the instructor installation place the resulting
   `.lab` file in the configured transfer directory for this lab, then run
   `gradelab ebpf-network-intrusion-detection` from
   `scripts/labtainer-instructor`. Keep the grade table with the run ID.

Use the ordinary rebuild command for a clean reproduction. The supplied
[measurements](evaluation/README.md) used local base images and Docker
Desktop on an ARM Mac with amd64 emulation. Native Linux reproduction
is a separate check.

## Architecture and assumptions

| Network | Participants | Purpose |
|---|---|---|
| External `203.0.113.0/24` | client, lb | Public work requests |
| Service `10.10.1.0/24` | lb, a-blue, a-green, b1, b2 | nginx routes work to A and reads to B |
| Management `10.10.2.0/24` | a-blue, a-green, orchestrator | Incident delivery |

The [topology](../config/start.config) removes the default gateway.
[nginx](../lb/_system/etc/nginx/conf.d/lab.conf) alternates requests
between replicas using one worker. A normally makes one read through nginx
for each incoming work request. The two B nodes each see a share of the
reads. The sender's cgroup provides the observation point for all calls
from each A instance.

A release containing a faulty or compromised dependency could repeat
downstream work. The lab models this symptom with a bounded second read
of the same immutable value, while clients continue to receive service.
There is no malicious library. A regression could produce identical
connection evidence. Assume trusted measurement logs, host kernel,
agent and reporting path. The separate cgroups scope observation.
The agent and the application share a network namespace and run as root
on the same node. The receipt check cannot authenticate a process against
a compromised host.

## Reference solution

**1. Establish the baseline.** On each node the [detector](detector.md)
counts passive TCP establishments from nginx and active connection attempts
toward nginx. A new connection per call makes the counts useful here.
Compare incoming and outgoing phase totals on the same instance.
Elevated legitimate demand should raise both totals together.

**2. Identify the affected instance.** During comparison, look for the
node whose outgoing attempts grow relative to incoming work. For a
reference check, the low bit of the assignment in `/etc/connection-case`
selects blue when clear and green when set. The other five bits determine
rates and durations. See the [64 profiles](exercise.md#how-the-workload-varies).
The selected node repeats one planned read on a subset of requests at
1.5× and on every request at 2×. The detector never reads the assignment.

**3. Explain a decision.** Each outgoing attempt updates a ten-bucket
window before testing `O > I + 1`. Every bucket spans 100 ms. The allowance
absorbs a small imbalance when an incoming connection ages out before
its downstream attempt. An isolated extra call can go undetected. Several
overlapping windows can retain one excess call. The event that triggers
the predicate may itself belong to ordinary work.

**4. Check delivery and recovery.** An agent reports the first alert and
starts another group after a gap of at least two seconds between alerts.
Match the run, node, attachment, sequence, elapsed time, counts and source
address with the receiver. Intermittent alerts can split one episode into
several reports. The exercise schedule ends the extra reads. Old events
can still trigger an alert during drain. Recovery checks for quiet after
expiry. No process rolls back a deployment or blocks a connection.

### Worked example from the third installed run

| Phase | Blue I / O | Green I / O | Blue / green alerts |
|---|---:|---:|---:|
| Normal | 38 / 38 | 37 / 37 | 0 / 0 |
| Elevated | 75 / 75 | 75 / 75 | 0 / 0 |
| Comparison | 38 / 38 | 37 / 74 | 0 / 71 |
| Recovery | 50 / 50 | 50 / 50 | 0 / 0 |

Green produced nearly the same outgoing volume in the two middle phases
despite receiving about half as much work during comparison. The first
alert on attachment 45, sequence 333, had I = 3 and O = 5. The orchestrator
received that opening. One further alert occurred in drain. All 475 client
requests succeeded, including 37 through green during comparison. HTTP
success establishes service completion only. It cannot certify latency,
identify a malicious dependency or classify individual connections.

## Assessment and troubleshooting

The [assessment reference](assessment.md) maps the five goals to files and
checks. The instructor reconstructs the schedule from the assigned seed.
The evaluator joins work IDs and attempt IDs to nginx routes, verifies
continuous observation and window counts, then compares detections and
receipts with the verified episode. An eligible opening suffices for
delivery. The [offline replay](evaluation/README.md) also checks each
scored outgoing decision against the reference predicate.

| Symptom | What to check |
|---|---|
| Agent starts repeatedly | In the affected A terminal, read `sudo tail /var/log/connection-agent.log` and run `mount -t cgroup2` and `systemctl show service-a -p MainPID -p ControlGroup`. The `0::` entry in `/proc/<MainPID>/cgroup` must match `ControlGroup`. Check kernel support if loading or attachment failed. |
| No ordinary client activity | Check `systemctl is-active benign-traffic` on client **outside** the exercise. Inspect `/var/log/benign_traffic.err` and the CSV statuses. |
| Invalid profile | Confirm that `/etc/connection-case` is numeric and agrees on the client and both A nodes. Wait for Labtainers parameterization. |
| Incomplete evidence | Confirm a finished client run, zero losses, continuous sequence numbers and one attachment through the final checkpoint per node. A new complete run replaces an interrupted attempt. |
| Only delivery fails | Compare the opening with `/var/log/orchestrator_reports.log` and check `systemctl is-active orchestrator` on the receiver. A previous run's receipt earns no credit. |
| Both nodes alert | Compare actual I/O counts, retries, traffic outside the exercise and the detector settings. Preserve the logs before repeating the run. |

A verified deviation with no qualifying alert is a detection miss.
Missing observations make the measurement incomplete. Keep those cases
separate. Connection pooling, variable fan-out and retries would require
revisiting the normal workload model before applying the same rule.
