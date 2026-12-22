# Which service instance changed?

**Student laboratory guide · CENG519 Network Security**

## Quick start

Use the original Labtainers terminal in `scripts/labtainer-student` for
**host** commands. Skip step 1 if the four lab terminals are already open.

| Step | Terminal | Command | Expected result |
|---|---|---|---|
| 1. Start | Host | `rebuild ebpf-network-intrusion-detection` | Enter your email if prompted. Four terminals open. |
| 2. Verify | Both `a-blue` and `a-green` | `systemctl is-active service-a connection-agent` | Two `active` lines on each node. |
| 3. Run | `client` | `sudo lab-exercise` | `Finished` after 80–100 seconds. |
| 4. Check | Host | `checkwork ebpf-network-intrusion-detection` | Five `Y` marks. |
| 5. Stop | Host | `stoplab ebpf-network-intrusion-detection` | A `.lab` submission archive. |

To [watch decisions live](#watch-the-detector-live), start `sudo lab-watch`
on both A nodes before step 3. For [optional analysis](#optional-analysis),
save the run ID from the client and keep the terminals open after step 4.
For instructor grading, see the [full quick start](../README.md#quick-start).

## Troubleshooting

* **Unsure which terminal is which?** Run `hostname`. The client, both A
  nodes and the orchestrator have terminals. nginx and both B nodes run
  in the background.
* **Agent restarting?** Check `sudo tail -n 20 /var/log/connection-agent.log`
  on the affected A node. Wait for both agents to stay active before step 3.
* **Incomplete evidence?** Check both agent logs and repeat steps 3 and 4.
  Starting another exercise replaces the previous attempt for grading.
  For a delivery failure, compare the run and sequence with the receiver log.

## Watch the detector live

Before starting `sudo lab-exercise` on the client, run this on both
`a-blue` and `a-green` and keep their terminals side by side.

```sh
sudo lab-watch
```

The viewer skips old records and ordinary background traffic. It prints
the run ID and one line per outgoing decision. For example, in the first
[recorded experiment](evaluation/README.md) Green crossed the limit here.

```text
a-green  #390  I=3  O=4 OK
a-green  #391  I=3  O=5 ALERT
```

The numbers are counts in the current window. With three incoming
connections, the detector allows four outgoing attempts. The fifth
triggers an alert. The viewer reads the recorded decision from the agent.
Your run may flag either instance.

After the first alert, run this on the `orchestrator`.

```sh
sudo lab-report
```

Check that `report.run` matches the client before comparing `node`,
`sequence`, `incoming` and `outgoing` with the opening alert. The command
shows the most recent receipt across all runs. If it is missing or from
an earlier run, allow time for delivery and try again. Several alerts
can belong to one incident.

Press Ctrl+C in the two viewer terminals to stop watching. The agents
continue running. Let the client finish before starting `checkwork`.

## Optional analysis

Allow about ten minutes. Complete this section before stopping the lab.

You are reviewing a deployment with two instances of service A. Both still
answer requests. Downstream connection volume has risen. Can ordinary growth
in client demand explain the increase on each instance?

By the end you should be able to interpret two kinds of TCP events, compare
demand with downstream work, identify the instance worth investigating and
trace a kernel alert to a report.

### Find the observation points

The client asks A for work. A normally reads one value from B. The same
nginx load balancer handles both legs. Only the two A instances have agents.

```text
External       client ──► nginx
Service                   nginx ──► a-blue or a-green
                          nginx ◄── A opens a downstream connection
                          nginx ──► b1 or b2
Management     agent on each A ──► orchestrator
```

The exercise uses a new TCP connection for each call. Each agent observes
only the processes in its local service A control group. Its eBPF program
receives socket events from the Linux kernel. It sees neither HTTP paths
nor message contents.

| Symbol | What the agent counts | Why it matters |
|---|---|---|
| I | A TCP connection from nginx becomes established on A | Incoming demand |
| O | A attempts to open a TCP connection to nginx | Downstream work, including failed attempts |

One TCP handshake does not guarantee a completed HTTP request. Keep the
connection evidence and the client's success counts separate.

### Read the logs

**On both `a-blue` and `a-green`** look for fresh observations.

```sh
sudo tail -n 2 /var/log/connection-agent.jsonl
```

**On `client`** inspect a few ordinary requests.

```sh
sudo tail -n 5 /var/log/benign_traffic.csv
```

Each CSV row shows the start time, HTTP status, A and B instances and
duration in seconds. The exercise pauses the background client and
restores it afterwards. Record the request and skipped-slot counts from
the `Finished` line in step 3.

| Scored phase | Observation to make |
|---|---|
| Normal | Establish the usual relationship between I and O. |
| Elevated | Check how both counters change when client demand rises. |
| Comparison | Compare the two instances at ordinary client demand. |
| Recovery | Check whether the detector becomes quiet again. |

Warmup, settle and drain allow the rolling window to fill or old events
to expire. Finish gives the agents a quiet period to confirm coverage.

### Compare the nodes

**On each A instance** paste the following read-only query after the run
finishes. It prints a row per scored phase for the most recent local run.
Check the ID against the client before using the results.

```sh
sudo /usr/bin/python3 -IB - <<'PY'
import json
import sys
from pathlib import Path
sys.path.insert(0, "/usr/local/bin")
from exercise import Profile, SECOND

run, origin, end = Path("/run/connection-exercise").read_text().split()
profile = Profile.load()
print("Run", run)
rows = []
with open("/var/log/connection-agent.jsonl") as stream:
    for line in stream:
        if not line.endswith("\n"):
            continue
        event = json.loads(line)
        if event["kind"] == "attached":
            start = event["start_ns"]
        if event["kind"] == "observation" and event["run"] == run:
            rows.append((start + event["elapsed_ns"] - int(origin), event))
print("phase        I    O   alerts   first alert (sequence, I, O)")
for phase in ("normal", "elevated", "comparison", "recovery"):
    lo, hi = profile.bounds(phase)
    events = [e for t, e in rows if lo * SECOND <= t < hi * SECOND]
    incoming = sum(e["direction"] == "I" for e in events)
    outgoing = sum(e["direction"] == "O" for e in events)
    hits = [(e["sequence"], e["incoming"], e["outgoing"]) for e in events if e["alert"]]
    print(f"{phase:10} {incoming:4} {outgoing:4} {len(hits):6}", hits[:1])
PY
```

The two count columns cover an entire phase. The tuple on the right gives
the counts in a short rolling window at one decision. Never add up the
window counts across rows of the raw audit. Successive windows overlap.

Record the phase totals for **both** instances. Choose one decision to
investigate and note its sequence number. If either node shows no traffic,
check that the run ID matches and see [troubleshooting](#troubleshooting).

### Check the evidence

Replace `PASTE_RUN_ID` in each terminal with the ID from the client.

**On the orchestrator**, find the reports for this run.

```sh
RUN=PASTE_RUN_ID
sudo grep -F "$RUN" /var/log/orchestrator_reports.log
```

Compare the node, sequence and window counts with the first alert you
recorded. An agent groups nearby alerts before reporting. Do you see
the same number of reports and alerts?

**On the client**, check that requests still completed on both instances
during comparison.

```sh
RUN=PASTE_RUN_ID
sudo /usr/bin/python3 -IB - "$RUN" <<'PY'
from collections import Counter
import json
import sys
from pathlib import Path
run = sys.argv[1]
assert len(run) == 32 and all(c in "0123456789abcdef" for c in run)
with (Path("/var/log/connection-exercise") / run / "client.jsonl").open() as stream:
    work = [json.loads(row) for row in stream]
print(Counter((r["a"], r["status"]) for r in work if r["phase"] == "comparison"))
PY
```

### Explain your observations

1. Which instance would you investigate? Use the two phases with similar
   downstream traffic to defend your choice.
2. How can an ordinary request trigger an alert after earlier extra calls?
3. What did a successful HTTP response establish about service quality?
   What does it leave open?
4. Could you infer which dependency caused the change? What assumption
   would break if A reused a single connection for many downstream reads?

Keep your phase table, one matching alert and receipt, client outcomes
and the assessment output together. These form the evidence for your
conclusion. Finish with step 5 of the [quick start](#quick-start).
