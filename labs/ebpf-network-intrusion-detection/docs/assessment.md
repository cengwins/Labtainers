# Assessing a connection exercise

## Student workflow

Start the lab using the [quick start](../README.md#quick-start).

1. Check that the [continuous monitor](agent.md) is active on both A nodes.
2. In the client terminal, run `sudo lab-exercise` once. Wait for the
   completion message. Use the same terminal for any later attempts.
3. In the Labtainers **host** terminal, run `checkwork`. Leave the A
   services and their agents running. The check uses the latest attempt.
4. On the host, run `stoplab ebpf-network-intrusion-detection` to save
   the submission. If you want to [review the evidence](student.md#optional-analysis),
   do so before stopping.

| Objective | Evidence required |
|---|---|
| `deviation` | On the assigned A instance, two or more distinct work IDs each have repeated successful reads of one planned position. No other node repeats a read. |
| `localized` | Only that instance alerts during comparison, at or after the first verified repeat. Both nodes stay quiet in normal operation and recovery. |
| `coexistence` | Both nodes complete work during comparison. At least one successful request on the affected node includes a verified repeat. |
| `delivered` | The orchestrator records an eligible opening with the right management address, node, run, attachment, sequence, timestamp and window counts. |
| `elevated` | The measured work rate rises above baseline without repeated reads or alerts on either node. |

If evidence is incomplete, no objectives receive credit. First check
`systemctl status connection-agent` on both A nodes and confirm that the
client finished. If an observer restarted during the run, fix the cause
and complete another exercise. If only delivery fails, compare the affected
agent's opening sequence with the management receiver log. Avoid restarting
a working detector to investigate a delivery failure.

## How grading works

The [client hook](../client/_bin/prestop) runs before the framework collects
the ZIP. It clears the previous snapshot, then exports one completed run
from the directory selected by the client's `latest` file. An interrupted
attempt cannot reuse a previous result. The [results configuration](../instr_config/results.config)
also asks Labtainers to collect six fixed logs from A, nginx and the
orchestrator. See the [exercise guide](exercise.md) for log paths.

The instructor framework extracts all the containers' archives before it
calls [pregrade.sh](../instr_config/pregrade.sh) for each one. The
orchestrator invocation runs the [evaluator](../instr_config/assess.py)
once. It validates the schedule against the instructor's seed-derived
profile. The [work checker](../instr_config/check_work.py) matches client
records, A's plans and attempts, and nginx's routes and responses.
Only the evaluator sees all these sources together.

For each agent the evaluator requires one attachment covering the start
of warmup through a checkpoint in the final five seconds. The checkpoint
must be at least one second into that quiet period. The cumulative event
count must agree with the consecutive sequence numbers, with zero losses.
The evaluator then isolates this run by monotonic time and checks its
incoming and outgoing totals against the application records. The
very first warmup events can precede publication of the run ID. All
scored events must carry the correct ID. A separate calculation verifies
the ten-bucket counts after warmup and the two-second grouping rule.

The grader writes fresh pass indicators to `.local/result/outcomes` in the
extracted orchestrator directory. [Five goals](../instr_config/goals.config)
turn these into the displayed results. A separate student feedback rule
identifies an incomplete attempt. The grader leaves its diagnostic in
`.local/result/incomplete` when evidence cannot be validated.

Monitoring is alert-only. A successful coexistence check demonstrates
successful work during the interval. It does not imply that individual
connections can be classified as legitimate or redundant.
