# eBPF network intrusion detection

Which instance of a replicated service makes more downstream connections
than its workload explains?

## Quick start

Start in `scripts/labtainer-student` on a [configured Labtainers host](docs/instructor.md#prepare-a-fresh-run)
with this lab installed. **Host** means the original Labtainers terminal.
If the four lab terminals are already open, start at step 2.

### 1. Start the lab — host

```sh
rebuild ebpf-network-intrusion-detection
```

Enter your email address when prompted. Wait for four terminals to open.

### 2. Verify services — both `a-blue` and `a-green`

```sh
systemctl is-active service-a connection-agent
```

Expect two `active` lines in each terminal.

Optional for a [live demonstration](docs/student.md#watch-the-detector-live):
start `sudo lab-watch` on both A nodes now. After the first `ALERT`, run
`sudo lab-report` on the orchestrator to see the latest incident receipt.

### 3. Run the experiment — `client`

```sh
sudo lab-exercise
```

Wait 80–100 seconds for `Finished`.

### 4. Check results — host

```sh
checkwork ebpf-network-intrusion-detection
```

Expect a `Y` for each of the five objectives.

### 5. Stop the lab — host

```sh
stoplab ebpf-network-intrusion-detection
```

Labtainers saves the submission as a `.lab` archive.

### 6. Evaluate the submission — instructor only

If grading on another machine, copy the `.lab` archive to
`~/labtainer_xfer/ebpf-network-intrusion-detection/` on that machine first.

```sh
cd "$LABTAINER_DIR/scripts/labtainer-instructor"
./bin/gradelab ebpf-network-intrusion-detection
```

Expect five `Y` marks in the grade table.

## Guides

| Guide | What you can do |
|---|---|
| [Student guide](docs/student.md) | Run the lab, compare both instances and follow one report. |
| [Instructor guide](docs/instructor.md) | Build, teach, troubleshoot and grade the exercise. Includes the solution. |
| [Offline evaluation](docs/evaluation/README.md) | Reproduce the results from three recorded exercises with Python. |

The agents need cgroup v2 and a Linux kernel that supports the BPF features
listed in the instructor guide. The lab runs without an external traffic
target. Its response is to identify and report the instance for investigation.

## Implementation notes

* [Workload and individualization](docs/exercise.md)
* [Socket events, rolling counts and the alert rule](docs/detector.md)
* [Agent lifetime and reporting](docs/agent.md)
* [Assessment and evidence collection](docs/assessment.md)

## Acknowledgements

Deniz Koluaçık developed this lab for CENG519 Network Security at METU
using the course Labtainers fork and its container templates. The design
uses Linux eBPF, libbpf, bpftool, Clang, systemd, nginx and Python.
Anthropic Claude Code assisted with the topology, initial container and
service code, troubleshooting and early tests. OpenAI Codex assisted
with design review, the detector and agent, workload and assessment code,
experiments, analysis, tests and documentation. The author selected the
scenario, reviewed the design decisions and is responsible for the work.
