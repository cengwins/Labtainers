# CENG 519 — Final Version Plan: `slow-scan` (Milestone 3)

**Due:** Tuesday, 22 December 2026, 23:59. Written on Thursday, 17 December 2026: **6 working days including today.**

Sources this plan is built from:
- The **Milestone 3 assignment** (Final Version): required state of the lab and what to submit.
- [term_project_definition.txt](term_project_definition.txt): the full course requirements. Section numbers like "Def §4.3" below refer to it.
- [CENG519_Low_and_Slow_Scan_Detection_Proposal.md](CENG519_Low_and_Slow_Scan_Detection_Proposal.md): our proposal. Its §6 (evaluation), §7 (objectives) and §8 (parameterization) are what we deliver here.
- [MILESTONE2_PLAN.md](MILESTONE2_PLAN.md): the first-version plan. This plan replaces it from now on.
- [LABTAINERS_GUIDE.md](LABTAINERS_GUIDE.md): how Labtainers works. §7 covers startup order and hooks, §8 parameterization, §9 assessment.
- [STEP3_VICTIM_SERVICES.md](STEP3_VICTIM_SERVICES.md) and [STEP4_5_MONITOR_DETECTOR.md](STEP4_5_MONITOR_DETECTOR.md): what was built so far.

---

## 1. Requirements and how we meet them

### 1.1 Milestone 3 assignment

| Requirement | How we meet it | Section |
|---|---|---|
| Builds and runs reproducibly from a clean environment with `rebuild slow-scan` | Every service, including benign traffic, starts by itself. We verify on a fresh clone in the VM and freeze that commit. | §4.A, §4.I |
| Attack **and** realistic benign traffic | Our own `scan.py`: fast, slow, jittered, random order, evasion variant. `benign_traffic.py` runs as a service on the client: web browsing, SSH logins, health checks, use of a multi-port application cluster, an outage. | §4.B, §4.C |
| Detection/defense mechanism with meaningful student-developed code | Our own `monitor.py` and `detector.py` (baseline and proposed modes, already written and tested), plus a new automatic-blocking `responder.py` | §3.1, §4.D |
| ≥ 3 objectives assessed automatically with Labtainers' assessment | 8 objectives. A `prestop` script on the victim summarises the logs; `results.config` and `goals.config` grade the summary. | §4.F |
| Planned parameterization implemented | Two test-service ports and the detector's port threshold differ per student. Grading uses the ports too. | §4.E |
| Experimental evaluation completed | Recorded runs at 4 scan speeds × 5 seeds with benign traffic, benign-only runs, evasion and defense runs. Baseline, proposed and a "long window only" ablation are replayed on identical input. We report TP/FP/TN/FN, precision, recall, F1, false-positive rate, detection delay, attack success under blocking, legitimate connections blocked, monitor accuracy and CPU/memory overhead, plus a parameter sweep. | §4.G |
| Submit: URL + branch + commit/tag, 3–5 page technical summary PDF, optional ZIP | Outline in §5, submission checklist in §6 | §5, §6 |
| "The instructor will build the lab from a clean environment and run the automated assessment" | README section for the instructor: build, produce a gradable session (by hand or with `tests/solve.sh`), `stoplab`, `gradelab` | §4.I |

### 1.2 What the Term Project Definition adds or settles

| Definition says | Effect on this plan |
|---|---|
| Def §8: "meaningful student-developed component", e.g. `attack.py`, `detector.py`, `traffic_generator.py`, `monitor.py`, `analyze.py` | **Settled:** "student" means us, the project team. Our scanner, monitor, detector, responder, traffic generator and analysis scripts are the student-developed code. No code-writing task for lab users is required (§3.1). |
| Def §4.3, §16: running an existing tool is not enough; part of the attack should be implemented by us and show understanding of the network behaviour | `scan.py` is **the** attack. nmap is only a comparison. Add an evasion variant. The summary explains the packet exchange (SYN → SYN-ACK / RST, timeouts) with a small capture. |
| Def §2, §13.6: workflow and demo go *benign → attack → observation → detection → **defense** → **verification*** | Add an automatic-blocking defense driven by the proposed detector, with its own grading objectives and metrics (§3.7, §4.D) |
| Def §6: example objectives "attack traffic generated", "target service reached", "detector identified", "legitimate traffic operational", "defense prevented the attack" | Objectives extended to cover all five (§4.F) |
| Def §5: example questions "how much attack traffic is blocked", "how many legitimate flows are misclassified", "behaviour when attack intensity changes"; metrics incl. CPU utilization, number of blocked connections | Added: attack success under blocking, legitimate connections blocked, monitor accuracy, overhead (§4.G) |
| Def §12 "strong project": multiple attack conditions, analysis of false positives / failure cases, automated tests, meaningful parameterization | 4 speeds + jitter + random order + evasion + nmap; ablation, evasion and "too slow" scans as failure cases; existing test suite extended; parameters used in grading |
| Def §13.5: experimental data incl. **PCAP files**, logs, datasets, results, evaluation scripts; no large generated files in git | Small sample pcaps and recordings in the repo; full data set only in the optional ZIP (§4.G) |
| Def §8, §19: acknowledge all external code, tools and examples; publish only what we may; credit the authors | Credits section in README (later in the guides) (§4.I) |
| Def §18: attacks only inside the lab | `scan.py` refuses targets outside the lab subnet unless explicitly overridden (§4.B) |
| Def §11: branch `project/<student-number>-<lab-name>`; final pull request titled `[LAB] <lab>: ...` | Keep both members' branches on the same commit (§2, §6). The pull request is Milestone 4 (§10). |
| Def §9, §13: student lab manual, instructor/solution guide, 6–10 page technical report, presentation, live demo | Milestone 4. For M3 we write the minimum the instructor needs. The 3–5 page summary is structured to grow into the report (§5, §10). |
| Def §14 (Milestone 5): peer reviewers will run our lab using only our documents | One dry run by someone following only the README and task list (§4.I, §10) |

---

## 2. Where we start

**Done (commit `e1cff667`, branch `project/2521185-slow-scan`):**
- Three-container topology on one LAN. Victim services on 22, 80, 8081 and 9090, all started automatically. The client image already has `curl` and `sshpass`; the victim image has scapy.
- Labtainers creates every container with `NET_ADMIN`, so iptables works in the victim (`labutils.py`, `docker create ... --cap-add NET_ADMIN`).
- `monitor.py` writes one line per connection attempt (OK / FAIL / TIMEOUT). It can also read a pcap.
- `detector.py` with baseline and proposed modes:
  - runs live as two services; follow mode survives log truncation and replacement
  - offline replay mode
  - setting the failure ratio to 0 turns off the failure-rate condition, which gives us the ablation for free
- Offline test suite (119 passing), synthetic traffic generator `tests/scenarios.py`, and `tests/runtime_check.sh` for a running lab.
- Empty placeholders: `parameter.config`, `results.config`, `goals.config`. `pregrade.sh` is still the unchanged template.

**Not done, carried over from Milestone 2:**
- `attacker/scan.py` and `client/benign_traffic.py` don't exist. The client's `fixlocal.sh` is still the template.
- **Nothing shows the lab has ever been built and run in the Linux VM.** Treat it as untested until §4.A passes.
- No demo evidence (screenshots, packet capture) was collected.

**Branches:** the work is on `project/2521185-slow-scan`. `project/2736403-slow-scan` (the proposal's branch) still only has the empty lab folder. Its commit is an ancestor of ours, so it can be fast-forwarded to our commit with no merge. Def §11 expects one branch per student number. Agree with the teammate to keep both branches on the same commit from now on, so either member's submission points at identical code (§6).

---

## 3. Design decisions for the final version

### 3.1 Student-developed code (settled by Def §8)
"Student" means the project developers. The student-developed code is:
- **Attack:** `scan.py`
- **Traffic:** `benign_traffic.py`
- **Detection:** `monitor.py`, `detector.py`
- **Defense:** `responder.py`
- **Grading:** `prestop`
- **Evaluation:** the scripts in `eval/`

External pieces are acknowledged (§4.I): Labtainers' web-server template, scapy, nmap, Zeek's scan-detection idea.

### 3.2 Benign traffic is always on
The client generates benign traffic from boot as a systemd service, not from a terminal. Every student run, every grading run and every evaluation run then contains benign traffic (Def §4.4).

### 3.3 Benign traffic must be able to reach the port threshold (service cluster)
**Problem:** as planned so far, the client only touches 22, 80, the two test ports and one retired port: at most 5 distinct ports. That never reaches the 10–14 threshold. A long-window detector **without** the failure-rate condition would then never raise a false alarm either. We could not show why the failure-rate condition is needed (proposal question 2, Def §5 "can the detector distinguish malicious from benign").

**Fix:**
- The victim also runs a small **application cluster**: about 16 lightweight listeners on a fixed port block (e.g. 7001–7016). One process serves all of them, reusing the test-service code.
- The client's normal application work uses these services one at a time, in rotating order, about every 30–40 s:
  - over 10 minutes it touches more distinct ports than the highest threshold (14), with ~0 % failures
  - never more than ~2 per minute
- **Expected outcome:**

  | Detector | Client alarm? | Why |
  |---|---|---|
  | Baseline (60 s) | no | ~2 ports per minute |
  | Long window only (ablation) | **yes**, a false alarm | reaches the threshold within 10 min |
  | Proposed | no | almost no failures |

  This is the trade-off the lab teaches.
- Before implementing, check the numbers with `scenarios.py`. In particular, the client's failure ratio during an outage (§3.5) must stay well below 70 %.

### 3.4 Resetting the detectors between experiments
**Problem:** students run a fast scan and then a slow scan. After the fast-scan alert, the proposed detector is silent for the same source for one window (10 min), and its window still holds fast-scan probes. A slow scan started soon afterwards may get no alert of its own, or an early one caused by the fast scan.

**Fix:**
- Ship a small helper on the victim, `slowscan-reset`, that:
  - restarts both detectors (they resume at the end of `conn.log`, so old events are dropped)
  - removes all blocks set by the responder (§3.7)
  - writes a `RESET` marker line to the logs, in the same timestamp format (ISO, no square brackets)
- The student instructions say to run it (with `sudo`) before each new experiment.
- Grading only looks at alerts that fall inside the right scan episode (§4.F), so leftover state can never earn credit.

### 3.5 Outage scenario
The proposal's "client retries one stopped service" is simulated on the client side. During an outage phase the client keeps retrying a retired service port where nothing listens, which gives many failures on one port. Actually stopping a victim service would make the student's own scan results change from run to run. Document this in the limitations.

### 3.6 Evaluation = real recordings + offline replay
- **Live:** real runs in the lab record the monitor's log once.
- **Offline:** all detector variants, the parameter sweep and a "what if we had blocked at alert time" defense simulation are replayed on the same recording.
- **Check:** the live detector and responder logs from those runs are compared with the replay, to show that replay gives the same alerts as live operation.
- `scenarios.py` supplies extra synthetic cases that are slow to record.

### 3.7 Defense: automatic blocking (new, from Def §2, §6, §13.6)
Detection alone meets "detection or defense". But the course workflow, demo and example objectives all end in **defense → verification**, and the grading weights detection/defense and evaluation highly.

**What the responder does:** a small responder on the victim turns proposed-detector alerts into a firewall block.
- It follows the proposed detector's log. On an alert, it blocks TCP from that source with an iptables DROP rule for a fixed time (e.g. 10 min).
- It writes BLOCK/UNBLOCK lines to its own log.
- It never blocks the victim itself or the Docker gateway. **The client is not exempt:** blocking a legitimate host is exactly the false-positive cost we want to measure.
- DROP, not REJECT. The attacker then can't tell open ports from closed ones after the block, so `scan.py` reports them as filtered.

**What the student sees:**
- Off by default, so the detection tasks come first. The student turns it on with a helper (`sudo slowscan-defense on|off`).
- The monitor captures packets before the firewall, so blocked probes still appear in `conn.log`, as TIMEOUT.
- **Verification:**
  - the attacker's later probes go unanswered
  - the client's traffic keeps working

**Drop rule:** if the responder isn't working end-to-end by the evening of Sat 19 Dec, cut the live defense. Keep only the offline "what-if" defense analysis (§4.G), which needs no extra lab code. Say so in the summary.

### 3.8 Priorities
If time runs short, finish in this order:
1. **Must have (M3 required):** VM verification, `scan.py`, benign traffic (with cluster), parameterization, ≥ 3 graded objectives, evaluation, fresh-clone gate, summary.
2. **Strong project (Def §12):** defense and its objectives, evasion scan, pcaps and monitor accuracy, sweeps, overhead.
3. **Nice to have:** `checkwork` feedback (`cw_` results), recording nmap output.

---

## 4. Workstreams

### A. Build and run verification in the VM (do first, Day 1)
1. VM with Labtainers. Clone the fork, check out our branch, set `LABTAINER_DIR` (as in MILESTONE2_PLAN §3).
2. `rebuild slow-scan -f`. Fix any build failures before anything else.
3. `bash labs/slow-scan/tests/runtime_check.sh`, then the `--slow` variant. All checks must pass.
4. **Check in the victim:**
   - the logs under `/var/log/slowscan/` and `/var/log/myhttplogfile.txt` are readable by user `ubuntu`, since `prestop` runs as that user (§4.F)
   - the containers' clock and time zone (needed in §4.G)
   - `sudo iptables -L` works (needed in §4.D)
5. Note everything that needed fixing in the commit messages; it feeds "Changes since Milestone 2" in the summary.

**Done when:** three terminals open, ports 22/80/8081/9090 are open, `conn.log` fills up, and fast and slow scans give the expected alerts with nmap.

### B. Attack: `attacker/scan.py`
As specified in MILESTONE2_PLAN §8:
- TCP connect scan over a port list or ranges.
- Delay between probes, optional jitter, optional random order with a seed, connect timeout.
- One timestamped line per probe, `START`/`END` lines, a summary of open ports.

Also:
- **Three results per port:** open, closed, or filtered (no answer). Filtered is what the student sees once the defense blocks them.
- **Evasion variant:** an option that mixes extra probes to a known-open port between the real ones, keeping the failure share under 70 %. It shows the proposed rule's documented weakness (Def §12, failure cases).
- **Safety (Def §18):** it refuses targets outside the lab subnet unless explicitly overridden. With no options it prints help.
- **Presets in the manual:**
  - fast over a wide range (the test-service ports are personal and must be found)
  - slow (10 s)
  - evasion
  - "too slow" (60 s), which shows the blind spot; optional for students because it takes long
- **Real tools for comparison:** `nmap -sT -T5` and `nmap -sT -T1`. They are a comparison only, never the main attack (Def §16).
- **Recorded output:** Labtainers already records the output of `python3 scan.py` as `scan.py.stdout`, which is extra evidence for the instructor. To record nmap the same way, add `/usr/bin/nmap` to `attacker/_bin/treataslocal` (optional).
- Python 3.8 compatible (the containers' version; `check_lab.py` checks syntax).
- **Tests:** scan local listeners on localhost, check open/closed/filtered results, delay and jitter bounds, that ordering is reproducible from the seed, the evasion mix ratio, and that a target outside the lab is refused.

### C. Benign traffic: `client/benign_traffic.py`, client service, victim service cluster
**Setup:**
- A unit file plus the client's `fixlocal.sh` enable and start the generator at boot. Same pattern as the victim, including the `did_param` unlock for `After=waitparam.service`.
- It waits ~30 s after boot so the victim's services are up. Connection failures at boot are not counted as an outage.
- It is seeded and logs every action, with its result, to a client log in ISO timestamp format. That log is our ground truth, and it shows whether legitimate traffic kept working (§4.D, §4.F).

**Activities**, each at randomised intervals:

| Activity | What it does | What the monitor sees |
|---|---|---|
| Web browsing | Requests a few pages on the victim (add 3–5 small pages to the victim's web root) | Many OK on port 80 |
| SSH logins | Logs in with `sshpass` (Labtainers' default password = user name), with host-key checking off; runs a short command, logs out | OK on 22 |
| Health check | Every minute, connects to the four main services | 4 distinct ports, all OK |
| Application cluster (§3.3) | One cluster service every ~30–40 s, rotating | Up to 16 distinct ports in 10 min, all OK |
| Outage (§3.5) | Now and then, for ~2 min, retries a retired service port | Many FAIL on 1 port |

**Victim side:** the cluster listener (reuse `testsvc.py` for several ports) plus its unit, added to the victim's `fixlocal.sh` list and the `runtime_check.sh` port checks.

**Evaluation mode:** fixed duration and seed; each activity can be switched on or off.

Traffic volume stays low enough that `conn.log` remains readable for students.

**Tests:**
- a dry-run mode that prints the planned schedule for a seed
- a short live run against local listeners
- update `scenarios.py` and regenerate the fixtures. `test_detector.py` fails if fixtures and `scenarios.py` disagree.

### D. Defense: `victim/_system/usr/bin/responder.py` (§3.7)
- **Service:** `slowscan-responder` runs as root (iptables needs it) and follows the proposed detector's log. It is not started by `fixlocal.sh`; the `slowscan-defense on|off` helper starts and stops it.
- **On an alert:**
  - insert a DROP rule for TCP from that source
  - write `BLOCK src=... reason=<alert line fields>` to `/var/log/slowscan/response.log`
  - remove the rule after the block time and write `UNBLOCK`
- Keeps its own list of the rules it added, so `off`, a restart and `slowscan-reset` remove exactly those.
- Allow-list: victim address and gateway only.
- A `--source-log` option lets the evaluation drive it from the baseline or ablation detector too.
- **Tests:** unit tests with the iptables command replaced by a stub (rule added once per source, expiry, allow-list, cleanup). Runtime check in the VM: after a scan alert, the attacker can't connect to port 80; the client still can.

### E. Parameterization (`config/parameter.config`)

| Value | Range | Substituted in |
|---|---|---|
| Test service port 1 | 8000–8499 | `victim:/etc/systemd/system/testsvc1.service`, client generator's service list, `victim:.local/bin/prestop` |
| Test service port 2 | 9000–9499 (disjoint, no collisions) | `victim:/etc/systemd/system/testsvc2.service`, client generator's service list, `victim:.local/bin/prestop` |
| Port threshold | 10–14 | both detector units, `victim:.local/bin/prestop` |

The cluster port block stays fixed.

1. Replace the fixed values in those files with placeholder symbols, including the comment and `Description=` lines that mention 8081/9090/12. Labtainers substitutes them on first start, before `fixlocal.sh`. Our units already wait for that (`After=waitparam.service`).
2. **Update the tests that hard-code these values:**
   - `check_lab.py`: expected ports per unit
   - `runtime_check.sh`: port and banner checks; read the real values from the running lab
   - `test_services.py`

   Static checks accept placeholders; tests substitute concrete values before running.
3. **Verify individualization:** `rebuild slow-scan -p` asks for the e-mail again. Use two different e-mails. Ports and threshold must differ, and the lab must still work and grade both times.
4. **Effect on the lab:** students no longer know the test-service ports in advance, so they have to scan to find them. Objective 1 (§4.F) checks that they did, so a fixed solution copied from someone else can't pass (Def §7).

### F. Automated assessment

**Mechanism.** We follow LABTAINERS_GUIDE §9.4:
- `victim/_bin/prestop` (Python) reads `conn.log`, the two detector logs, `response.log` and the web log. It prints one `yes`/`no` line per objective plus supporting numbers.
- `results.config` extracts those tokens from `victim:prestop.stdout`.
- `goals.config` checks them with `string_equal : answer=yes`, which avoids the unclear integer-operator direction.
- `results.config` also lists the raw logs by absolute path. Only then are they collected for the instructor.

**Limits we must respect:**
- `prestop` is run with **`timeout 20s`** as the container user `ubuntu`, at both `stoplab` and `checkwork` (`labutils.py` `PreStop`).
- It must finish well inside that even after a full 1–65535 scan (~65 k log lines). Test with such a log.
- It needs read access to the logs (checked in §4.A).

**Episodes.** `prestop` first cuts the attacker's attempts into scan episodes, split at an idle gap longer than the slowest scan we support (e.g. > 2 min), or at a `RESET` line. Each episode is classed as fast or slow from its median probe gap.

**Objectives** (the Def §6 examples in brackets):

| # | Objective | Evidence (computed by `prestop`) |
|---|---|---|
| 1 | Personal services discovered ["target service reached"] | The attacker got OK results on **both** of this student's test-service ports |
| 2 | Baseline detected a fast scan ["detector identified"] | A fast attacker episode with a baseline alert inside it |
| 3 | Slow scan performed ["attack traffic generated"] | An attacker episode with ≥ threshold distinct ports and a median gap ≥ 8 s |
| 4 | Baseline missed the slow scan | Baseline was alive during that episode (heartbeats inside it) **and** raised no alert on the attacker inside it |
| 5 | Proposed detector caught the slow scan | A proposed alert on the attacker inside a slow episode, within (threshold − 1) × median gap + a fixed margin of the first probe. This scales with the student's chosen speed and personal threshold. |
| 6 | Benign traffic not flagged | Client has successful requests in the web log **and** no alert in either detector names the client |
| 7 | Defense stopped the slow scan ["defense prevented the attack"] | A slow episode with a BLOCK of the attacker inside it, after which all the attacker's probes went unanswered (TIMEOUT) |
| 8 | Legitimate traffic kept working under defense ["legitimate traffic operational"] | While a block was active, the client still got OK results and was never blocked itself |

- Objectives 7–8 depend on §3.7. If the defense is cut, 6 objectives remain (≥ 3 required).
- Optional `cw_` versions of the results give students feedback through `checkwork`.

**Testing the grading:**
- `tests/solve.sh` (the reference solution, reused in the instructor guide) runs on the host and drives a full student session through `docker exec`:
  1. fast scan
  2. reset, then slow scan
  3. reset, turn the defense on, then slow scan
  4. wait, then `stoplab`
- `gradelab slow-scan` must then show all objectives passing. Check where `stoplab` leaves the result zip and where `gradelab` expects it, and write that into the README.
- **Negative runs:**
  - a session without a slow scan
  - a slow scan with no reset in between
  - a scan that never reaches the personal ports
  - defense never turned on

  The right objectives must fail.
- Save one grade report as the "sample assessment output" for the technical summary.
- Unit-test `prestop` on fixture logs: episodes, edges, `RESET` lines, BLOCK/UNBLOCK, a missing log file, a 65 k-line log.

### G. Experimental evaluation (`labs/slow-scan/eval/`, outside the container folders)

**Questions** (proposal §6, extended with Def §5):
1. Does the long window detect slow scans the baseline misses, and how does detection change with attack speed?
2. Can the detectors tell the scan apart from benign traffic, and what does the failure-rate condition contribute? Answered by the ablation together with the service cluster (§3.3).
3. How long after the first probe is a scan detected?
4. With blocking on, how much of the scan succeeds before the block, and how many legitimate connections are blocked?
5. How accurate is the monitor, and what does monitoring cost?

**Runs (real lab, scripted from the host by `eval/run_experiments.sh`).** Each run:
- stops the always-on benign service, the detectors and the responder, moves the logs aside, starts them again
- runs the benign generator in evaluation mode with the run's seed
- waits a warm-up period
- runs the scan
- waits a tail period
- copies the monitor log, detector and responder logs, scan output and benign log to `eval/data/<run>/`, plus a small labels file (attacker = positive, client = negative, scan start/end, the scan's open ports)

Take scan start/end **from `scan.py`'s own START/END lines**, never from the host clock: containers and host may differ in time zone. Also record the threshold the live detectors used: it is the parameterized value, not necessarily 12.

**Scan port set:** 30 ports in random order with jitter: the 4 main service ports plus 26 closed ones. "Open ports discovered" then means something, and the failure share is ~87 %.

| Set | Runs | Approx. time |
|---|---|---|
| Scans at 1 / 10 / 30 / 60 s × 5 seeds | 20 | ~4.5 h |
| Benign only, 20 min each × 5 seeds | 5 | ~1.7 h |
| Evasion scan at 10 s × 2 seeds | 2 | ~25 min |
| Defense on, scans at 1 / 10 / 30 s (1 seed each), validating the offline what-if | 3 | ~30 min |
| Real tools: `nmap -T5`, `nmap -T1` (port subset) | 2 | ~15 min |
| Packet capture for pcaps and monitor accuracy (fast scan + first minutes of a slow scan + benign), `tcpdump` on the victim | 1 | ~10 min |

Run the long sets unattended overnight (Sat 19 → Sun 20 Dec). If time runs short, cut seeds for the 60 s runs first and say so in the report.

**Offline analysis (`eval/metrics.py`, `eval/plots.py`):**
- Replay each recording into three detectors, all with threshold 12:
  - baseline
  - proposed
  - **ablation:** long window, failure-rate condition off
- **Decision unit:** one (run, source, detector) triple.
  - TP / FN: attacker alerted / not alerted during its scan
  - FP / TN: client alerted / not alerted (every run has a client, so ~30 negatives)
- **Detection metrics:**
  - TP, FP, TN, FN
  - precision, recall, F1, false-positive rate
  - detection delay (first probe → alert): mean, min, max
  - probes needed before detection
- **Defense what-if (no lab code needed):** for every detector variant, assume a block at its alert time. Compute:
  - **attack success rate:** share of the scan's open ports the attacker learned before the block
  - **attacker connections blocked**
  - **legitimate client connections that would have been blocked** after a false alert (for example, the ablation flagging the client)

  Validate this against the live defense runs.
- **Monitor accuracy:** compare each `scan.py` probe result (open/closed) with the monitor's OK/FAIL line for the same port. Report agreement and missed attempts. Also show that `monitor.py --pcap` on the captured pcap reproduces the live `conn.log`.
- **Sweeps:** threshold 8–16, window 60 s → 20 min, failure ratio 0 → 0.9. Shows where the proposed rule's operating point sits.
- **Overhead:** CPU and memory of the victim container with monitor, detectors and responder running, sampled with `docker stats` during an idle period and during a fast scan. Also `conn.log` growth per hour.
- **Live vs replay check:** live alerts and blocks from the runs vs replayed ones at the same threshold. Should match.
- **Synthetic extras** (`scenarios.py`): slow scan spread over more than 10 minutes, long benign-only periods, more evasion variants.
- `metrics.py` uses only the standard library. `plots.py` needs matplotlib, on the host or laptop only, never in the images.

**Outputs:**
- `eval/results/*.csv`, `eval/plots/*.png`
- `eval/README.md` explains how to reproduce everything with one command per step
- **Small samples in the repo** (Def §13.5): a few recordings and the pcaps (each well under 1 MB). The root `.gitignore` ignores `*.log`, so re-include them the way `tests/fixtures/*.log` is. Lab traffic only, so there is nothing personal in the captures (Def §19). The full data set goes only in the optional ZIP.

**Expected plots/tables for the summary:**
- detection rate vs probe gap, one line per detector
- detection delay vs probe gap
- confusion table and precision/recall/F1 per detector, including the ablation
- defense what-if table: attack success, attacker and client connections blocked, per detector
- sweep heat-map or curve
- monitor accuracy and overhead table

### H. Tests, static checks and repository hygiene
- **Extend `check_lab.py`** to cover the new files:
  - scan, benign generator and its unit
  - cluster listener and its unit
  - responder and its unit
  - `prestop`, the reset and defense helpers
  - the parameter/results/goals configs, parsed with Labtainers' own parsers where possible
- **New unit tests:** scan, benign generator, responder, `prestop`, metrics.
- **Extend `runtime_check.sh`:** parameterized ports, cluster ports, benign service active, defense on/off, `checkwork` output.
- **New scripts under `_system/usr/bin/`** (helpers, cluster listener, responder): set the git executable bit (`git update-index --chmod=+x`), since we commit from Windows, or call them through `python3` in units. `_bin/` files are made executable automatically.
- **LF line endings** for everything (the lab's `.gitattributes` covers files inside `labs/slow-scan/`).
- The whole offline suite must pass before each tagged commit.

### I. Minimum documentation for this milestone, and the final gate
Full student and instructor guides are Milestone 4 (§10). For Milestone 3 the instructor still has to build, run and grade the lab, so:
- **README:**
  - update topology, services (with the cluster), defense, parameters, objectives
  - an **instructor quick start**: build, run a gradable session (by hand or with `tests/solve.sh`), `stoplab`, `gradelab`, where the zip goes, what a passing report looks like
  - how to run the evaluation
  - **authors and acknowledgements** (Def §8, §19): both members; the Labtainers web-server template behind `MyHTTPServer.py` and the `iptables2` service pattern; scapy, nmap, tcpdump; Zeek's scan policy as the idea's origin
- **Short student task list:** a text or Markdown file under `docs/`. Point `read_first.txt` to it instead of the not-yet-existing PDF. It follows the course workflow (Def §2):
  1. look at the benign traffic in the logs
  2. find the services with a fast scan; see the baseline alert
  3. reset, slow scan; see the baseline miss it and the proposed detector catch it
  4. reset, turn the defense on, slow scan again; see the block and check that the client still works
  5. replay with the failure ratio off and see the client get flagged

  It states goals, not exact solution commands (Def §9.1). The precise commands live in `tests/solve.sh`.
- **Dry run:** someone who didn't build the lab (the teammate, for the part they didn't write) follows only the README and task list on a fresh build. Fix whatever they get stuck on (Def §10, Milestone 5).

**Final gate (mandatory):**
1. Fresh clone in a different directory or VM user, at the candidate commit, with no leftover lab images or containers.
2. `rebuild slow-scan -f`.
3. Run `tests/solve.sh`, then `gradelab`. All objectives pass.
4. Run `checkwork` once from the student side.
5. Tag that commit `m3-final` and push the branch **and** the tag (`git push origin m3-final`).

---

## 5. Technical summary (PDF, 3–5 pages)

It covers what the M3 assignment lists. It follows the section order Def §13.4 suggests for the final technical report (6–10 pages, Milestone 4), so it can grow into that report instead of being rewritten.

| Section | Content (M3 assignment item) | Space |
|---|---|---|
| 1. Introduction and security problem | Low-and-slow scans vs short windows; threat model in one table (from the proposal) | ~0.4 p |
| 2. Laboratory architecture | *Final architecture:* topology figure; container table (IP, base image, services, scripts); data flow: packets → monitor → log → detectors → responder → logs → `prestop` → grader. "Changes since Milestone 2" paragraph. | ~0.6 p |
| 3. Attack and benign traffic | *Attack and benign traffic:* scan options, presets, evasion; packet exchange with a short capture excerpt; benign activities, service cluster, outage | ~0.6 p |
| 4. Detection and defense | *Detection/defense design:* monitor (attempt outcome, retransmissions, timeouts); the two rules; alert format; responder; reset/defense helpers | ~0.6 p |
| 5. Automated assessment and parameterization | *Objectives with sample assessment output; parameterization:* the 8 objectives and their evidence; mechanism; **sample grade report**; the three values, ranges, where they are substituted, how grading uses them | ~0.6 p |
| 6. Experimental methodology and results | *Methodology and results (tables/plots):* runs, labels, metrics definitions; tables and plots from §4.G; ablation; defense; live-vs-replay check; discussion answering the five questions | ~1.5 p |
| 7. Limitations and deviations | *Known limitations:* see below | ~0.3 p |

**Limitations to list:**
- scans slower than ~50 s between probes are missed by design
- failure-rate evasion
- one attacker, no spoofing, TCP only
- simulated outage
- blocking a false positive cuts off a legitimate host
- student has sudo on the victim and can tamper with logs
- shared subnet with other labs

**Deviations from the proposal to list:**
- objective 1 of the proposal now uses the median gap
- the proposal's "within 3 minutes" delay bound now scales with speed and threshold
- more objectives
- the service cluster
- the defense
- the reset helper

---

## 6. Submission

1. **Online text**, the same for both members (unless the instructor says otherwise):
   ```
   Repository: https://github.com/meryemerdogan/Labtainers
   Branch:     project/2521185-slow-scan  (project/2736403-slow-scan points at the same commit)
   Commit:     <40-char hash of the tagged commit>   Tag: m3-final
   ```
   Before submitting, fast-forward the other branch to the tagged commit, after agreeing with the teammate: `git push origin <hash>:refs/heads/project/2736403-slow-scan`. Then check on GitHub that both branches show the same hash.
2. **Technical summary PDF** (§5).
3. **Optional ZIP:** `eval/results/`, `eval/plots/`, the evaluation scripts, small pcaps and a few example recordings (one per scan speed, one benign, one evasion, one defense). No images, tars or full data sets. Build it outside the repo; `*.zip` is git-ignored anyway.

---

## 7. Schedule and work split

| Day | Member 1 | Member 2 | End-of-day result |
|---|---|---|---|
| **Thu 17 Dec** | §4.A VM build and runtime check; start §4.B scan | §4.A in own VM; check §3.3 numbers with `scenarios.py`; start §4.F `prestop` on fixture logs | Lab confirmed working in a VM; scan in progress |
| **Fri 18 Dec** | Finish §4.B (incl. filtered result and evasion); §4.C benign generator + client service + victim service cluster | §4.D responder + defense helper; reset helper; §4.E parameterization + test updates | Attack, benign traffic and blocking run in the lab |
| **Sat 19 Dec** | §4.E verification with two e-mails; packet capture; `tests/solve.sh` | §4.F results/goals configs and grading loop (positive and negative runs); §4.G `run_experiments.sh` | All objectives graded automatically. **Decide on §3.7 drop rule. Evening: start overnight recordings** |
| **Sun 20 Dec** | §4.H tests and static checks; README, credits, student task list (§4.I) | §4.G `metrics.py`, `plots.py`: ablation, defense what-if, monitor accuracy, sweeps, overhead | Results tables and plots exist |
| **Mon 21 Dec** | Dry run of the docs (§4.I); final gate on a fresh clone; tag `m3-final` | Summary sections 5–7 | Frozen commit. **No code changes after the tag except blocking fixes** |
| **Tue 22 Dec** | Summary sections 1–4; ZIP; sync both branches | Assemble PDF; final read-through | **Submit before the evening**, not at 23:59 |

Shared: review each other's code before merging, push at least daily, and both run the final gate.

---

## 8. Risks and fallbacks

| Risk | Fallback |
|---|---|
| Lab fails to build or run in the VM (never tested there) | That's why §4.A comes first. The monitor's tcpdump fallback covers scapy problems |
| Defense not working end-to-end by Sat evening | Drop rule in §3.7: keep the offline what-if analysis; objectives 7–8 removed, 6 remain |
| Responder leaves stale iptables rules (e.g. after a crash) | It tracks its own rules; `slowscan-reset` and `off` flush them; restart cleans up at start |
| Client's failure ratio during an outage gets close to 70 % | Check with `scenarios.py` first (§3.3); shorten the outage or lower its retry rate |
| `prestop` too slow, or can't read the logs | Test on a 65 k-line log; check permissions on Day 1; fall back to computing the facts in `pregrade.sh` on the grader side |
| Recordings take longer than a night | Fewer seeds for the 60 s runs; lean on synthetic replay for the sweep; state the reduced sample size |
| Labtainers grading operators behave unexpectedly | `prestop` prints `yes`/`no`; only `string_equal` is used |
| Placeholders break the offline tests | Tests substitute values first (§4.E step 2) |
| Container and host clocks differ | Labels come from container-side timestamps only (§4.G) |
| Another lab on 172.20.0.0/24 is running | Stop it; mentioned in README and task list |
| Late fix after the tag | Re-run the final gate, re-tag, sync both branches, and submit the new hash |

---

## 9. Done checklist

**Before building:**
- [x] Term Project Definition read and folded into this plan
- [ ] Both members agree: submit `project/2521185-slow-scan`, keep `project/2736403-slow-scan` on the same commit

**Lab:**
- [ ] Lab builds and passes `runtime_check.sh` in the VM (normal and `--slow`); log permissions, clock and iptables checked
- [ ] `scan.py`: open/closed/filtered results, fast, slow, evasion and "too slow" presets, lab-only targets, tested
- [ ] Benign traffic runs from boot: web, SSH, health check, application cluster, outage
- [ ] Client's failure ratio stays well below 70 %
- [ ] Responder and defense helper: block, expiry, cleanup; client unaffected unless falsely flagged (or drop rule applied and noted)
- [ ] Three parameters substituted; two e-mails give different, working labs; tests updated
- [ ] `slowscan-reset` helper works

**Grading:**
- [ ] `prestop`, `results.config`, `goals.config`: 8 objectives (6 without defense)
- [ ] Positive and negative runs graded correctly
- [ ] `prestop` finishes within 20 s on a full-range scan
- [ ] Sample grade report saved

**Evaluation:**
- [ ] Recordings and pcaps done
- [ ] Detection metrics, ablation, defense what-if (validated live), monitor accuracy, sweep, overhead and live-vs-replay check computed
- [ ] CSVs, plots and small samples committed

**Tests and documentation:**
- [ ] Offline tests pass; `check_lab.py` covers the new files; LF endings and exec bits right
- [ ] README with instructor quick start and credits; student task list; `read_first.txt` updated; dry run done

**Release and submission:**
- [ ] Fresh-clone gate passed; commit tagged `m3-final`; branch and tag pushed; both branches on the same commit
- [ ] Technical summary PDF (3–5 pages) with sample grade report, tables and plots, limitations and deviations
- [ ] Optional ZIP with small data, pcaps and scripts
- [ ] Online text submitted

---

## 10. After 22 December

### Milestone 4: documentation and submission (Def §9, §13, §14)
- **Student lab manual** (`docs/`, PDF referenced by `read_first.txt`):
  - learning objectives, background, topology
  - tasks following benign → attack → observation → detection → defense → verification
  - expected observations
  - questions to answer, e.g. why a 60 s scan is missed, and what the ablation shows

  It must not reveal the solution. A student who doesn't know the implementation must be able to finish with it alone.
- **Instructor / solution guide:**
  - architecture, threat model, expected attack behaviour
  - reference solution (based on `tests/solve.sh`)
  - explanation of each graded objective
  - expected experimental results
  - known limitations
  - troubleshooting
- **Technical report**, 6–10 pages excluding appendices, in the suggested structure: Introduction, Security Problem, Threat Model, Laboratory Architecture, Attack Implementation, Detection / Defense, Experimental Methodology, Results, Discussion and Limitations, Conclusion. Grows out of the M3 summary.
- **Experimental data:** the pcaps, logs, results and evaluation scripts already prepared in §4.G.
- **Final pull request** to `cengwins/Labtainers`, titled e.g. `[LAB] slow-scan: Low-and-slow TCP port scan detection laboratory`. Only `labs/slow-scan/` belongs in it; our planning documents at the repo root stay out.
- **Presentation and live demo:** lab startup → normal operation → attack → observation/detection → defense → verification. Reuse the evaluation plots.

### Milestone 5: peer assessment
Other students will build and run our lab using only our documents. The §4.I dry run and the fresh-clone gate are the rehearsal for this.
