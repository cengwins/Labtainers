# C2 Beacon Detection: Instructor Guide

Author: Kaan Çelik (CENG519 term project). This guide contains the
reference solution. Do not distribute it to students.

## 1. Summary

Students detect simulated command-and-control (C2) beaconing from
**connection timing only**: no payload signatures and no IP reputation.
They then block it at a gateway without disrupting legitimate traffic. The
lab follows *benign operation → attack → observation → detection →
evaluation → defense → verification*. It is individualized and is graded
automatically through nine goals.

## 2. Architecture

| Container | Image | Networks | Role / key files |
|---|---|---|---|
| `infected` | network2 | INTERNAL `10.77.10.<INFECTED_HOST>` | `beacon.py` (fixed or jittered HTTP beacon); `_bin/prestop` tests the C2 channel at check time |
| `benign` | network2 | INTERNAL `10.77.10.<BENIGN_HOST>` | `benign.py`: log-normal browsing to :80, plus a periodic update agent to :`UPDATE_PORT` (±3 % jitter); `_bin/prestop` tests both |
| `gateway` | network2 | INTERNAL .1 / EXTERNAL .1 | IP forwarding, permissive FORWARD baseline (`rc.local`); `defend.sh`, `reset_defense.sh`; `_bin/prestop` dumps FORWARD |
| `server` | network2 | EXTERNAL `10.77.20.<SERVER_HOST>` | `server.py` on ports 80 (portal), `UPDATE_PORT` (update), `C2_PORT` (/poll); logs to `/var/log/c2sim_requests.log` |
| `tap` | tap | INTERNAL (TAP YES) | Labtainers tap: mirrors INTERNAL to the monitor |
| `monitor` | netmon | TAP_LAN 10.77.30.2 | `/taps/internal.pcap`; `extract_flows.py`, `detect.py`, `evaluate.py`, `submit_incident.py`, `approved_services.txt` |

INTERNAL is tapped, so the monitor sees every client↔gateway packet but can
neither inject packets nor change anything. That is the realistic analyst
position. Both clients use the same server address, so destination IP alone
cannot separate malicious from benign traffic.

### Individualization (`config/parameter.config`)

| Parameter | Effective range | Purpose |
|---|---|---|
| `INFECTED_HOST`, `BENIGN_HOST`, `SERVER_HOST` | 11–200 (unique) | per-student addresses (start.config + scripts) |
| `C2_PORT` | 8000–8899 | C2 endpoint |
| `UPDATE_PORT` | 9100–9899 | legitimate periodic service (disjoint from the C2 port) |
| `BEACON_INTERVAL` | 6–15 s | beacon period |
| `UPDATE_INTERVAL` | 20–45 s | update-check period |
| `EVAL_SEED` | 1000–999999 | per-student labelled evaluation scenario |

The framework draws RAND_REPLACE values from *low*…*high*+1, so the
configured upper bounds are one lower than the effective maximum. Tokens
are replaced by plain text substitution: never use a token as a substring
of another identifier in a substituted file.

## 3. Threat model

* **Protected system:** a small organisational network whose clients reach
  external services through a gateway. Outbound HTTP is allowed.
* **Attacker:** an external adversary controlling a C2 server who has
  *already* compromised one internal host (the initial compromise is out of
  scope).
* **Capabilities:** the attacker can make repeated outbound HTTP requests from
  the compromised host, choose the interval and add uniform jitter. The
  attacker cannot modify the monitor or the gateway.
* **Objective:** keep a covert, persistent command channel.
* **Violated property:** the organisation's outbound-communication policy, or
  integrity of control over the network: an unauthorized C2 channel.
* **Defender (student):** sees only mirrored INTERNAL traffic and an IT
  inventory of approved services. The defender can change the gateway's
  firewall.
* **Safety:** all traffic stays inside the lab. The "C2" returns a constant
  harmless JSON response, and nothing is executed.

## 4. Expected behaviour

| Traffic | Group | Typical CV | Baseline decision (CV ≤ 0.25, no allowlist) |
|---|---|---|---|
| fixed beacon | infected → server:C2 | < 0.01 | suspicious (TP) |
| jittered beacon, j = 0.3 / 0.4 / 0.5 | same | ≈ j/√3 = 0.17 / 0.23 / 0.29 | suspicious / borderline / **missed** |
| update agent | benign → server:UPDATE | ≈ 0.02 | **suspicious (FP)** |
| browsing | benign → server:80 | 0.6–1.0 | benign |

For uniform jitter ±j, the gap is I(1+U), U ~ U(−j, j), so CV = j/√3.
That is the analytical link students should discover.

Two robustness measures in the provided tools:

* **Outlier-trimmed CV** (`--outlier-factor`, default 3). Up to 10 % of the
  gaps that exceed 3 × the median gap are ignored before computing CV. A
  beacon that misses one check-in (host asleep, outage) would otherwise look
  irregular. In a real lab run, one 55 s gap among 18 gaps of 15 s raised the
  plain CV from 0.003 to 0.54. `--outlier-factor 0` gives the plain CV.
* **SYN de-duplication** in `extract_flows.py`. A dropped SYN is
  retransmitted from the same source port. Only the first SYN per
  (src, sport, dst, dport) counts as a connection attempt, so traffic after
  the firewall rule is not inflated.

## 5. Reference solution

Values are for one example instance (infected 10.77.10.83, benign
10.77.10.139, server 10.77.20.161, C2 port 8097, update port 9198).
Students' values differ.

```
# benign
python3 ~/benign.py &
# infected (one at a time, ≥ 3 min each)
python3 ~/beacon.py                 # header: BEACON mode=fixed ...
python3 ~/beacon.py --jitter 0.4    # header: BEACON mode=jittered ...
# monitor
python3 ~/extract_flows.py --last 4
python3 ~/detect.py                                  # baseline: 2 alerts (C2 + update agent)
python3 ~/detect.py --allowlist ~/approved_services.txt --cv-threshold 0.35
#   -> "1 alert(s)": ALERT src=10.77.10.83 dst=10.77.20.161 port=8097
python3 ~/evaluate.py                                # FAIL (FPR 0.25, jitter misses)
python3 ~/evaluate.py --cv-threshold 0.35 --use-allowlist   # PASS
python3 ~/evaluate.py --sweep                        # experiment CSVs in ~/results
python3 ~/submit_incident.py 10.77.10.83 10.77.20.161 8097
# gateway
sudo ./defend.sh 10.77.10.83 10.77.20.161 8097
# equivalent: sudo iptables -I FORWARD 1 -s 10.77.10.83 -d 10.77.20.161 -p tcp --dport 8097 -j DROP
checkwork      # all goals true; leave the rule in place for stoplab
```

With the allowlist, CV thresholds from 0.35 to 0.45 pass objective 3 on
200/200 random scenarios, and 0.30 passes on 196/200. Without the allowlist
no threshold passes, because the four approved update agents alone give
FPR = 0.20. The defaults (0.25, no allowlist) pass 0/200.

### Answers to the manual's questions (short)

1–2. Browsing to :80 and update checks to :UPDATE_PORT. The update check is
regular. 3. The first line of `beacon.py`'s output. 4. Gaps vary uniformly by
±j·interval. 5. Three groups: infected→C2, benign→80, benign→UPDATE. 6. Gaps
are almost constant (fixed) or spread around the interval (jittered).
7. The C2 *and* the update agent: a false positive. 8. The IT asset inventory
of sanctioned periodic services. 9. `--allowlist ~/approved_services.txt`
plus a threshold above the jittered beacon's CV (e.g. 0.35). 10. Yes: a
fixed beacon's CV ≈ 0, which is below any threshold. 11. FP: the approved
update agents (4) and the unapproved keep-alive (1). FN: beacons with
jitter ≥ 0.45. 12. Recall reaches 0.99–1.0 at 0.35–0.40. With the allowlist
FPR stays at 0.05 up to 0.50, then rises (0.095 at 0.55, 0.23 at 0.60) as
the most regular browsing sessions cross the threshold. The usable range is
about 0.35–0.50. 13. Delay grows linearly
(≈ min_observations × interval). Larger values reduce noisy early
decisions but give the attacker more time. 14. The unapproved periodic
keep-alive: it is indistinguishable by timing, so it needs context
(application, owner, process, TLS SNI, …). 15. A CV above 0.35 needs
j ≳ 0.6. That means sleep times varying by 60 %, which costs the attacker
responsiveness (worst-case command latency 1.6 × interval) and is still
detectable at 0.45 up to j ≈ 0.7. 16. It would break the portal and the
update service (`benign_preserved` fails). 17. Expected: 100 % blocked and
100 % benign success (Section 7). 18. Rules keyed on (src, dst, port) are
brittle. Detection is behavioural and would re-alert on the new endpoint,
so containment should also isolate the host.

## 6. Automated assessment

Artifacts (`instr_config/results.config`):

* stdout of `beacon.py`, `detect.py`, `evaluate.py` and `submit_incident.py`,
  captured automatically when run as `python3 ~/x.py`;
* `prestop.stdout` on infected, benign and gateway, written by `checkwork`
  and `stoplab`, all with the same timestamp, so they reflect **one final
  state**.

| Goal | How it is decided |
|---|---|
| `beacon_fixed` / `beacon_jittered` | `beacon.py` printed `BEACON mode=fixed` / `mode=jittered` |
| `live_detection` | In one `detect.py` run: allowlist used, the row containing the student's `C2_PORT` is `suspicious`, and exactly `1 alert(s)` |
| `c2_identified` | `submit_incident.py` host parts and port equal `INFECTED_HOST`, `SERVER_HOST`, `C2_PORT` |
| `jitter_handled` | In one `evaluate.py` run on the student's `EVAL_SEED`: fixed n/n and jittered n/n detected |
| `detector_tuned` | Same run on the student's seed prints `VERDICT: PASS` (recall ≥ 0.90, FPR ≤ 0.10) |
| `c2_blocked` | infected prestop could not reach `SERVER:C2_PORT` |
| `benign_preserved` | benign prestop reached both :80 and :UPDATE_PORT |
| `defense_verified` | `c2_blocked` and `benign_preserved` in the same check, so a blanket block fails |

Students see the same checks with `checkwork`. The instructor runs
`gradelab c2-beacon-detection`. The gateway's `prestop.stdout` in each
student archive also contains the final FORWARD rules, for manual review.

Verified end to end: `evaluation/grading_test.sh` performs the reference
solution through real terminals, and `checkwork` and `gradelab` then report
all nine goals as Y. Wrong defenses are recorded as failing in their own
check: with no rule, `C2_CHANNEL open`; with a block of the whole server,
`WEB_ACCESS failed` and `UPDATE_ACCESS failed`.

## 7. Expected experimental results

### 7.1 Offline evaluation (`evaluate.py --sweep --runs 20 --seed 1`, 680 flows per point)

Data: `evaluation/results/*.csv`, analysed in `evaluation/RESULTS.md`.

Threshold × allowlist (min_observations = 5, outlier factor 3):

| CV threshold | allowlist | precision | recall | F1 | FPR |
|---|---|---|---|---|---|
| 0.25 | no | 0.702 | 0.843 | 0.766 | 0.250 |
| 0.40 | no | 0.737 | 1.000 | 0.848 | 0.250 |
| 0.15 | yes | 1.000 | 0.582 | 0.736 | 0.000 |
| 0.25 | yes | 0.922 | 0.843 | 0.881 | 0.050 |
| **0.35** | **yes** | **0.933** | **0.993** | **0.962** | **0.050** |
| 0.45 | yes | 0.933 | 1.000 | 0.966 | 0.050 |
| 0.55 | yes | 0.881 | 1.000 | 0.936 | 0.095 |
| 0.60 | yes | 0.755 | 1.000 | 0.860 | 0.228 |

Detection rate vs. beacon jitter (attack-intensity / evasion analysis):

| jitter | mean CV | th 0.15 | th 0.25 | th 0.35 | th 0.45 |
|---|---|---|---|---|---|
| 0.0 | 0.000 | 1.00 | 1.00 | 1.00 | 1.00 |
| 0.3 | 0.172 | 0.04 | 1.00 | 1.00 | 1.00 |
| 0.4 | 0.228 | 0.00 | 0.95 | 1.00 | 1.00 |
| 0.5 | 0.286 | 0.00 | 0.05 | 1.00 | 1.00 |
| 0.6 | 0.345 | 0.00 | 0.01 | 0.52 | 1.00 |
| 0.7 | 0.403 | 0.00 | 0.00 | 0.05 | 0.92 |
| 0.8 | 0.455 | 0.00 | 0.00 | 0.01 | 0.42 |

Detection delay vs. min_observations (threshold 0.35, allowlist on):
3 → 65 s, 5 → 131 s, 10 → 294 s, 20 → 619 s. Recall is 0.993 throughout,
and FPR drops from 0.06 (3) to 0.05 (≥ 5).

Missed check-ins (fixed beacons, threshold 0.35), detection with plain vs.
trimmed CV: 5 % missed → 0.965 / 0.990; 10 % → 0.780 / 0.880;
15 % → 0.415 / 0.530.

### 7.2 Live run

See `evaluation/RESULTS.md` for the live measurements (detection delay,
mitigation effectiveness, legitimate traffic success rate).

## 8. Known limitations

* Timing-only detection: a periodic but *unapproved* legitimate service (the
  keep-alive in the scenario) cannot be separated from a beacon. Heavy jitter
  (j ≳ 0.7) evades a CV detector. Low-and-slow beacons need long observation
  windows.
* The allowlist trusts the IT inventory. A C2 hosted on an approved endpoint
  would be missed.
* Each detector run is a batch analysis of a capture, not streaming. The
  detection delay is computed as "first moment the rule would have fired".
* The firewall rule is specific to (src, dst, port). An attacker who moves
  the C2 is not blocked until it is detected again.
* `evaluate.py` and the grading rely on the student running the provided
  scripts. A determined student could edit them, which is the usual
  Labtainers trust model. Per-student seeds and parameters prevent copying
  answers.

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `extract_flows.py` writes 0 rows / "no capture found in /taps" | Tap not yet connected, or no traffic yet. Check `ls -l /taps` on monitor. Traffic must cross INTERNAL. |
| Group shows `insufficient_evidence` | Fewer than `--min-observations` connections. Wait longer (update agent: up to 45 s per request). |
| Two beacon groups merge or CV looks odd | Two beacons ran at once, or old traffic was mixed in. Run one at a time and use `--last N`. |
| `live_detection` false although the alert looked right | The run must use `--allowlist` and produce exactly one alert. Re-run on a window containing only one beacon mode. |
| `defense_verified` false | The rule must be in place at `checkwork`/`stoplab` time, and must not block :80 or the update port. |
| Requests from infected hang instead of failing | Expected with DROP (4–5 s timeout). REJECT fails faster. |
| `rebuild` uses stale files | `rebuild c2-beacon-detection -f`. |
| A fixed beacon shows a high CV; `beacon.log` and the server log show missed slots or multi-minute pauses | The host's timers stalled (observed once on a VirtualBox VM until it was rebooted). Check with `python3 -c "import time;t=time.time();time.sleep(1);print(time.time()-t)"` on the host. It should print about 1.0. Reboot the VM if it does not. |

## 10. Acknowledgements

Built on the Labtainers framework (Naval Postgraduate School, public
domain), including its tap/netmon images and assessment engine. All lab
scripts (`beacon.py`, `benign.py`, `server.py`, `extract_flows.py`,
`detect.py`, `evaluate.py`, `submit_incident.py`, `defend.sh`, prestop
checks) were written for this lab. Python standard library only.
