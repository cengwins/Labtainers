# Credential-Stuffing Detection — Instructor / Solution Guide

> Instructor-only. Do not distribute to students. The reference solution is in
> `docs/reference_solution/detector.py`.

## 1. Overview

The student implements the `account_aware` credential-stuffing detector and
observes that it catches a distributed, low-and-slow attack that the per-IP
(`denyhost`-style) baseline misses, without disrupting legitimate users. All code
is Python standard library only, so the images build offline.

## 2. Laboratory architecture

Four containers on `172.20.0.0/24`:

| Container | IP(s) | Runs | Role |
|---|---|---|---|
| `web-auth` | .2 | `app.py`, `recv_blocks.py`, `ship_events.py` | login service; ships auth events; enforces blocks |
| `benign-gen` | .3 (+.30–.49) | `traffic_generator.py` | legitimate traffic, one user per source IP |
| `attacker` | .10 (+.11–.24) | `attacker.py` | distributed stuffing from 15 real source IPs |
| `monitor` | .50 | `detector.py` (student), `mitigate.py`, `analyze.py`, `recv_events.py`, `ship_blocks.py` | detection + defense + scoring |

**Data flow.** `app.py` writes every attempt to `attempts.log` and `ship_events.py`
forwards each line to the monitor's `recv_events.py`, which appends to the
monitor's `attempts.log`. The detector tails that file and writes alerts to
`alerts.log`; `mitigate.py` tails `alerts.log`, writes `blocklist.json`, and
`ship_blocks.py` ships it to web-auth's `recv_blocks.py`, which updates the
`blocklist.json` that `app.py` enforces (HTTP 429). `analyze.py` is the only
component that reads the ground-truth `source_label` field.

The separated monitor reflects reality: the Labtainers network is a switched
bridge, so the monitor cannot sniff the service's traffic — events are shipped
explicitly, and mitigation is pushed back explicitly.

## 3. Threat model

- **Protected asset:** a web authentication service and the accounts it guards.
- **Attacker:** remote, unauthenticated, holding a breach-derived credential list,
  positioned across ~15 source addresses (a small proxy pool / botnet).
- **Capabilities:** scripted HTTP login attempts; can spread across many accounts
  and sources and throttle timing to evade per-IP limits. Cannot read server
  secrets, observe other users' traffic, or break password hashing.
- **Objective:** account takeover (find the valid subset of leaked pairs) while
  staying under naive thresholds.
- **Violated property:** authentication / access control, and availability under
  abusive load.
- **Defender:** consumes the auth-event feed, infers the attack from behavioural
  signals, and mitigates while keeping legitimate users working. Does not know in
  advance which credentials are leaked or valid.

## 4. Expected attack behaviour

`attacker.py` (low-and-slow default): 15 real source IPs, each running
**concurrently in its own thread** with a staggered start within `START_SPREAD`,
jittered per-IP timing, a per-account cap per IP, and a parameterized fraction of
real accounts mixed into the leaked pool. The concurrency is essential: the
sources converge on each targeted account within the same detection window
(high per-account **source fan-out**), while each individual source stays under
the `naive_ip` window/threshold. A full run takes only a couple of minutes.
Running the sources sequentially instead would smear each account's fan-out
across the whole campaign so no single window ever accumulates it — which is
exactly what defeats `account_aware`, so do not "simplify" it back to a serial
loop. A loud configuration is included (commented) for a sanity check in which
`naive_ip` catches some of the traffic.

## 5. Reference solution

The complete `detector.py` is in `docs/reference_solution/detector.py`. The two
blocks the student must fill:

**`AccountWindow` fan-out helpers:**
```python
def ip_set(self):
    return {ip for _, ip, _, _, _ in _live(self.events)}

def distinct_ips(self):
    return len(self.ip_set())
```

**The `account_aware` firing block (in the main loop):**
```python
if (accw.total() >= ACCOUNT_MIN_ATTEMPTS
        and accw.distinct_ips() >= ACCOUNT_MIN_SOURCE_FANOUT
        and can_alert("account_aware", username)):
    write_alert("account_aware", username, "account targeted from many sources", {
        "source_fanout": accw.distinct_ips(),
        "source_ips": sorted(accw.ip_set())[:50],
        "total_attempts": accw.total(),
        "window_s": ACCOUNT_WINDOW_SECONDS,
    })
```

The key design point students should articulate: the hard gate is **source
fan-out per account**, not credential novelty — an attacker who replays one known
password keeps a constant `cred_id`, so gating on novelty would miss real
distributed targeting. A lone legitimate user cannot exceed fan-out = 1, giving
zero false positives at the detection layer.

## 6. Mitigation design (given, not student-implemented)

`mitigate.py` blocks a source only once it is implicated across
`ACCOUNT_SOURCE_MIN_ACCOUNTS` (= 2) distinct accounts. A stuffing source sprays
many accounts and crosses this bar immediately; a legitimate user touches only
their own account and never does. This is what preserves legitimate traffic even
when a real user shares a targeted account's fan-out. `naive_ip` alerts block the
single source with escalating duration. Blocks expire (`{ip: expires_at}`).

## 7. Automated assessment

`instr_config/results.config` + `goals.config` define nine goals (project requires
≥3). `analyze.py` writes `assessment_summary.txt` with `GOAL_* yes/no` verdicts
(and `METRIC_*` numbers incl. F1 and benign success rate); `results.config` reads
them with `CONTAINS`, plus two cross-checks straight from `alerts.log` /
`mitigate_actions.log`. Goals:

1. `attack_reached` — attacker attempts logged.
2. `benign_baseline_works` — legitimate logins succeed.
3. `account_aware_recall` — recall over *detectable* accounts (those the
   attacker hit from ≥ 3 distinct sources) ≥ 0.85. Accounts the defense choked
   off before they reached that fan-out are excluded from the denominator —
   they are not detection failures.
4. `account_aware_no_false_alarm` — no legitimate account flagged (precision 1).
5. `naive_ip_insufficient` — the per-IP baseline does strictly worse.
6. `mitigation_blocked_attack` — attacker IPs blocked.
7. `legitimate_traffic_preserved` — the defense blocked no benign IP and 429'd
   no benign login (zero defense-caused collateral; the benign model's own
   typo/forgot-password failures are excluded). The benign success rate is still
   reported as a metric.
8. `detector_alert_logged`, 9. `mitigator_block_logged` — independent cross-checks.

Grade with `gradelab credential-stuffing-detection` (debug: `gradelab -d`, then run
`instructor.py`).

## 8. Expected results (reference solution, low-and-slow default)

- `account_aware`: precision ≈ 1.0, recall ≈ 1.0, F1 ≈ 1.0.
- `naive_ip`: recall ≈ 0 against the low-and-slow default (it catches only the
  loud configuration).
- Mitigation: all attacker source IPs blocked; benign success rate ≈ 1.0 with the
  cross-account rule; 0 benign IPs blocked in the default traffic model.
- Detection delay: on the order of the attacker's start spread (seconds to a
  couple of minutes), bounded below by `ACCOUNT_WINDOW_SECONDS`.

> Fill in the measured numbers from a real `gradelab` / timed run for your
> offering; the above are the validated expectations.

## 9. Known limitations

- **Sliding-window stealth ceiling:** an attack spread slower than
  `ACCOUNT_WINDOW_SECONDS` won't accumulate enough fan-out in any one window.
  This is fundamental to window-based detection, not a tuning bug.
- **Mitigation assumes one account per legitimate user.** The cross-account rule
  spares single-account users; a legitimate user who uses ≥2 accounts from one IP
  could be swept in. Raise `ACCOUNT_SOURCE_MIN_ACCOUNTS` for such populations.
- **`attacker.py` runs its sources concurrently** (one thread per IP), so a full
  low-and-slow run completes in a couple of minutes. Good mitigation blocks
  sprayer IPs mid-campaign, which can stop a few late-targeted accounts from ever
  reaching the fan-out gate — hence recall is scored over *detectable* accounts
  (fan-out ≥ 3), not all touched accounts.
- Source distribution uses real IP aliases on the attacker/benign containers
  (genuine at layer 3 within the lab).

## 10. Parameterization

`config/parameter.config` individualizes each student from the lab seed: the
service port (consistent across service and clients), a per-student HMAC key, and
the attack profile (valid-fraction, attempts, per-account cap, delay, spread).
Ranges keep the attack detectable (min fan-out ≥ 3). Tokens fall back to defaults
when unparameterized, so the code also runs standalone.

## 11. Troubleshooting

- **No alerts at all:** the student likely started their detector *after* traffic
  began — the detector tails `attempts.log` from end-of-file. Re-run
  `./run_detector.sh` before generating traffic. The boot scripts pre-create the
  tailed files empty to avoid this on startup.
- **Detector edits have no effect:** they must reload with `./run_detector.sh`
  (it stops the running instance and starts the edited one).
- **`account_aware` never fires though code looks right:** check the gate uses
  `distinct_ips()` (fan-out), the window covers the attacker's start spread, and
  the alert includes `source_ips` (the mitigator needs it).
- **Attacker IPs not blocked:** confirm `account_aware` alerts carry `source_ips`
  and that sources span ≥2 accounts (the mitigation threshold).
- **Reproducibility:** `rebuild credential-stuffing-detection` must produce a
  working environment with no manual steps.
