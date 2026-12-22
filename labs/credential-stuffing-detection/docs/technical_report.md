# A Reusable Labtainers Laboratory for Distributed Credential-Stuffing Detection

**CENG519 — Network Security, Term Project**
Uygar Ersoy (2834653) · Melih Kaan Şahinbaş (2834695)

> Section 8 (Results) reports measured figures from a full timed run in the
> four-container Labtainers environment; all seven automated objectives pass.

## 1. Introduction

Credential stuffing is the automated replay of `username:password` pairs leaked
from one service against the login endpoint of another, exploiting password reuse.
Each request is an ordinary (usually failing) login; the attack is visible only in
the aggregate traffic pattern. It is among the most common attacks on real web
services and sits squarely in the network-security domain: the malicious signal is
a distribution of HTTP login requests across many accounts from a limited set of
sources, not a single-host exploit.

We present a reusable Labtainers laboratory in which students build and evaluate a
behavioural detector for distributed credential stuffing. The lab demonstrates
concretely why per-source rate limiting (the classic `denyhost` defense) fails
against a distributed, low-and-slow attack, and why an account-centric,
population-level detector succeeds. Students implement the core detection logic
themselves and measure it against ground truth.

## 2. Security problem

A web authentication service exposes a `/login` endpoint backed by a user
database. An attacker holding a breach-derived credential list probes the endpoint
to discover which pairs are valid here (account takeover). Defenders must separate
this from the normal login traffic of real users — a genuine benign-vs-malicious
classification problem, not signature matching, because every request is a
well-formed login with no malicious payload.

The naive defense blocks a source IP after too many failures. A distributed
attacker defeats it by spreading attempts thinly across many sources so no single
source crosses the threshold. The problem is therefore to detect the attack from
features that survive distribution — chiefly the **source fan-out per targeted
account**.

## 3. Threat model

- **Protected system:** a web authentication service and its accounts, on an
  isolated virtual network.
- **Attacker:** remote, unauthenticated, in possession of a leaked credential
  list, positioned across ~15 source addresses (a small proxy pool).
- **Capabilities:** scripted HTTP login attempts at will; distribution across
  accounts and sources; timing control to stay under per-IP limits. Cannot read
  server secrets, observe other users' traffic, or break password hashing.
- **Objectives:** identify valid leaked pairs (takeover); stay below naive
  detection thresholds.
- **Assumptions:** a small, parameterized fraction of leaked pairs are valid
  (password reuse); the service is otherwise correctly implemented; all activity
  is confined to the lab network.
- **Violated properties:** authentication / access control; availability of the
  service under abusive load.
- **Defender role:** consume the service's authentication events, infer the attack
  from behavioural signals, and mitigate while preserving legitimate access,
  without prior knowledge of which credentials are leaked or valid.

## 4. Laboratory architecture

Four Labtainers containers share one virtual network (`172.20.0.0/24`):

- **web-auth** (`.2`): the login service. Logs each attempt and ships the
  authentication-event feed to the monitor; enforces blocks pushed back by the
  monitor (HTTP 429).
- **benign-gen** (`.3`, plus aliases `.30–.49`): legitimate login traffic, one
  simulated user per account, each from its own source IP.
- **attacker** (`.10`, plus aliases `.11–.24`): the distributed attack from 15
  real source IPs.
- **monitor** (`.50`): the detection/defense node — detector, mitigator, analyzer,
  and the two network endpoints for the event feed and block feedback.

Because the Labtainers network is a switched bridge, the monitor cannot sniff the
service's unicast traffic; the service therefore **ships** its structured
auth-event log to the monitor, and the monitor **ships** block decisions back.
This yields two explicit network channels and keeps the detection logic identical
to a single-host design (it reads a local event log that happens to arrive over
the network). All components are Python standard library only, so images build
offline.

## 5. Attack implementation

`attacker.py` (student-developed) reads a leaked credential list that overlaps the
real accounts in a parameterized fraction, and replays pairs against `/login`.
The source IPs act **concurrently** — one thread per source, with staggered
starts within a spread window — so the campaign is genuinely distributed in time,
not a serial walk through the sources. Evasion knobs: per-IP jittered timing, a
per-account attempt cap per source, staggered start offsets, breadth-first spread
across accounts, and genuinely distinct source IPs (real addresses bound per
request, not spoofed headers). The default configuration is low-and-slow — tuned
so each source stays under the per-IP window/threshold while each targeted account
accumulates a high source fan-out within the detection window. A loud
configuration is provided for contrast.

## 6. Detection and defense

**Detection (`detector.py`, student-implemented core).** The detector consumes the
auth-event stream and runs three alert-only policies over sliding windows:
`global` (service-wide failure ratio), `naive_ip` (per-source failure ratio — the
baseline), and `account_aware` (distinct source IPs per targeted account). The
`account_aware` policy is the heart of the lab: it fires when an account is hit by
at least a threshold number of distinct sources within the window. A legitimate
user cannot exceed source fan-out of one, so the policy has no false positives at
the detection layer. The detector never reads the ground-truth label.

**Mitigation (`mitigate.py`).** A separate decide/act stage consumes alerts and
maintains an expiring blocklist. For `account_aware` alerts it blocks a source
only once that source is implicated across **multiple** accounts' fan-outs — a
stuffing source sprays many accounts and crosses this bar immediately, while a
legitimate user touches only their own account and never does. This preserves
availability for legitimate users who happen to share a targeted account's
fan-out. For `naive_ip` alerts it blocks the single source with escalating
duration.

**Analysis (`analyze.py`).** The only component permitted to read ground truth; it
labels the captured event log, computes the metrics below, and emits the
machine-readable verdicts used by the automated assessment.

## 7. Experimental methodology

**Questions.** (Q1) Can the detector separate stuffing from benign logins?
(Q2) How quickly is the attack detected? (Q3) How much attack traffic is blocked?
(Q4) How many legitimate users are wrongly disrupted? (Q5) How do detection
quality and delay change as the attacker goes slower or spreads across more
sources?

**Metrics.** Per-entity classification against ground truth: TP, FP, TN, FN, with
Precision = TP/(TP+FP), Recall = TP/(TP+FN), F1 = 2·P·R/(P+R); plus detection
delay (first attacker attempt → first correct alert), attacker IPs blocked,
benign success rate under defense, and benign IPs/attempts disrupted.

**Method.** Hold the benign baseline fixed; sweep attacker intensity and stealth
(attempt rate, per-account cap, source count) as independent variables; run with
defense off (baseline) and on. Report metrics versus intensity to show the
operating curve and the naive-vs-account-aware comparison. All results are derived
by `analyze.py` from the committed `attempts.log` / `alerts.log` /
`mitigate_actions.log`, so they are reproducible.

## 8. Results

Measured from a full timed run in the four-container Labtainers environment
(`rebuild` + `run_benign.sh` + `run_attack.sh`, scored with `analyze.py`). The
campaign ran ~6.5 minutes across 15 concurrent source IPs: 266 login attempts
reached the monitor, over 23 distinct accounts (17 touched by the attacker, 13
of them concentrated enough — ≥ 3 distinct sources — to be *detectable*), and the
detector raised 82 `account_aware` alerts while the mitigator took 259 actions.

**Detection quality (low-and-slow default):**

| Policy | Precision | Recall | F1 | Mean detection delay |
|---|---|---|---|---|
| `naive_ip` (baseline) | — | 0.00 | — | n/a (never fires on the attack) |
| `account_aware` | 1.00 | 0.92 | 0.96 | 16.6 s |

Recall is reported over *detectable* accounts (those the attacker hit from ≥ 3
distinct sources): 12 of 13 detected. The one miss, and the five accounts the
attacker only touched from one or two sources, are not detection failures — the
campaign simply never concentrated enough fan-out on them (in part because the
mitigator blocked their would-be sprayers first). `naive_ip` never fired a single
true alert: by construction no individual source crosses a per-IP threshold.

**Mitigation impact:**

| Quantity | Value |
|---|---|
| Attacker source IPs blocked | 15 / 15 |
| Benign IPs blocked | 0 |
| Benign login attempts rejected (429) | 0 |
| Benign baseline logins | succeed throughout (failures are only the model's own typos / forgot-password episodes) |

Every attacker source was eventually blocked, and the cross-account rule meant
**zero** legitimate users were blocked or rejected — the defense stopped the
campaign without any availability cost to real users.

**Reproducibility.** All figures are derived by `analyze.py` from the committed
`attempts.log` / `alerts.log` / `mitigate_actions.log`, and the seven automated
objectives (`checkwork` / `gradelab`) all pass. Exact values vary a little per
run (the attack is stochastic and parameterized per student seed), but the
qualitative result — `account_aware` ≫ `naive_ip`, with zero benign collateral —
is stable.

**Intensity sweep (optional extension):** rerun with the commented "loud" attacker
configuration, and with the per-student parameter ranges (attempt rate,
per-account cap, source count), to plot recall / detection-delay / benign-success
versus attacker intensity with defense off vs on; `analyze.py --plot` writes
`timeline.png` for the attack/alert timeline.

## 9. Discussion and limitations

The results show the central thesis: a per-source policy cannot see a distributed
attack because, by construction, no single source is anomalous; an account-centric
policy sees it immediately because the attack concentrates distinct sources onto
each account.

The naive block-whole-fan-out mitigation would have an availability cost: a
legitimate user who logs into a targeted account during the attack window shares
its fan-out and could be swept into a block. We resolved this with a cross-account
rule — block only sources implicated in multiple accounts — which eliminated the
benign false positives in our runs. The residual assumption is that a legitimate
user uses a single account; populations where users share accounts across devices
would require a higher cross-account threshold.

Two fundamental limits remain. First, sliding-window detection has a stealth
ceiling: an attack spread slower than the account window never accumulates enough
fan-out in any one window; defeating it needs longer-memory or cross-window
aggregation. Second, on accounts where the leaked password is valid, attacker and
legitimate logins both succeed and are hard to separate by outcome alone; the
fan-out signal still exposes the campaign, but per-request attribution on such
accounts is inherently ambiguous.

## 10. Conclusion

We built a reusable, individualized Labtainers laboratory that teaches distributed
credential-stuffing detection end to end: a realistic four-container network, a
student-implemented account-centric detector, a defense that stops the attack
while preserving legitimate access, and automated, outcome-based assessment. The
lab makes a concrete, measurable case for why population-level behavioural
detection beats per-source rate limiting against distributed login abuse, and
surfaces the real trade-offs — availability cost and the stealth ceiling — that
make the problem interesting.

## Appendix A — Reproducing the lab

```bash
rebuild credential-stuffing-detection      # build + start the four containers
# monitor: implement account_aware in detector.py, then ./run_detector.sh
# benign-gen: ./run_benign.sh      attacker: ./run_attack.sh
# monitor: python3 analyze.py --plot ; checkwork
```

## Appendix B — Automated objectives

Nine goals, outcome-based (see `instr_config/goals.config`): attack reached,
benign baseline works, `account_aware` recall, `account_aware` no-false-alarm,
`naive_ip` insufficient, mitigation blocked attack, legitimate traffic preserved,
and two independent log cross-checks.
