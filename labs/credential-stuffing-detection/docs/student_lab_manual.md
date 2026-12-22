# Credential-Stuffing Detection — Student Lab Manual

## 1. Learning objectives

After completing this lab you should be able to:

- Explain how **credential stuffing** abuses a web login service at the network
  level, and why it differs from password cracking or single-host brute force.
- Describe why a **per-source (per-IP) rate limit** — the classic defense — fails
  against an attack that is distributed across many source addresses.
- Implement a **behavioural, account-centric detector** that distinguishes a
  distributed credential-stuffing campaign from normal login traffic.
- Reason about the **detection-vs-availability trade-off**: stopping the attack
  without locking out legitimate users.
- Evaluate a detector quantitatively (precision, recall, F1, detection delay).

## 2. Background

Users reuse passwords, so attackers replay `username:password` pairs leaked from
one service against the login endpoint of another. Each individual request looks
like an ordinary (failed) login; only the **aggregate pattern** reveals the
attack: many accounts probed, a high failure ratio, and — critically — the same
account hit from **many different source IPs**.

A naive defense blocks a source IP after too many failures from it (the
`denyhost` approach). A patient attacker defeats this by going **low-and-slow**:
spreading attempts thinly across a pool of source addresses so no single IP
crosses the per-IP threshold. Catching this requires looking at the traffic
**per targeted account** rather than per source.

## 3. Laboratory topology

Four containers share one virtual network (`172.20.0.0/24`):

```
  attacker (172.20.0.10 + .11–.24)  ──stuffing──┐
                                                 ▼
  benign-gen (172.20.0.3 + .30–.49) ──logins──▶ web-auth (172.20.0.2)
                                                 │  ships auth events
                                                 ▼
                                      monitor (172.20.0.50)
                                      detector + mitigator + analyzer
                                      └── ships blocks back to web-auth ──┘
```

- **web-auth** — the protected login service. Logs every attempt and ships the
  auth-event feed to the monitor; enforces blocks the monitor sends back.
- **benign-gen** — generates realistic legitimate login traffic (one user per
  account, each from its own source IP, with human timing and occasional typos).
- **attacker** — launches the distributed credential-stuffing attack from 15 real
  source IPs.
- **monitor** — the detection/defense node. Runs the detector (which **you
  implement**), the mitigator, and the analyzer.

## 4. Getting started

Start the lab from the Labtainers host:

```bash
labtainer credential-stuffing-detection
```

Terminals open for the containers. The service, mitigator, and a *placeholder*
detector start automatically. Your work happens on the **monitor** container.

## 5. Your tasks

### Task 1 — Understand the baseline and watch it fail

The detector ships with two policies already implemented as worked examples:
- `global` — service-wide failure ratio (a coarse early signal).
- `naive_ip` — the per-source failure-ratio policy (the `denyhost` baseline).

A third policy, `account_aware`, is **left for you to implement** (Task 2). Before
you do, observe the baseline. On the **monitor**, the detector is already running;
watch its alerts:

```bash
tail -f ~/alerts.log
```

Then generate traffic — on **benign-gen**:
```bash
./run_benign.sh
```
and, while that is running, on **attacker**:
```bash
./run_attack.sh
```

Observe which policies fire. You should see that `naive_ip` does **not**
reliably catch the distributed attack. (Q1, Q2.)

### Task 2 — Implement the `account_aware` detector

Edit `~/detector.py` on the **monitor**. Find the two `TODO (student)` blocks and
implement per-account **source fan-out** detection:

- Track, for each targeted username, the distinct source IPs seen within the
  sliding window `ACCOUNT_WINDOW_SECONDS`.
- Raise an `account_aware` alert when an account has at least
  `ACCOUNT_MIN_ATTEMPTS` attempts **and** at least `ACCOUNT_MIN_SOURCE_FANOUT`
  distinct source IPs.
- Include the implicated source IPs in the alert (the mitigator needs them).

Study the provided `naive_ip` block for the exact pattern (sliding window,
cooldown, `write_alert`). **Do not** read the `source_label` field — that is
ground truth for grading only; a real detector has no such oracle.

### Task 3 — Reload and re-run

After editing, reload your detector **before** generating new traffic:

```bash
./run_detector.sh        # on the monitor; stops the old detector, starts yours
```

Then re-run benign traffic and the attack (Task 1 commands) and watch
`alerts.log`. Your `account_aware` policy should now fire on the attacked
accounts while benign users are left alone.

### Task 4 — Observe the defense

The mitigator (`mitigate.py`, already running on the monitor) reacts to your
alerts and ships blocks back to web-auth. Watch it:

```bash
tail -f ~/mitigate_actions.log
```

Confirm that attacker sources get blocked (and that web-auth starts returning
`429` to them) while legitimate users keep logging in. (Q3, Q4.)

### Task 5 — Evaluate

After the attack completes, score your detector against ground truth:

```bash
python3 analyze.py --plot      # on the monitor
```

This prints precision, recall, F1, and detection delay for both policies, the
mitigation impact on legitimate users, and writes `timeline.png`.

### Task 6 — Check your work

```bash
checkwork
```

This reports which lab objectives you have met.

## 6. Questions to answer

1. During Task 1, which policies fired on the attack, and which did not? Why does
   `naive_ip` miss the distributed attack?
2. How many distinct source IPs hit a single targeted account? How does this
   compare to a legitimate user?
3. After you implement `account_aware`, what are its precision and recall? What is
   the detection delay (time from first attacker attempt to first alert)?
4. Did any legitimate users get blocked or rejected? Explain, using the mitigation
   policy, why this does or does not happen.
5. The attack is "low-and-slow." What is the fundamental limit of sliding-window
   detection against an attacker who spreads attempts even slower? What would you
   change?

## 7. What to submit

Your edited `detector.py`, the `analyze.py` output (metrics + `timeline.png`), and
written answers to the questions above.
