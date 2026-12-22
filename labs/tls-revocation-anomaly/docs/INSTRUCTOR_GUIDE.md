# TLS Certificate Revocation Lab: Instructor Guide

CENG519 Network Security, term project laboratory
Lab name: `tls-revocation-anomaly`
Author: Begüm Kunaç (student 2834638)

---

## 1. What this covers

This guide covers the architecture, the threat model, the expected attack behavior, reference answers to every task,
the automatic assessment, the expected results, the limitations, and troubleshooting.

Companion documents:

- `STUDENT_LAB_MANUAL.md`: the student's instructions.
- `MILESTONE3.md`: the design and results of the reference run.
- `CODE_GUIDE.md`: a file-by-file description of the code.

---

## 2. Lab layout

| Container | Address | Role | Services |
|---|---|---|---|
| tls-client | 172.20.10.10 | client, experiments, normal traffic | none |
| net-gateway | 172.20.10.254 / 172.20.20.254 | attacker-controlled router | iptables rules |
| https-server | 172.20.20.10 | legitimate and rogue HTTPS | TCP 4433 (legit), 4444 (rogue) |
| ocsp-server | 172.20.20.20 | lab CA and OCSP responder | OCSP TCP 8888, CA file export TCP 8080 |
| crl-server | 172.20.20.30 | CRL distribution | HTTP TCP 8000 |
| revocation-ids | 172.20.20.40 | detector and analysis | UDP 5514 |

The lab sets the start order. `ocsp-server` creates the CA and the certificates, and it revokes the rogue certificate.
`https-server`, `crl-server`, and `tls-client` download their material from it. `revocation-ids` then starts listening.

### 2.1 Per-student values

Labtainers replaces five tokens at start (`config/parameter.config`):

| Value | File | Range in config | Range you get | What it changes |
|---|---|---|---|---|
| serial base (hex) | ocsp-server `lab_params.txt` | 1000 to 8000 | 1000 to 8001 | first serial; rogue certificate is base + 1 |
| OCSP timeout (s) | tls-client | 1 to 3 | 1 to 4 | wait before OCSP counts as unavailable |
| cache lifetime (s) | tls-client | 120 to 600 | 120 to 601 | how long a cached CRL can be used |
| CRL publication delay (s) | crl-server | 0 to 30 | 0 to 31 | delay before a new CRL is served |
| IDS threshold | revocation-ids | 2 to 4 | 2 to 5 | OCSP failures before R3 |

Labtainers draws each value from the lower bound up to the upper bound plus one (`ParameterParser.py`, `compatRandInt`).
The right-hand column shows the result.

Grade each student against their own values. The reference run used serial 1929, OCSP timeout 4 s, cache lifetime 477 s,
CRL delay 13 s, and IDS threshold 5.

---

## 3. Threat model

| Item | What it means |
|---|---|
| Protected system | a TLS client connecting to `shop.lab.test`, and its revocation decision |
| Attacker | on the gateway, holding a revoked certificate and its private key |
| Capabilities | redirect TCP 4433 to the rogue server (DNAT); drop OCSP and CRL requests from the client (DROP) |
| Goal | make the client accept the revoked certificate, or refuse valid certificates |
| Assumptions | the CA key is secure; the client trusts only the lab CA and checks the hostname; the attack stays inside the lab |
| What breaks | server authentication and confidentiality when a revoked certificate is accepted; availability when valid certificates are refused |

Attack conditions:

| Condition | Gateway command | What the client can reach |
|---|---|---|
| normal | none | OCSP and CRL |
| ocsp-down | `attack_mode.sh on` | CRL only |
| crl-blocked | `attack_mode.sh on-crl` | neither; cached CRL only |

---

## 4. What the attack should look like

| Policy | Condition | Expected decision | What the log says |
|---|---|---|---|
| soft-fail | ocsp-down | accept (unsafe) | revocation unavailable, accepted by soft-fail |
| hard-fail | ocsp-down | reject | OCSP unavailable, rejected by hard-fail |
| validated | ocsp-down | reject | serial listed in valid CRL (`CRL=listed`) |
| validated | crl-blocked, cache fresh | reject | serial listed (`cached, age N s`) |
| validated | crl-blocked, cache expired | reject | indeterminate (fetch failed) |

Detector expectations:

- CRITICAL R1 for each accepted revoked certificate (soft-fail under ocsp-down).
- HIGH R5 for each blocked revoked certificate (hard-fail and validated).
- No R1 or R5 for benign traffic.

---

## 5. Answer key

Values in brackets come from the reference run.

**Task 1.** `https-server` listens on 4433 and 4444. `revocation-ids` listens on UDP 5514. `tls-client` has `ca.crt`.
*Q1:* `ca.crt` is the CA certificate, the trust anchor. The client uses it to validate the server's chain.

**Task 2.** The values are in each `lab_params.txt`. *Q2:* `OCSP_TIMEOUT` sets the OCSP wait. `CRL_CACHE_TTL` sets the
cache lifetime. `IDS_REPEAT` sets the R3 threshold. Accept only answers that name the file.

**Task 3.** Expected: 20 of 20 accepted from the legitimate server, `ocsp=good`, success rate 1.0.
*Q3:* A policy that refuses everything has no false negatives, but every benign connection fails. Normal traffic is the
availability check.

**Task 4.** `ATTACK_ON condition=ocsp-down`, a DNAT rule (4433 to 4444), and a DROP rule (8888).
*Q4:* DNAT changes the destination. DROP stops the OCSP check.

**Task 5.** Reference results, 10 connections each:

| Policy | Decision | Revoked accepted | Blocked |
|---|---|---|---|
| soft-fail | accept | 10 of 10 | 0 |
| hard-fail | reject | 0 of 10 | 10 |
| validated | reject (CRL listed) | 0 of 10 | 10 |

*Q5:* Soft-fail is unsafe. Hard-fail is safe, but it blocks valid users when OCSP is down. Validated stays safe while the
CRL is reachable or cached. It also kept benign users working in the benign run.

**Task 6.** Expected: `decision=reject`, `CRL=listed`, and a note `(cached, age Ns)` with N below the lifetime. Reference
ages: 241 s, 250 s, and 259 s, against a 477 s lifetime.
*Q6:* The cache holds the last valid CRL. The age shows how old that copy is. After the lifetime, the client rejects,
because the copy may no longer be trustworthy. A cached CRL can miss a revocation that was published after the copy was
saved.

**Task 7.** Reference counts for the full run: CRITICAL R1 = 10, HIGH R5 = 30, MEDIUM R3 = 8, LOW = 0.
*Q7:* An accepted revoked certificate lets an attacker impersonate the server, so it is CRITICAL. A blocked certificate is
an attempt that the policy stopped. R3 counts failures over a window, so one slow response does not raise an alert.
Normal traffic has no revocation evidence, so it should not produce R1 or R5.

**Task 8.** Reference overall, 60 connections:

| Metric | Value |
|---|---|
| TP / FP / TN / FN | 40 / 0 / 20 / 0 |
| Precision / recall / F1 | 1.0 / 1.0 / 1.0 |
| False-positive rate | 0.0 |
| Revoked acceptance rate | 0.25 (10 of 40) |
| Valid success rate | 1.0 (20 of 20) |
| Detection latency, median | 1.0 ms |

*Q8:* Precision 1.0 means every flag was correct. Recall 1.0 means every revoked presentation was flagged. A false positive
would be a normal connection flagged as revoked, which would make the detector unusable. Soft-fail accepted the most
revoked connections (rate 1.0), because it accepts when the status is unknown.

*Q9:* The `PUBLISHED` line in `crl_publisher.log`. Reference: 17 s, with a 13 s delay. `CRL_PUBLISH_DELAY` in the crl-server
`lab_params.txt` sets the delay. The 5 s poll adds to it.

**Task 9.** Expected: all five goals Y. Sample output:

```
Student              | attack_demonstr | defense_verifie | anomaly_detecte |  cache_fallback | evaluation_comp |
kunac.begum_at_gmail |               Y |               Y |               Y |               Y |               Y |
```

**Q10.** Goals and their inputs:

| Goal | Reads from | What it needs |
|---|---|---|
| attack_demonstrated | tls-client `results/outcomes.log` | soft-fail, ocsp-down, SERVED=rogue, DECISION=accept |
| defense_verified | tls-client `outcomes.log` | hard-fail and validated rejects under ocsp-down; benign accept under normal |
| anomaly_detected | revocation-ids `alerts/alerts.jsonl` | `"rule": "R1"` or `"rule": "R5"` |
| cache_fallback | tls-client `outcomes.log` | validated, crl-blocked, rogue, reject, CRL=listed, and `(cached` |
| evaluation_completed | revocation-ids `results/metrics.json` | the text `"F1"` |

---

## 6. Automatic checks

Labtainers evaluates `instr_config/results.config` and `instr_config/goals.config`.

- A result is true when a named file in a named container contains the given text.
- A goal combines results with `and`, `or`, and `and_not`.
- `checkwork` shows the student's goals after `stoplab`. Grading uses the collected artifacts.

The assessment confirms that each step left its evidence. It does not grade the written answers. You grade those by hand.

Known issue: `checkwork` shows an empty "What is automatically assessed" description. The goals still evaluate correctly.

---

## 7. Expected results (reference run)

| Condition | Connections | TP | FP | Revoked accepted | Blocked | Median latency |
|---|---|---|---|---|---|---|
| normal | 20 | 0 | 0 | 0 | 0 | 24 ms |
| ocsp-down | 30 | 30 | 0 | 10 | 20 | about 4,028 ms |
| crl-blocked | 10 | 10 | 0 | 0 | 10 | about 8,054 ms |

Latency under attack comes from timeouts. Under ocsp-down, the client waits for OCSP (4 s). Under crl-blocked, it also waits
for the CRL, which adds another timeout.

Exposure window (reference): 17 s. Cache (reference): three outcome lines with ages 241, 250, and 259 s.

---

## 8. Limits

- Network delay and packet loss were not tested (proposal question Q3).
- Revocation happens at lab start, not during a run.
- One run per student, so the sample is small.

---

## 9. Common problems

| Problem | Likely cause | What to do |
|---|---|---|
| `rebuild` fails with a `ParameterParser` error | a parameter line is malformed | check `config/parameter.config`; each line needs five fields |
| `ca_bootstrap` says "SERIAL_BASE is not a hex number" | a placeholder was not replaced | the lab started without parameterization; run `labtainer -r` again |
| `crl_publisher` says "CRL_PUBLISH_DELAY is not a number" | same | same action |
| a service log is missing | the start hook did not run | stop the lab and start it again |
| `attack_mode.sh on` reports a permission error | the gateway lacks network administration rights | check the container privileges in the Labtainers configuration |
| `ca.crt` is missing in tls-client | the CA host was not ready | wait; the hook retries every 3 s |
| all goals False in `checkwork` | the lab was stopped before the experiments ran | run the experiments, then `stoplab` and `checkwork` |
| `analyze.py` finds no events | no decisions were recorded yet | run the experiments first |

---

## 10. What to check when grading

| Area | What to check |
|---|---|
| Reproducibility | the lab builds and starts with the steps in the student manual |
| Experiments | the expected outcome lines for each condition |
| Detection | R1 for accepted revoked connections, R5 for blocked ones, nothing for normal traffic |
| Analysis | metrics computed, and interpreted with the student's own values |
| Reasoning | answers discuss the trade-off between security and availability, the cache risk, and the evidence-based detector |
| Limitations | stated clearly, including the missing network-condition study |
