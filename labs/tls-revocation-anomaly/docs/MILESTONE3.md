# Milestone 3 Documentation: TLS Certificate Revocation Anomaly Lab

Student: Begüm Kunaç (2834638)
Lab: `tls-revocation-anomaly` (Labtainers, course repository fork)
Branch: `project/2834638-tls-revocation-anomaly`

This document describes the complete laboratory at Milestone 3 (final technical version). It covers the
architecture, the attack and benign traffic, the detection and defense design, the parameterization, the
automated assessment, the experimental methodology and results, and the known limitations.
The Milestone 2 document (`report1-inital-tasks.md`) is kept separately and describes the earlier prototype.

---

## 1. Summary

The laboratory shows how a TLS client's revocation policy decides whether a revoked certificate is accepted.
An attacker-controlled gateway redirects a client's HTTPS connection to a rogue server that presents a revoked
certificate, and it blocks the revocation services (OCSP, and optionally the CRL server). Three policies are
compared: soft-fail (the vulnerable baseline), hard-fail, and validated OCSP-CRL fallback with a CRL cache.
A detector watches each connection decision and raises alerts. An evaluation script computes the metrics.
Benign traffic runs alongside the attack, so false positives can be measured.

Milestone 3 status:

| Requirement (milestone3.txt) | Status |
|---|---|
| Builds and runs reproducibly with `rebuild <lab-name>` | Built and run from a clean image set (images removed, rebuilt, started) |
| Attack or abnormal behavior and realistic benign traffic | Done: four attack conditions and a benign traffic generator |
| Detection/defense with student-developed code | Done: `revocation_checker.py`, `experiment_runner.py`, `traffic_generator.py`, `revocation_ids.py`, `analyze.py`, `attack_mode.sh` |
| At least three objectives assessed automatically | Done: five goals (`instr_config/goals.config`), all True in the run |
| Parameterization implemented | Done: five per-student values (`config/parameter.config`) |
| Experimental evaluation completed | Done: confusion matrix, precision, recall, F1, latency, overhead, exposure window |

---

## 2. Architecture

### 2.1 Topology

```
CLIENT_NET 172.20.10.0/24                         SERVICE_NET 172.20.20.0/24
 tls-client       172.20.10.10 ---- net-gateway ----  https-server   172.20.20.10  TCP 4433 legit, 4444 rogue
                              .10.254 / .20.254      ocsp-server   172.20.20.20  OCSP 8888, CA export 8080
                                                     crl-server    172.20.20.30  CRL 8000
                                                     revocation-ids 172.20.20.40  UDP 5514
```

Each client packet to the service network crosses `net-gateway`, where the attack is applied.
Containers with `TERMINALS 0` in `start.config` run as services. `tls-client`, `net-gateway`, and
`revocation-ids` have terminals.

### 2.2 Containers and roles

| Container | Role | Services and ports |
|---|---|---|
| `tls-client` | Benign traffic, attack runs, revocation policies | none (client) |
| `net-gateway` | Attacker switch (iptables) | routes between the two networks |
| `https-server` | Legitimate and rogue HTTPS endpoints | TCP 4433 (legit certificate), TCP 4444 (rogue certificate) |
| `ocsp-server` | Lab CA, OCSP responder, certificate export | OCSP TCP 8888, export TCP 8080 |
| `crl-server` | CRL distribution with publication delay | HTTP TCP 8000 |
| `revocation-ids` | Detector and evaluation | UDP 5514 |

### 2.3 Trust and key material

- The CA, all certificates, and all keys are generated at lab start by `ca_bootstrap.sh`. Nothing is stored
  in the repository. Generated files live under `~/pki` (ocsp-server) and `~/certs` (other containers).
- The legitimate certificate has serial `SERIAL_BASE` and the rogue certificate has `SERIAL_BASE + 1`
  (hexadecimal). The rogue certificate is revoked at lab start (reason keyCompromise).
- The client trusts only the lab CA (`~/certs/ca.crt`) and checks the hostname `shop.lab.test`.

---

## 3. Attack

The attacker controls the gateway and the rogue HTTPS endpoint. The attacker has a revoked certificate and
its private key (assumption in the Milestone 1 proposal).

| Condition | Gateway command | Effect |
|---|---|---|
| `ocsp-down` | `attack_mode.sh on` | Client HTTPS to 172.20.20.10:4433 is redirected to the rogue port 4444. Client OCSP to 8888 is dropped. |
| `crl-blocked` | `attack_mode.sh on-crl` | As `ocsp-down`, and client CRL requests to 8000 are also dropped. |
| off | `attack_mode.sh off` | All lab rules are removed. |

Every change is logged with a UTC timestamp to `~/logs/attack_ground_truth.log`. The rules carry the comment
tag `tls-revocation-lab`, so they can be removed without touching other rules.

The attack is only active while the rules are present. Benign runs must be made while the attack is off.

---

## 4. Benign traffic

`tls-client/traffic_generator.py` models normal use of the legitimate site:

- Connections at random intervals. The gap is exponentially distributed with the mean given by
  `--mean-interval`, from a seeded generator (`--seed`), so a seed gives the same sequence each time.
- Each connection uses the validated policy. OCSP is good for the legitimate certificate, so no CRL check is needed.
- A failed connection is retried up to `--retries` times, with an exponential backoff (2, 4 seconds).
- Every connection is recorded to `~/results/benign_traffic.jsonl` and `~/results/outcomes.log`, and sent to the detector.

Benign traffic in the run: 20 connections, 20 accepted, success rate 1.0.

---

## 5. Detection and defense design

### 5.1 Defense: revocation policies (`tls-client/revocation_checker.py`)

| Policy | OCSP good | OCSP revoked | OCSP unavailable |
|---|---|---|---|
| soft-fail (vulnerable baseline) | accept | reject | accept |
| hard-fail | accept | reject | reject |
| validated OCSP-CRL fallback | accept | reject | fetch CRL: listed → reject; absent from a valid, unexpired CRL → accept; invalid, expired, or unreachable → reject |

Details of the validated policy:

- The CRL signature is verified against the lab CA (`openssl crl -CAfile`). Its `nextUpdate` date is checked.
- A reachable, valid CRL is cached (`~/crl-cache/crl.pem`).
- If the CRL server is unreachable, the cached copy is used only for `CRL_CACHE_TTL` seconds after it was written.
  The outcome note records this as `(cached, age Ns)`. After the TTL, the policy rejects (indeterminate).

The cache models a real trade-off: a cached CRL can be valid and still miss a newer revocation. This is the
exposure risk the Milestone 1 proposal asked us to measure.

### 5.2 Detection: rules (`revocation-ids/revocation_ids.py`)

A revoked certificate is "presented" when OCSP answers revoked, or when OCSP is unavailable and the CRL lists
the serial. The detector checks this for every connection, whatever the policy decided.

| Rule | Severity | Trigger |
|---|---|---|
| R1 | CRITICAL | A revoked certificate was presented and accepted (unsafe acceptance) |
| R5 | HIGH | A revoked certificate was presented and blocked (blocked attempt) |
| R2 | LOW | Accepted without OCSP evidence, and the CRL does not list the serial |
| R3 | MEDIUM | `IDS_REPEAT` OCSP status failures within 60 seconds (single timeouts do not alert) |
| R4 | LOW | The CRL used for the decision had expired |

The detector never uses the evaluation labels `truth` or `served_by`. These are written only for scoring.
The events file records each event's verdict, including `flagged` (R1 or R5 raised). Analysis uses `flagged`
against `truth`.

### 5.3 Why the detector flags blocked attempts

A blocked revoked connection is still an attack attempt, and the operator needs to know about it. Milestone 2
flagged only accepted revoked certificates. Milestone 3 separates unsafe acceptance (R1) from blocked attempts (R5),
so detection quality can be measured independently of the policy's decision.

---

## 6. Parameterization

Labtainers replaces five tokens when the lab starts. The values in `config/parameter.config` define the range.

| Parameter | Container file | Range in config | Observed in this run | Effect |
|---|---|---|---|---|
| `SERIAL_BASE` (hex) | `ocsp-server/lab_params.txt` | 1000–8000 | 1929 | First certificate serial |
| `OCSP_TIMEOUT` (s) | `tls-client/lab_params.txt` | 1–3 | 4 | How long OCSP is waited for |
| `CRL_CACHE_TTL` (s) | `tls-client/lab_params.txt` | 120–600 | 477 | Lifetime of the cached CRL |
| `CRL_PUBLISH_DELAY` (s) | `crl-server/lab_params.txt` | 0–30 | 13 | Delay before a new CRL is served |
| `IDS_REPEAT` | `revocation-ids/lab_params.txt` | 2–4 | 5 | OCSP failures that raise R3 |

Labtainers draws each value between the lower bound and the upper bound + 1 (from
`ParameterParser.py`, `compatRandInt`). So the upper value can appear once more than the range written,
which explains the values 4 and 5 above. The documentation in `docs/read_first.txt` states the actual ranges.

Each student gets different values, so answers cannot be copied between students.

---

## 7. Automated assessment

Labtainers reads the results defined in `instr_config/results.config`. A result is True when a file in a
container contains a given text (`CONTAINS`). Goals in `instr_config/goals.config` combine results with
`and`, `or`, and `and_not`.

| Goal | Definition | Meaning |
|---|---|---|
| `attack_demonstrated` | soft-fail accepts the revoked certificate under `ocsp-down` | The vulnerability can be shown |
| `defense_verified` | hard-fail and validated reject it, and benign HTTPS succeeds | The defense works, and benign use is not broken |
| `anomaly_detected` | the detector raised R1 or R5 | The IDS flags the revoked certificate |
| `cache_fallback` | with the CRL blocked, validated uses the cached CRL and rejects | The cache behaves as designed |
| `evaluation_completed` | the metrics file exists | The experiment was analyzed |

Sample output (`checkwork tls-revocation-anomaly`, run in the Labtainers container after `stoplab`):

```
Labname tls-revocation-anomaly

Student              | attack_demonstr | defense_verifie | anomaly_detecte |  cache_fallback | evaluation_comp |
==================== | =============== | =============== | =============== | =============== | =============== |
kunac.begum_at_gmail |               Y |               Y |               Y |               Y |               Y |
```

---

## 8. Experimental methodology

The experiment was run once on a clean start of the six lab containers, in this order:

| Step | Condition | Command (summary) | Runs |
|---|---|---|---|
| 1 | benign, normal | `traffic_generator.py --count 20 --seed 7` | 20 |
| 2 | attack, `ocsp-down` | soft-fail, hard-fail, validated | 10 each |
| 3 | attack, `crl-blocked` | validated, within the cache TTL | 10 |

Metrics:

- Positive class: the connection presented a revoked certificate (ground truth from the served page).
- Predicted positive: the detector raised R1 or R5.
- TP, FP, TN, FN; precision, recall, F1; false-positive rate.
- Revoked acceptance rate, valid success rate, blocked revoked count.
- Detection latency: detector time minus client event time.
- Connection latency, handshake time, and OCSP check time: overhead.
- Exposure window: CRL `lastUpdate` to publication time, from the CRL server log.

---

## 9. Results

### 9.1 Overall (60 connections: 20 benign, 40 attack)

| Metric | Value |
|---|---|
| TP / FP / TN / FN | 40 / 0 / 20 / 0 |
| Precision / recall / F1 | 1.0 / 1.0 / 1.0 |
| False-positive rate | 0.0 |
| Revoked connections accepted | 10 of 40 (rate 0.25) |
| Revoked connections blocked | 30 |
| Valid connections succeeded | 20 of 20 (rate 1.0) |
| Detection latency, median / p95 | 1.0 ms / 2.0 ms |

### 9.2 By policy

| Policy | Connections | Revoked accepted | Blocked | Valid success | Connection latency (median) |
|---|---|---|---|---|---|
| soft-fail | 10 | 10 (rate 1.0) | 0 | n/a | 4027 ms |
| hard-fail | 10 | 0 (rate 0.0) | 10 | n/a | 4025 ms |
| validated | 40 | 0 (rate 0.0) | 20 | 1.0 | 38 ms |

### 9.3 By condition

| Condition | Connections | TP | FP | Revoked accepted | Blocked | Connection latency (median) |
|---|---|---|---|---|---|---|
| normal (benign) | 20 | 0 | 0 | 0 | 0 | 24 ms |
| ocsp-down | 30 | 30 | 0 | 10 | 20 | 4028 ms |
| crl-blocked | 10 | 10 | 0 | 0 | 10 | 8054 ms |

The `ocsp-down` and `crl-blocked` latencies are dominated by the OCSP timeout (4 s for this student).

### 9.4 Detector alerts

| Alert | Count | Source |
|---|---|---|
| CRITICAL R1 | 10 | soft-fail accepted revoked certificates |
| HIGH R5 | 30 | blocked revoked presentations (hard-fail, validated, crl-blocked) |
| MEDIUM R3 | 8 | bursts of OCSP failures (threshold 5) |
| LOW R2, R4 | 0 | none in this run |

Benign connections raised no R1 or R5 alerts.

### 9.5 Cache behavior

With the CRL server blocked, validated used the cached CRL. The outcome notes show:

```
... CRL=listed NOTE=Dec 13 18:44:22 2026 GMT (cached, age 241s)
... CRL=listed NOTE=Dec 13 18:44:22 2026 GMT (cached, age 250s)
... CRL=listed NOTE=Dec 13 18:44:22 2026 GMT (cached, age 259s)
```

The cache age (241–259 s) is below the lifetime (477 s), so the cached list was used. Had the cache expired,
the note would show `fetch failed` and the policy would reject as indeterminate.

### 9.6 Revocation exposure window

From the CRL server log:

```
2026-12-06T18:44:22Z REVOKED serial=192A (rogue)   [ocsp-server: ca_events.log]
2026-12-06T18:44:22Z CRL_ISSUED                     [ocsp-server: ca_events.log]
2026-12-06T18:44:39Z PUBLISHED lastupdate=18:44:22Z published=18:44:39Z exposure_s=17 delay_s=13
```

Exposure window: 17 seconds (publication delay 13 s, plus the 5 s poll interval and processing).
During this window, a newly revoked certificate would still be accepted by a client that relies on the CRL.

---

## 10. Discussion

- **Soft-fail** accepted all 10 revoked connections under OCSP blocking. The detector flagged all 10 as CRITICAL.
  This is the vulnerability the lab is designed to show.
- **Hard-fail** blocked all revoked connections, but it also blocks legitimate users whenever OCSP is down.
  The lab does not measure that cost, because the benign traffic ran with OCSP available.
- **Validated** blocked the revoked connections with the CRL, and it kept valid connections working. Its
  median connection latency for valid traffic was 24 ms, close to the benign baseline.
- **Cache fallback:** when the CRL server was blocked, the cached CRL kept the policy working. The price is
  the exposure risk: a revocation published after the cache was written would not be seen until the TTL ended.
- **Detector:** precision and recall were both 1.0 in this run. The benign traffic produced no false positives,
  and every revoked presentation was flagged.

---

## 11. Known limitations

- **Revocation timing:** the revocation happens at lab start. The lab does not revoke a certificate during an
  experiment, so the exposure window is measured from the CRL publication delay, not from a live revocation.
- **Expired CRL:** the code handles an expired CRL (R4, and rejection in validated), but no scenario runs it,
  and it is not part of the assessment.
- **Detector cache:** the detector keeps its own CRL cache (default 300 s, not parameterized). It can flag a
  connection that the client rejected because its own cache expired.
- **Single run:** the evaluation was run once per student, with fixed sample sizes (10 per attack
  condition, 20 benign). Confidence intervals are not computed.
- **Key distribution:** the rogue key is served to the HTTPS server over plain HTTP inside the isolated lab.
  This is a simplification and should not be copied into a real service.
- **Labtainers behavior:** the parameter range rule (upper bound + 1) was confirmed from the Labtainers source.
  The `and` operator, the `checkwork` output, and the `on-crl` rule were confirmed by the run.
- **Traffic model:** benign traffic is a seeded random-gap model, not measured user behavior.

---

## 12. Reproduction

Follow `docs/read_first.txt`. In short:

1. Start the Labtainers host.
2. Copy the lab into `labs/` and make the scripts executable.
3. `rebuild tls-revocation-anomaly`, then `labtainer -r tls-revocation-anomaly`.
4. Run the experiment steps in `docs/read_first.txt` (benign, attack, CRL-blocked, detector, analysis).
5. `stoplab tls-revocation-anomaly`, then `checkwork tls-revocation-anomaly`.

---

## 13. Evidence

Evidence collected from the run (not committed to git; kept as supporting material for the report):

| File | Content |
|---|---|
| `tls-client_outcomes.log` | One line per connection (scenario, condition, policy, decision, CRL note) |
| `tls-client_benign_traffic.jsonl` | Benign connection records |
| `tls-client_lab_params.txt` | Per-student values used in this run |
| `ids_alerts.jsonl` | Every alert (R1, R5, R3) |
| `ids_events.jsonl` | Verdict for each event |
| `ids_metrics.json` | Final metrics |
| `crl_publisher.log` | CRL publication and exposure lines |
| `ca_events.log` | Revocation and CRL issue times |
| `attack_ground_truth.log` | Attack on and off times |

Screenshots S00–S11 follow the run guide steps (see the run guide and the evidence folder).

---

## 14. Files for the commit

See `docs/CODE_GUIDE.md`, section "Commit list", for every file and folder to commit.
