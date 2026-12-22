# TLS Certificate Revocation Anomaly: Student Lab Manual

CENG519 Network Security, term project laboratory
Lab name: `tls-revocation-anomaly`
Author: Begüm Kunaç (student 2834638)

---

## 1. What you will learn

By the end of this lab you should be able to:

1. Explain how a TLS client decides whether to trust a server certificate, and where revocation fits in.
2. Explain how OCSP and a CRL differ, and how each one fails when the network is attacked.
3. Compare three client policies (soft-fail, hard-fail, validated OCSP-CRL fallback) using measured results.
4. Explain what a revocation cache does and what risk it adds.
5. Describe an attack that redirects traffic and blocks revocation services.
6. Read detector alerts and explain their severity.
7. Calculate precision, recall, F1, and false-positive rate from an experiment.
8. Explain why a control must be tested on normal traffic as well as on attacks.

---

## 2. Background

**Certificates.** A server proves its identity with a certificate that a Certificate Authority (CA) signs. The client
trusts the CA. If the name matches and the signature checks out, the client accepts the certificate.

**Revocation.** Sometimes a certificate must be cancelled before it expires, for example when its private key is stolen.
The CA marks the serial number as revoked. The client has to check that status.

**OCSP.** The client asks a responder about one certificate and gets a signed answer: good, revoked, or unknown. The
answer is current, but the responder has to be reachable.

**CRL.** The CA publishes a signed list of revoked serial numbers. The list has a `lastUpdate` time and a `nextUpdate`
time. After `nextUpdate`, the list has expired. A client can cache the list. That is fast, but the list can go out of date.

**The decision.** When the status cannot be checked, the client has to choose. Accepting keeps users working, but a
stolen certificate may get through. Refusing is safe, but it blocks valid users. You will measure this choice.

| Policy | What it does when OCSP is unavailable |
|---|---|
| soft-fail | accept |
| hard-fail | reject |
| validated | check the CRL: reject if the serial is listed, accept if it is absent from a valid, unexpired CRL, reject otherwise |

**Detection.** The detector gets each connection's decision and its evidence, and it raises alerts. It has to decide from
the evidence alone. Nobody gives it the correct answer.

**Metrics.** Each connection has a true label (revoked or valid) and a detector result (flagged or not). Count the true
positives (TP), false positives (FP), true negatives (TN), and false negatives (FN). Then:

- precision = TP / (TP + FP)
- recall = TP / (TP + FN)
- F1 = 2 x precision x recall / (precision + recall)
- false-positive rate = FP / (FP + TN)

---

## 3. The lab

The lab runs as six containers on two networks, joined by a gateway.

```
CLIENT_NET 172.20.10.0/24                          SERVICE_NET 172.20.20.0/24
 tls-client 172.20.10.10 ---- net-gateway ----  https-server    172.20.20.10  (4433 legit, 4444 rogue)
                              .10.254 / .20.254  ocsp-server    172.20.20.20  (8888 OCSP, 8080 CA files)
                                                 crl-server     172.20.20.30  (8000 CRL)
                                                 revocation-ids 172.20.20.40  (UDP 5514 detector)
```

| Container | Your work in it |
|---|---|
| tls-client | the client, the policies, the experiments, and the normal traffic (has a terminal) |
| net-gateway | the network between the two sides, where the attack is switched on and off (has a terminal) |
| revocation-ids | the detector and the analysis (has a terminal) |
| https-server, ocsp-server, crl-server | background services (no terminal) |

Each student gets different values when the lab starts: the serial base, the OCSP timeout, the cache lifetime, the CRL
publication delay, and the detector threshold. Your values will differ from your classmates'. Write them down. Your answers
depend on them.

---

## 4. Setup (do this once)

Run these in a terminal on the Labtainers host.

1. Install the designer tools. The lab build needs them on a new host:
   ```
   cd $LABTAINER_DIR/setup_scripts
   ./update-designer.sh
   ```
   Your instructor gives you `LABTAINER_DIR`, the Labtainers root folder. This takes several minutes.

2. Copy the lab into the Labtainers `labs/` folder and make the scripts executable:
   ```
   cp -r tls-revocation-anomaly $LABTAINER_DIR/labs/
   chmod +x $LABTAINER_DIR/labs/tls-revocation-anomaly/*/_bin/fixlocal.sh
   chmod +x $LABTAINER_DIR/labs/tls-revocation-anomaly/*/*.sh
   ```

3. Add the Labtainers commands to your PATH and go to the student folder:
   ```
   export PATH="$PATH:$LABTAINER_DIR/scripts/labtainer-student/bin"
   cd $LABTAINER_DIR/scripts/labtainer-student
   ```

4. Build the lab. You only need this once, or after the lab changes:
   ```
   rebuild tls-revocation-anomaly
   ```
   Expected: six images are built with no `ERROR` lines.

5. Start the lab:
   ```
   labtainer -r tls-revocation-anomaly
   ```
   If it asks for an e-mail address, enter yours. Wait for the line `Started 6 containers, 6 completed initialization. Done.`
   Then press Enter at `Press <enter> to start the lab`. Give the services about two minutes to come up.

---

## 5. Tasks

Do the tasks in order. Keep the output of each command. Your screenshots and the result files are your evidence.
Do not edit any file in the lab. Run only the commands given here.

### Task 1: Services

Check that every service is up. Look in `~/logs` and `~/certs` inside each container. `https-server` should report that
it listens on two ports. `revocation-ids` should report that it listens on UDP. `tls-client` should have `ca.crt`.

**Question 1.** What is `ca.crt`, and why does the client need it?

### Task 2: Your values

In each container, open `~/lab_params.txt` and note the values.

**Question 2.** Which value sets how long the client waits for OCSP? Which one sets how long a cached CRL can be used?
Which one sets the detector threshold?

### Task 3: Normal traffic

In `tls-client`, run the benign traffic generator:

```
python3 traffic_generator.py --count 20 --mean-interval 3 --seed 7
```

**Question 3.** Why measure normal traffic as well as attacks? What would happen to a policy that refused every
certificate?

### Task 4: Attack with OCSP blocked

In `net-gateway`, switch the attack on and check the rules:

```
./attack_mode.sh on
./attack_mode.sh status
```

**Question 4.** The attack does two things. Which one changes where the client connects? Which one stops the client
from checking revocation?

### Task 5: Compare the three policies

In `tls-client`, run the attack experiment once for each policy. Use 10 connections and port 4433. The gateway sends that
port to the rogue server:

```
python3 experiment_runner.py --scenario attack --policy <POLICY> --condition ocsp-down --port 4433 --count 10 --interval 1
```

Replace `<POLICY>` with `soft-fail`, then `hard-fail`, then `validated`.

**Question 5.** For each policy, what did the client do with the revoked certificate? Which policies are safe, and
which one blocks valid users during an OCSP outage? Support your answer with your output.

### Task 6: Block the CRL server (cache)

Right after the `validated` run in Task 5, block the CRL server and run the validated policy again:

```
./attack_mode.sh on-crl
```
```
python3 experiment_runner.py --scenario attack --policy validated --condition crl-blocked --port 4433 --count 10 --interval 1
```

Then read the notes:

```
grep "crl-blocked" ~/results/outcomes.log | tail -n 3
```

**Question 6.** The notes say `(cached, age Ns)`. What is cached, and what does the age tell you? What happens after
the time limit? What is the risk of trusting a cached list?

Switch the attack off when you finish:
```
./attack_mode.sh off
```

### Task 7: Read the detector

In `revocation-ids`, print the alert summary:

```
python3 revocation_ids.py --report
```

| Rule | Severity | Meaning |
|---|---|---|
| R1 | CRITICAL | a revoked certificate was accepted |
| R5 | HIGH | a revoked certificate was presented and blocked |
| R2 | LOW | accepted without OCSP evidence, and the CRL does not list it |
| R3 | MEDIUM | repeated OCSP failures in a short period |
| R4 | LOW | the CRL used had expired |

**Question 7.** Why is an accepted revoked certificate worse than a blocked one? Why does R3 count repeated failures
instead of single timeouts? Why should normal traffic produce no R1 or R5 alerts?

### Task 8: Analyze

In `revocation-ids`, compute the metrics:

```
python3 analyze.py
```

**Question 8.** Using the tables, explain precision, recall, and F1 for your run. What is the false-positive rate, and
what would a false positive look like in practice? Which policy accepted the most revoked connections, and why? Use one
number from Task 3 in your answer.

**Question 9.** The exposure window is the time between a revocation and when clients can see it. Find it in
`~/logs/crl_publisher.log` in `crl-server`. What sets it? Which value in your `lab_params.txt` controls part of it?

### Task 9: Check the assessment

Stop the lab and check the automatic results:

```
stoplab tls-revocation-anomaly
checkwork tls-revocation-anomaly
```

Each goal shows True or False. A goal is True when the result files contain the required lines.

**Question 10.** Name the five goals. For each one, say which file it reads and which line it needs. If a goal is False
for you, find the missing line and explain why it is missing.

---

## 6. What to submit

1. Answers to Questions 1 to 10.
2. Screenshots of Tasks 1, 3, 4, 5, 6, 7, and 9. Each must show the command and its output.
3. The result files your instructor asks for, for example the outcome log and the metrics file.

---

## 7. If something goes wrong

| Problem | What to do |
|---|---|
| `rebuild` is not found | Check the PATH step in Section 4, step 3. |
| A service is missing from the logs | Wait a minute and check again. If it is still missing, stop the lab and run `labtainer -r` again. |
| `attack_mode.sh on` fails with a permission error | Tell your instructor. The gateway needs network administration rights. |
| A goal is False in `checkwork` | Check that the result file contains the line. Lines are written only when the matching command ran. |
| `ca.crt` is missing in `tls-client` | Wait a minute. The client downloads the CA when it starts. |

---

## 8. Stay inside the lab

All attacks stay inside this isolated lab. Do not scan, attack, or intercept any real system or anyone else's traffic.
The rogue server uses a revoked certificate that the lab creates for itself.

---

## 9. Acknowledgments

- Labtainers, developed by the Naval Postgraduate School (C3O), and its examples in the course repository.
- OpenSSL, for the certificate, OCSP, and CRL tools.
- The Python 3 standard library.
- RFC 6960 (OCSP) and RFC 5280 (X.509 and CRL), the standards behind the lab.
