# DNS Tunneling Detection Lab

CENG519 Network Security · Technical report

Fevzi Fırat Tatar · 2522001

## Abstract

This project builds a five-container Labtainers exercise for detecting abnormal DNS query patterns and verifying a resolver-side response policy. It compares simple rules for individual queries with an aggregate detector that scores recent traffic by client and parent domain. A 25-run synthetic evaluation showed that the aggregate detector identified all ten mixed episodes and generated no routine benign alerts. It missed all five sparse episodes and falsely alerted on a benign domain in each of the five burst tests. Live checks established that BIND rewrote a fixed case probe to NXDOMAIN while an ordinary DNS lookup continued to resolve.

## 1. Introduction

DNS is required for everyday network operation. A network that restricts clients to an approved recursive resolver gains a central place to observe requests. The same resolver can still carry question names on behalf of clients to an authority outside the trusted LAN. The exercise gives students both views of the problem: which observations justify suspicion, and what effect a resolver policy has on legitimate service.

The existing Labtainers DNS exercises provide useful patterns for configuring DNS servers and networks. This lab focuses on identifying behavior in resolver logs, comparing detection methods, and verifying response policy decisions against an ordinary control. Network topology, traffic generation, detection, policy, and assessment are bundled in a reusable exercise.

## 2. Security problem

A DNS query name can carry information meaningful to a different party. A recursive lookup sometimes forwards the complete question name to a domain's authoritative service. An operator of that authority could observe it. If an internal application used the name to convey private information, the query could violate confidentiality even while following the permitted DNS route.

Length and lexical unpredictability can support an investigation, but content delivery networks and telemetry routinely use long or apparently random labels. Repeated legitimate queries make a useful stress case. The detector's job is to surface evidence with enough context that the defender can judge or enforce a policy. The exercise evaluates that decision using offline observations and a separate live resolver-policy check.

[[page]]
# Threat model and architecture

## 3. Threat model

**Protected system.** Two internal clients use the same recursive DNS resolver. The network policy permits DNS to that resolver and does not provide a direct route from the LAN to the authorities.

**Modeled adversary.** A process on an internal workstation can initiate ordinary DNS queries. A separate authority is under the control of an operator outside the LAN. The modeled objective is unauthorized disclosure through the DNS path. The adversary has no administrative access to the resolver.

**Defender.** The defender can read client addresses, query names, record types, and timestamps from BIND. The defender controls the recursive service and its Response Policy Zone. The logged metadata does not include response codes, and the lab uses plain DNS with isolated local zones.

## 4. Laboratory architecture

```
LAN 192.168.50.0/24           WAN 10.0.0.0/24

victim         .10  --+                     +-- evil-ns .10
                      +-- resolver .2 / .2 --+
benign-client  .11  --+                     +-- auth-ns .20
```

The resolver answers client queries on 192.168.50.2 and reaches the authorities from 10.0.0.2. BIND static-stub declarations map the case zone to `evil-ns` and the three example zones to `auth-ns`. An empty root zone handles names outside these declarations. LAN clients have no default route and the resolver disables LAN-to-WAN forwarding at the IP layer. The separate authorities make it possible to distinguish case policy effects from disruption to the ordinary zones.

The benign client starts its own generator during Labtainers initialization. Its everyday lookups include TXT and DNS blocklist queries, and it also exercises legitimate long labels in CDN and telemetry names. A per-student numeric identifier personalizes the case zone in both BIND configurations and in the resolver's local metadata file. The topology and the baseline A records are stable across students.

[[page]]
# Security scenario and defense

## 5. Scenario implementation

The initial proposal described a live file-transfer scenario. The implemented exercise uses a seeded fixture to represent suspicious DNS observations. It writes BIND-formatted question lines and a companion CSV with timestamps, names, types, clients, and ground-truth labels. The assigned case record is a fixed A reply on the separate authority. The trace represents one aspect of tunneling that can be studied from question logs. The live record gives the policy phase a stable, independently defined target.

Students first observe ordinary resolution and establish a live baseline. They then analyze a mixed trace, identify the case client and domain, and explain a false positive from the per-query detector. They use the observed domain to apply an RPZ rule. A final pair of DNS lookups verifies the result.

## 6. Detection and response

**Method A.** Per-query checks use long labels, overall subdomain length, Shannon entropy computed over subdomain characters, digit share, and selected record types. An ordinary TXT request requires another unusual feature to trigger a flag. This method provides explainable baselines in `query-flags.log`.

**Method B.** The detector keeps a 60-second window for each client and parent domain. It awards one point each for high unique-name count, high mean length, high mean entropy, high total length of distinct subdomains, and sufficient TXT or NULL share. The default alert threshold is three points. The phase of the exercise that scores saved traces runs in batch mode and cannot modify BIND policy.

**Response.** On the resolver, `detector.service` runs the detector live on the query log with `--no-block`. It writes alerts but never changes policy. The student applies the response by hand with `sudo ./apply_block.sh <domain>` after interpreting the evidence. Automatic blocking exists only when the detector is started without `--no-block`; it then calls `apply_block.sh` once an alert has held for 5 s (`--sustain`). `apply_block.sh` stores the apex and wildcard RPZ records, reloads the zone, and records the change. BIND's policy returns NXDOMAIN for the matched case probe. The resolver retains separate handling for the three ordinary zones. Its `rpz.log` shows when a reply is rewritten.

**Automated assessment.** The verifier records an initial ordinary and case answer, evidence for the assigned case alert, the absence of benign alerts in the mixed trace, observed policy enforcement, and preserved ordinary resolution. Labtainers exposes six results (five verifier markers and the resolver's root-written RPZ block log) and one aggregate goal. Students can inspect their answers as well as the log-based grades.

[[page]]
# Experimental methodology

## 7. Research questions

1. How do individual-query flags compare with aggregate alerts in mixed DNS logs?
2. How quickly does the aggregate method first alert on detected cases?
3. What errors appear when observations are sparse or legitimate DNS activity becomes intense?
4. Can BIND enforce a case-domain policy while preserving resolution of a named control?

## Dataset and repetitions

The evaluation runs 25 fixtures generated from five scenario classes and seeds 519 through 523. Every class includes ordinary queries across three benign parent domains. The baseline contains only that background. Two mixed classes add a case episode with A or TXT observations. A sparse class represents widely separated suspicious observations. Benign stress adds a burst of unique legitimate CDN-style names. Each fixture is reproducible from its seed.

## Unit of measurement

At query level, Method A makes one decision per timestamp, client, name, and type. At episode level, the unit is one client and parent-domain pair over a fixture. The episode label comes from the ground truth. A method predicts a positive episode if it emits any flag or alert for the corresponding pair. Counting the episode once prevents repeated alert lines for the same incident from inflating the number of detections.

The aggregate detector still uses its normal sliding window. The episode only defines how predictions are summarized. True positive and false positive count detected signal and benign episodes respectively. True negative and false negative count benign and signal episodes that did not trigger a prediction. FPR is FP divided by all benign units. Precision is TP divided by all predicted positive units. Recall is TP divided by all actual positive units. F1 is the harmonic mean of precision and recall when defined. Results pool like units across the five independent fixtures in each scenario.

Delay is the trace time from the first positive observation to the first alert for the corresponding episode. Delay statistics include detected episodes. An undetected episode contributes to the false negative count. The fixed probe verifies DNS reply status before and after a policy update and the ordinary control checks collateral service impact on one measured name.

[[page]]
# Results

## 8. Offline detector evaluation

[[results]]

Table 1. Pooled episode-level confusion counts over five runs per scenario. An episode is positive for Method A on any query flag and for Method B on any aggregate alert.

[[metrics]]

Table 2. Pooled metrics from `eval/results/summary.csv`: Method A query-level FPR, episode-level P, R, F1, and FPR, and Method B mean first-alert delay (s). A dash is undefined.

In both mixed conditions Method B reached precision, recall, and F1 of 1.00. Method A found every positive but flagged 10 of 15 benign episodes (precision 0.33, F1 0.50) and 165 of 600 benign background queries (27.5%) per condition.

Method B first alerted after 12.0 seconds for mixed A and 4.0 seconds for mixed TXT observations (SD 0.0 s over five detections; timing is fixed per condition). The TXT/NULL component explains the earlier TXT alert.

Method B missed all five sparse episodes and raised five false positives across 15 benign-stress episodes (FPR 33.3%). Legitimate name variety can meet the same aggregate criteria.

## Live DNS policy verification and grading

Two earlier Docker builds with different student identities and case domains passed the verifier checks.

The final configuration was rerun on one instance (case zone `sync-cdn-692032.test`). The baseline returned NOERROR for both the ordinary name and the case probe. The mixed trace gave 160 queries, 74 Method A flags, and 3 Method B alerts, all for the case client and domain; the first alert scored 3 (13 unique subdomains, mean length 48.0, entropy 4.61, volume 624). After `apply_block.sh`, the probe returned NXDOMAIN, the ordinary name still resolved, and `blocks.log` recorded the BLOCK. `gradelab` passed all six results and `lab_complete`; a fixture with all five markers but no block log fails it.

The lab also contains a DNS tunnel client on `victim` and its authority on `evil-ns`. A default run (16 data chunks and a manifest as A queries, 0.25 s apart) raised a live alert from the alert-only service for the case client and domain (score 3; 10 unique subdomains, mean length 64.0, entropy 4.64, volume 640), and no block followed, as configured. A second detector instance with blocking enabled, with the client paced at `--interval 1.0`, blocked the case domain after the alert had held 5.0 s. The manifest and 14 of 16 data chunks had already been answered; the client stopped with NXDOMAIN at chunk 15, and the ordinary name still resolved.

# Discussion and reproducibility

## 9. Limitations and interpretation

The seeded inputs exercise the detector in a controlled environment. A hit rate on these fixtures describes the behavior of this implementation on the chosen conditions. It does not estimate prevalence or accuracy on enterprise traffic. The benign stress scenario is particularly relevant to the response policy. The alert logic attributes a pattern to one client, while a domain rule affects every client that uses the resolver.

The aggregate method misses the sparse positive episodes because the available evidence within the moving window is insufficient to reach the scoring threshold. It raised no alert in any of the five sparse runs, so a low-and-slow tunnel evades it. The benign-stress false alerts come from 40-character hexadecimal CDN labels, which meet the count, length, entropy, and volume rules just as tunnel data does. The comparison also shows why a per-query flag can still help an analyst inspect isolated events. High query-level flag volume makes automatic action based on those flags unsuitable for this experiment's ordinary background.

Parent domains use the last two labels because the exercise operates under simple test zones. Real public suffixes and internal naming conventions would need explicit treatment. The query log supplies no response codes, so the planned NXDOMAIN ratio is not used. The features also include a digit share but no hexadecimal-character ratio, and the label count is computed but not scored.

Automatic blocking reacts after data has left. The default tunnel client finishes in about 4 s, less than the 5 s sustain time, and the detector checks the sustain time only when a new query from that client arrives. With blocking enabled, a default run therefore completes before any block. In the paced live test, 14 of 16 data chunks passed before the block. Automatic blocking limits further loss but does not prevent the first transfer. This is one reason the lab keeps live detection alert-only and leaves the block to the student. The fixture never transfers data. Therefore the report measures first-alert delay and resolver responses without estimating bytes disclosed. Measuring delivery to an authority would require separate instrumentation and evidence tied to the specific query.

## 10. Conclusion

The lab gives students a reproducible method for inspecting abnormal DNS observations and testing a resolver defense. Aggregate scoring produced clean alerts for the mixed fixtures, while sparse observations and legitimate bursts exposed different failure modes. The live check demonstrates how to verify a scoped response and retest an ordinary name.

## Reproduction and references

- Build the lab with `rebuild dns-tunnel` and follow the student manual. The instructor guide lists the expected outputs and explains assessment collection.
- Run `python3 labs/dns-tunnel/eval/evaluate.py /path/to/new-output`. The checked-in CSVs retain per-run and pooled counts. The bundled first mixed fixture includes the original query input and labels.
- Naval Postgraduate School, [Labtainers](https://nps.edu/web/c3o/labtainers) and its linked Lab Designer User Guide.
- Internet Systems Consortium, [BIND 9 Administrator Reference Manual](https://bind9.readthedocs.io/en/stable/reference.html), response-policy zone behavior and BIND logging.
