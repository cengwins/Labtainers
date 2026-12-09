# DNS Tunneling Detection Lab

CENG519 Network Security · Technical report

Fevzi Fırat Tatar · 2522001

## Abstract

This project builds a five-container Labtainers exercise in which a real DNS tunnel carries a file from a workstation, through the organization's BIND resolver, to an outside authority. Students capture a window of the resolver's live query log, detect the tunnel, block its domain with a Response Policy Zone (RPZ), and verify that ordinary DNS still works. The report compares simple rules for individual queries (Method A) with an aggregate detector that scores recent traffic by client and parent domain (Method B). A short live pass of about four minutes (one run per condition) is reported. Method B alerted on the fast and medium tunnels at the tenth tunnel query and raised no benign alert, but missed a slow tunnel. Method A flagged every tunnel query and also 15% of benign queries. Every block came after part of the file had reached the attacker: 9 to 14 of 16 chunks.

## 1. Introduction

DNS is required for everyday network operation. A network that restricts clients to an approved recursive resolver gains a central place to observe requests. The same resolver can still carry question names on behalf of clients to an authority outside the trusted LAN. The exercise gives students both views of the problem: which observations justify suspicion, and what effect a resolver policy has on legitimate service.

The existing Labtainers DNS exercises provide useful patterns for configuring DNS servers and networks. This lab focuses on identifying behavior in resolver logs, comparing detection methods, and verifying response policy decisions against an ordinary control. Network topology, traffic generation, detection, policy, and assessment are bundled in a reusable exercise.

## 2. Security problem

A DNS query name can carry information meaningful to a different party. A recursive lookup sometimes forwards the complete question name to a domain's authoritative service. An operator of that authority could observe it. If an internal application used the name to convey private information, the query could violate confidentiality even while following the permitted DNS route.

Length and lexical unpredictability can support an investigation, but content delivery networks and telemetry routinely use long or apparently random labels. Repeated legitimate queries make a useful stress case. The detector's job is to surface evidence with enough context that the defender can judge or enforce a policy. The exercise evaluates that decision on the resolver's real query log while a working tunnel and ordinary background traffic share the resolver.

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

The victim runs the tunnel client as a one-shot service (`tunnel-client.service`): it sends one file when the lab starts and again whenever it is started. The tunnel server on `evil-ns` listens on port 5353; the resolver forwards the `t.<case domain>` sub-zone to it. The benign client starts its own generator during Labtainers initialization. Its everyday lookups include TXT and DNS blocklist queries, and it also exercises legitimate long labels in CDN and telemetry names. A per-student numeric identifier personalizes the case zone in both BIND configurations and in the resolver's local metadata file. The topology and the baseline A records are stable across students.

[[page]]
# Security scenario and defense

## 5. Scenario implementation

`tunnel_client.py` on `victim` reads a 315-byte secret file, splits it into 20-byte chunks, encodes each chunk in base32, and sends it as the leftmost labels of an A query: `<seq>.<total>.<session>.<checksum>.<data>.t.<case domain>`. A manifest query (sequence 0) carries the file's SHA-256, so one transfer is 17 queries, 0.25 s apart by default (`--interval`). The resolver forwards the queries to `tunnel_server.py` on `evil-ns`, which answers, reassembles the file, checks the hash, and logs one `CHUNK` line per received chunk. The client stops at the first NXDOMAIN, which is what an RPZ block returns. A fixed A record at the case authority (`probe.<case domain>`) gives the policy check a stable target that does not depend on the tunnel.

Students first observe ordinary resolution and establish a live baseline. They mark the end of the resolver's query log (`capture.sh start`), start the victim's tunnel service, and after at least 30 seconds copy everything logged since the mark (`capture.sh save`). They run the detector in batch mode on that window, identify the client and domain, and explain a per-query false positive. They block the observed domain with an RPZ rule. A final pair of DNS lookups verifies the result, and the authority's log shows how much of the file had already arrived.

## 6. Detection and response

**Method A.** Per-query checks use long labels, overall subdomain length, Shannon entropy computed over subdomain characters, digit share, and selected record types. An ordinary TXT request requires another unusual feature to trigger a flag. This method provides explainable baselines in `query-flags.log`.

**Method B.** The detector keeps a 60-second window for each client and parent domain. It awards one point each for high unique-name count, high mean length, high mean entropy, high total length of distinct subdomains, and sufficient TXT or NULL share. The default alert threshold is three points. The student's analysis of the captured window runs in batch mode and cannot modify BIND policy.

**Response.** On the resolver, `detector.service` runs the detector live on the query log with `--no-block`. It writes alerts but never changes policy. The student applies the response by hand with `sudo ./apply_block.sh <domain>` after interpreting the evidence. Automatic blocking exists only when the detector is started without `--no-block`; it then calls `apply_block.sh` once an alert has held for 5 s (`--sustain`). `apply_block.sh` stores the apex and wildcard RPZ records, reloads the zone, and records the change. BIND's policy returns NXDOMAIN for the matched case probe. The resolver retains separate handling for the three ordinary zones. Its `rpz.log` shows when a reply is rewritten.

**Automated assessment.** The verifier records an initial ordinary and case answer; checks that the captured window is part of the resolver's own query log and that the detector output belongs to it; records an alert for the case client and domain and the absence of alerts for any other client or domain; and then records observed policy enforcement and preserved ordinary resolution. Labtainers exposes six results (five verifier markers and the resolver's root-written RPZ block log) and one aggregate goal. Students can inspect their answers as well as the log-based grades.

[[page]]
# Experimental methodology

## 7. Research questions

1. How do individual-query flags compare with aggregate alerts on the live resolver log?
2. How quickly, and after how many tunnel queries, does the aggregate method alert at different tunnel pacings?
3. Does ordinary background traffic raise aggregate alerts?
4. How much of the file reaches the authority before a manual or an automatic block?

## Data collection

All data come from the running lab. `eval/live_evaluate.py run` drives the lab from the host with `docker exec`. For each run it marks the end of the resolver's query log, waits 5 s, starts `tunnel_client.py` on `victim` with a chosen pacing and session identifier, waits 5 s after the client exits, and saves the new part of the query log together with the matching parts of the live alert log, the RPZ block log, the client log, and the authority's exfil log. Three pacings are used: fast (`--interval 0.25`, the default), medium (1 s), and slow (10 s). To keep the pass short, the slow run sends the first 100 bytes of the file (5 chunks and the manifest); its queries have the same shape as the full transfer. A benign-only window records one minute with no tunnel.

Two blocking modes are measured. In manual mode the alert-only service is restarted (no state from earlier runs) and the script runs `apply_block.sh <domain>` as soon as the service writes an alert for the victim. This mimics a student with `sudo`, with a scripted reaction of about half a second, so it is a best case for a human analyst. In automatic mode a second detector instance without `--no-block` blocks by itself after its alert has held for 5 s.

This report uses a short pass of about four minutes with one run per condition (Table 1, Table 2). Every count is a parameter of the script, so a longer study uses the same commands.

## Labels and units

Every query is labelled by client address. Queries from the victim (192.168.50.10) are tunnel traffic; queries from any other client are benign. During the runs the victim sends only the tunnel, so the label is exact for these windows; it would not be on a real network. Method A is scored per query. Both methods are also scored per episode: one (client, parent domain) pair within one saved window. A method predicts a positive episode if it flags or alerts on any of its queries; repeated alerts count once. Precision, recall, F1, and false-positive rate (FPR) are computed from pooled counts. Delay is the log time from the victim's first query in the window to the first Method B alert. Leakage is the number of distinct data chunks of that run's session in the authority's log.

`live_evaluate.py score` recomputes the tables from the saved raw logs alone (`eval/live-results/raw.tar.gz`).

[[page]]
# Results

## 8. Live detector evaluation

[[results]]

Table 1. Short live pass, one window per condition (`eval/live-results/summary.csv`). Method A per query: precision, recall, FPR. Method B per episode: confusion counts, recall, FPR, and delay from the first tunnel query to the first alert. A dash is undefined.

Method B alerted on the fast and medium tunnels at the victim's tenth query, 2.3 s and 9.1 s after its first query, with a score of 3 (10 unique subdomains, mean length 64, entropy about 4.5 bits per character, volume 640). It raised no alert for any of the 16 benign episodes in the four windows. It did not alert on the slow tunnel: at 10 s pacing a 60-second window holds at most seven tunnel queries, below the unique-name (15) and volume (600) rules.

Method A flagged every tunnel query at every pacing, but also 15 of 99 benign queries (6 of 42 in the benign-only minute, FPR 0.14), mostly long hexadecimal and GUID labels under the example zones. Per episode it flagged 10 of 16 benign pairs.

[[metrics]]

Table 2. Blocking runs (`eval/live-results/leak-summary.csv`). Times are seconds after the victim's first tunnel query. Chunks received are distinct data chunks (of 16) in the authority's log before the block.

No block prevented loss. With the scripted manual reaction, the RPZ rule was in place 0.57 s (fast) and 0.66 s (medium) after the alert, when 11 and 9 of 16 chunks had reached `evil-ns`. The automatic instance blocked 5.3 s after its alert, when 14 of 16 chunks had arrived. In every blocked run the client stopped at the next query with NXDOMAIN and the file was not completed.

## Supplementary idle log and policy verification

Before the rebuild used for the pass, the same lab ran for 84 minutes with only background traffic and one boot-time tunnel run (3,216 queries, kept in `eval/live-results/idle-before-rebuild.tar.gz`). The detector produced one window alert, for the tunnel, and none for benign traffic; Method A flagged 552 of 3,199 benign queries (17.3%).

In the student flow the baseline returned NOERROR for both the ordinary name and the case probe. After `apply_block.sh` the probe returned NXDOMAIN, `www.example.com` still returned NOERROR and 10.0.0.101, and `blocks.log` recorded the block. `gradelab` results for that run and for the fixtures are given in the instructor guide and `testsets/labs/dns-tunnel`.

# Discussion and reproducibility

## 9. Limitations and interpretation

**Sample size.** The reported pass has one run per condition, a one-minute benign-only window, and one lab instance. It shows behavior, not accuracy: no rate in Table 1 or Table 2 has a meaningful confidence interval, and the delay standard deviations are undefined. The runs are short and the slow condition sends a shortened file. A longer study with the same script is needed before quoting rates.

**Traffic and labels.** The benign traffic comes from the lab's own generator, so its mix and rate are design choices; real enterprise DNS is larger and more varied. A real burst of many unique long names in one zone (for example a CDN prefetch) can meet the same aggregate rules as a tunnel. Labels by client address are exact here only because the victim sends nothing but the tunnel during a run. There is one topology, one tunnel implementation, and A records only.

**Detection.** The aggregate method misses a tunnel paced at 10 s, so low-and-slow exfiltration evades it at the default thresholds. Method A catches every tunnel query but flags about one benign query in six, which makes automatic action on it unsuitable. Parent domains use the last two labels because the exercise uses simple test zones; real public suffixes need explicit treatment. The query log has no response codes, so the planned NXDOMAIN ratio is not used.

**Response.** Blocking reacts after data has left. Even a near-instant scripted reaction let 9 to 11 of 16 chunks through, and a human analyst is slower. The automatic instance waits for its 5 s sustain time and checks it only when a new query arrives. A default fast transfer lasts about 4 s and alerts after 2.3 s (Table 1), so it ends before the sustain time can pass. This is one reason the lab keeps live detection alert-only and leaves the block to the student. The automated assessment is a convenience for honest runs: the student holds `sudo` and can edit the evidence files.

## 10. Conclusion

The lab gives students a reproducible way to find a working DNS tunnel in a real resolver log and to test a scoped resolver defense against an ordinary control. On the live traffic, aggregate scoring alerted on fast and medium tunnels without benign alerts, while the slow tunnel and the data lost before every block show its limits. The comparison with per-query rules shows why context across queries matters for an automatic response.

## Reproduction and references

- Build the lab with `rebuild dns-tunnel` and follow the student manual. The instructor guide lists the expected outputs and explains assessment collection.
- With the lab running, run `python3 labs/dns-tunnel/eval/live_evaluate.py run DIR` and then `score DIR` (see `eval/README.md`). The checked-in `eval/live-results` holds the raw logs and CSVs of the pass in this report.
- Naval Postgraduate School, [Labtainers](https://nps.edu/web/c3o/labtainers) and its linked Lab Designer User Guide.
- Internet Systems Consortium, [BIND 9 Administrator Reference Manual](https://bind9.readthedocs.io/en/stable/reference.html), response-policy zone behavior and BIND logging.
