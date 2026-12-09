# Instructor guide

The CENG519 lab teaches a defender to interpret a DNS detector alert and verify a resolver-side Response Policy Zone (RPZ) block. Labeled synthetic DNS logs represent the suspicious behavior. The live check uses a fixed A record at the case authority. The submitted proposal described a live file-transfer scenario. This lab evaluates the defensive workflow with offline observations and live policy checks.

## Architecture and threat model

An internal workstation may use only the organization's recursive DNS service. An operator of a separate DNS zone could observe question names that the resolver forwards. The defender has resolver query timestamps, clients, names, and record types. The security property at risk is confidentiality. The configured BIND query log records question metadata.

- `victim` (192.168.50.10) demonstrates ordinary LAN resolution.
- `benign-client` (192.168.50.11) supplies benign background DNS, including CDN-like labels.
- `resolver` (192.168.50.2 and 10.0.0.2) runs BIND, the detector, and RPZ.
- `evil-ns` (10.0.0.10) serves the assigned case zone.
- `auth-ns` (10.0.0.20) serves the example zones and legitimate hard negatives.

Labtainers replaces a case identifier before `fixlocal.sh` runs. The same value appears in the two BIND declarations and in `case-domain.txt` on `victim` and `evil-ns`. The resolver keeps its own copy in `.zone-assignment` (a hidden dotfile, not `case-domain.txt`) so the student analyzing the resolver is not simply handed the answer under an obvious name; the assigned domain itself is also not called "case-<id>" but something CDN-like (e.g. `sync-cdn-<id>.test`), so neither the filename nor the domain text gives away which traffic is malicious — the student has to find it from behavior (volume, length, entropy), the same way the detector does. The clients use fixed addresses and no default gateway. The resolver uses an internal empty root zone and disables LAN-to-WAN packet forwarding.

## Reference procedure and demo

From the host, run `rebuild dns-tunnel`. On `victim`, show `dig www.example.com A +noall +comments +answer`. Switch to `resolver` and run:

```sh
cd ~
python3 lab_check.py baseline
python3 make_trace.py --output trace
python3 detector.py --batch --file trace/queries.txt --log-dir analysis
head -n 1 analysis/alerts.log
python3 lab_check.py analysis trace analysis
sudo ./apply_block.sh "$(cat .zone-assignment)"
python3 lab_check.py verify
```

The first aggregate alert in the default mixed trace identifies 192.168.50.10 and the assigned case domain at 00:00:32.500 UTC, 12 seconds after the first signal record. The resolver returns NXDOMAIN for the case probe while `www.example.com` returns NOERROR and 10.0.0.101. Explain the two results, then end with `stoplab dns-tunnel` on the host.

## Expected attack behavior (live tunnel)

The offline trace and the demo above drive assessment. A live DNS tunnel is a separate, student-written component (the client on `victim` and the server on `evil-ns`). This section records what that live tunnel is expected to produce so the detector's live response can be interpreted.

A working tunnel client reads a local secret, encodes it, and places the encoded data in the labels of query names under the assigned case domain, one chunk per query (A records by default; TXT or NULL are an alternative). Because every query must carry new data, a short burst produces **many distinct, long, high-entropy subdomains under one parent domain, all from one client** (192.168.50.10). Each query is sent to the resolver (192.168.50.2), so it is written to `/var/log/named/queries.log`, which is what the detector reads. The authoritative side on `evil-ns` answers the queries and reassembles the secret.

In the resolver query log this looks like the synthetic signal rows of the mixed trace: the same client, the same parent domain, subdomains near 48 characters with entropy above 3.5 bits per character, and tens of unique names within a 60-second window. Method B scores such a window at or above the alert threshold and emits an `alerts.log` line for `(192.168.50.10, <case domain>)`. Ordinary `victim` and `benign-client` traffic stays below the threshold, so it is not expected to alert.

## Live detector and manual blocking

`detector.service` is enabled on the resolver at build time (see `resolver/_bin/fixlocal.sh`) and runs `detector.py` **live** against the query log with `--no-block`: it writes `alerts.log`, `query-flags.log`, and `detector.log` for every live window that crosses the threshold, but it never calls `apply_block.sh` itself. So when the student's own DNS tunnel (`tunnel_client.py` on `victim`, `tunnel_server.py` on `evil-ns`) runs, the live detector will show the alert in real time, but the case domain is not blocked until the student runs `apply_block.sh` by hand with `sudo`. This keeps the apply-and-verify step unambiguously the student's own action: the only writer of a `BLOCK` line to `blocks.log` is the student's manual command, so `lab_check.py verify` and the `policy_verified` goal can only pass after that command. Batch mode (`--batch`, used for the offline analysis and the whole evaluation) never blocks either way, so the offline exercise and `eval/evaluate.py` are unaffected.

Automatic blocking exists only when the detector runs without `--no-block`, for example a second instance `sudo python3 ~/detector.py --log-dir /tmp/auto` next to the service. It then calls `apply_block.sh` once an alert has held for 5 s (`--sustain`), and checks that time only when a new query from the client arrives. A default client run (17 A queries, 0.25 s apart, alert at about the tenth unique name) ends before that, so it is alerted but not blocked. With `tunnel_client.py --interval 1.0` the block fired after 5.0 s, when 14 of 16 data chunks had already been answered. A block made this way also writes a `BLOCK` line to `blocks.log`, so do not run a blocking instance during a graded attempt, and clear it afterwards with `sudo ~/apply_block.sh --clear`.

[[page]]
# Demonstration and grading

## Five-minute demonstration

For a five-minute demo, allocate the first minute to the topology and baseline, the next two minutes to the trace and alert, one minute to the policy verification, and the final minute to the sparse and benign-stress results. Prebuild the lab before the live demo.

## Grading

The staged verifier writes `assessment.txt` in the resolver user's home. It checks DNS status and address, associates the alert and flag logs with the supplied labeled trace, finds the successful RPZ update, and repeats both DNS probes. A new baseline clears the previous run's results.

The individual goals are `baseline`, `case_alert`, `no_benign_alert`, `policy_verified`, and `benign_after` (markers in `assessment.txt`), plus `case_block_logged`, which reads the resolver's own RPZ log `/var/log/dns-tunnel/blocks.log` (root-owned, written by `apply_block.sh`, collected by `stoplab`) and requires a `BLOCK sync-cdn-NNNNNN.test` line. `lab_complete` requires all six, so a hand-edited `assessment.txt` without a real RPZ update does not pass (see the `forged` fixture in `testsets/labs/dns-tunnel`). Run `stoplab dns-tunnel` to collect the student's archive. Use `gradelab dns-tunnel` to grade collected archives. The evidence provides a lab exercise check within the student VM, not a tamper-proof record. `assessment.txt` is written in the resolver user's own home directory, and the student holds `sudo` on that container, so a student can still edit `assessment.txt`, `blocks.log` (with `sudo`), or the collected archive to show any set of markers. Treat the automated result as a convenience for honest runs and, where integrity matters, corroborate it against the student's report and a live demonstration rather than the file alone.

## Evaluation and troubleshooting

- Run `python3 labs/dns-tunnel/eval/evaluate.py /path/to/new-output` from the checkout. It creates the traced observations, ground truth, detector output, and pooled CSV metrics for five scenarios and five seeds.
- The window detector identifies five of five mixed A and five of five mixed TXT episodes. It misses all five sparse episodes and flags one benign domain per run in the stress case.
- If the mixed trace yields an empty alert file, check the input and threshold and rerun in a fresh output directory.
- If the case probe fails at baseline, inspect `sudo ~/apply_block.sh --list`. With no block present, compare the three individualized case settings and inspect `/tmp/fixlocal.output` and `systemctl is-active named`.
- If a policy update succeeds and the expected reply is absent, inspect `/var/log/named/rpz.log`. Clear policies for a fresh run with `sudo ~/apply_block.sh --clear`.
- Query logs in this setup lack response codes. The policy probe measures observable resolver behavior. It supplies no measurement of bytes transferred or of authoritative delivery during a real incident.

References: [NPS Labtainers](https://nps.edu/web/c3o/labtainers), [ISC BIND 9 Administrator Reference Manual](https://bind9.readthedocs.io/en/stable/reference.html).
