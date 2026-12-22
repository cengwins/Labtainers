# Instructor guide

The CENG519 lab teaches a defender to find a DNS tunnel in a live resolver query log, interpret the detector's alert, and verify a resolver-side Response Policy Zone (RPZ) block. The suspicious traffic is a real DNS tunnel: `tunnel_client.py` on `victim` sends a file in query names and `tunnel_server.py` on `evil-ns` reassembles it. The student captures a window of the resolver's real query log while the tunnel runs and analyzes it. A fixed A record at the case authority (`probe.<case domain>`) gives the policy check a stable target.

## Architecture and threat model

An internal workstation may use only the organization's recursive DNS service. An operator of a separate DNS zone could observe question names that the resolver forwards. The defender has resolver query timestamps, clients, names, and record types. The security property at risk is confidentiality. The configured BIND query log records question metadata.

- `victim` (192.168.50.10) runs the tunnel client (`tunnel-client.service`, one transfer per start) and ordinary lookups.
- `benign-client` (192.168.50.11) supplies benign background DNS, including CDN-like labels.
- `resolver` (192.168.50.2 and 10.0.0.2) runs BIND, the detector, and RPZ.
- `evil-ns` (10.0.0.10) serves the assigned case zone and runs the tunnel server (`tunnel-server.service --verbose`, log `~/exfil.log`).
- `auth-ns` (10.0.0.20) serves the example zones and legitimate hard negatives.

Labtainers replaces a case identifier before `fixlocal.sh` runs. The same value appears in the two BIND declarations and in `case-domain.txt` on `victim` and `evil-ns`. The resolver keeps its own copy in `.zone-assignment` (a hidden dotfile, not `case-domain.txt`) so the student analyzing the resolver is not simply handed the answer under an obvious name; the assigned domain itself is also not called "case-<id>" but something CDN-like (e.g. `sync-cdn-<id>.test`), so neither the filename nor the domain text gives away which traffic is malicious — the student has to find it from behavior (volume, length, entropy), the same way the detector does. The clients use fixed addresses and no default gateway. The resolver uses an internal empty root zone and disables LAN-to-WAN packet forwarding.

## Reference procedure and demo

From the host, run `rebuild dns-tunnel`. `tunnel-client.service` is enabled on `victim`: it runs one transfer when the lab starts (the live detector service alerts on it) and again whenever it is started. On `victim`, show `dig www.example.com A +noall +comments +answer`. Then:

```sh
# resolver
cd ~
python3 lab_check.py baseline
./capture.sh start
# victim
sudo systemctl start tunnel-client.service
# resolver, after at least 60 s
./capture.sh save window
python3 detector.py --batch --file window/queries.log --log-dir analysis
head -n 1 analysis/alerts.log
python3 lab_check.py analysis window analysis
sudo ./apply_block.sh "$(cat .zone-assignment)"
python3 lab_check.py verify
```

`capture.sh` copies the bytes appended to `/var/log/named/queries.log` since `start`, unfiltered. With the default client (16 data chunks plus a manifest, 0.25 s apart) the first window alert names 192.168.50.10 and the case domain about 2.3 s after the victim's first tunnel query, at its tenth query (score 3: about 10 unique subdomains, mean length 64, entropy 4.6, volume 640). After the block, the case probe returns NXDOMAIN while `www.example.com` returns NOERROR and 10.0.0.101. A further start of `tunnel-client.service` stops at the manifest with NXDOMAIN. End with `stoplab dns-tunnel` on the host.

## How the analysis check works

`lab_check.py analysis WINDOW RESULTS` reads `WINDOW/queries.log` and `RESULTS/{alerts,query-flags}.log`. It requires every window line to be present in the resolver's current or rotated query log, every alert and flag to match a query of that window, case-domain queries from a LAN client in the window (the incident), and queries from at least two clients (background traffic). `CASE_ALERT` is written when an alert names a client that queried the case domain together with that domain. `NO_BENIGN_ALERT` is written when there is no alert for any other (client, domain) pair: no alert for `benign-client`, and none for any example zone. The error messages do not name the case domain.

Why the strict `NO_BENIGN_ALERT` rule is used: in the live lab the benign generator sends about 40 queries per minute, of which about 15% are hard negatives spread over three zones. Method B needs three of its five points on one (client, parent domain) pair within 60 s. The unique-name (15) and volume (600) rules need several times the generator's rate of long names in one zone, and the length, entropy and TXT rules cannot all hold for one benign zone at once because `www.<zone>` and other short names are always in the window. In the live measurements no benign window alert occurred; before the rebuild that produced them, the alert-only service also ran for about 84 minutes (about 3,200 queries) with only the boot-time tunnel alert. A real burst of many unique long names in one zone (for example a CDN prefetch of 15 or more hex names within a minute) would still alert; the lab's generator does not produce one. If an instructor raises the generator's rate or template share, re-measure before grading on `no_benign_alert`.

## Live detector and manual blocking

`detector.service` is enabled on the resolver at build time (see `resolver/_bin/fixlocal.sh`) and runs `detector.py` **live** against the query log with `--no-block`: it writes `alerts.log`, `query-flags.log`, and `detector.log` for every live window that crosses the threshold, but it never calls `apply_block.sh` itself. So when the lab's DNS tunnel (`tunnel_client.py` on `victim`, `tunnel_server.py` on `evil-ns`) runs, the live detector will show the alert in real time, but the case domain is not blocked until the student runs `apply_block.sh` by hand with `sudo`. This keeps the apply-and-verify step unambiguously the student's own action: the only writer of a `BLOCK` line to `blocks.log` is the student's manual command, so `lab_check.py verify` and the `policy_verified` goal can only pass after that command. Batch mode (`--batch`, used for the student's window analysis) never blocks.

Automatic blocking exists only when the detector runs without `--no-block`, for example a second instance `sudo python3 ~/detector.py --log-dir /tmp/auto` next to the service. It then calls `apply_block.sh` once an alert has held for 5 s (`--sustain`), and checks that time only when a new query from the client arrives. A default client run (17 A queries, 0.25 s apart, alert at the tenth query) ends before that, so it is alerted but not blocked. In the live pass, with `tunnel_client.py --interval 1.0` the automatic block came 5.3 s after the alert, when 14 of 16 data chunks had reached `evil-ns`; a scripted manual block about 0.6 s after the alert still let 11 (fast) and 9 (medium) of 16 chunks through. A block made this way also writes a `BLOCK` line to `blocks.log`, so do not run a blocking instance during a graded attempt, and clear it afterwards with `sudo ~/apply_block.sh --clear`.

[[page]]
# Demonstration and grading

## Five-minute demonstration

For a five-minute demo, allocate the first minute to the topology and baseline, the next two minutes to the capture, the tunnel run and the alert, one minute to the policy verification, and the final minute to what reached the authority before the block. Build the lab beforehand. Explain the two detectors during the 60-second observation period. Keep the presentation's archived results slide available if the live demonstration is interrupted.

## Grading

The staged verifier writes `assessment.txt` in the resolver user's home. It checks DNS status and address, checks that the captured window comes from the resolver's query log and that the alert and flag logs belong to it, finds the successful RPZ update, and repeats both DNS probes. A new baseline clears the previous run's results.

The individual goals are `baseline`, `case_alert`, `no_benign_alert`, `policy_verified`, and `benign_after` (markers in `assessment.txt`), plus `case_block_logged`, which reads the resolver's own RPZ log `/var/log/dns-tunnel/blocks.log` (root-owned, written by `apply_block.sh`, collected by `stoplab`) and requires a `BLOCK sync-cdn-NNNNNN.test` line. `lab_complete` requires all six, so a hand-edited `assessment.txt` without a real RPZ update does not pass (see the `forged` fixture in `testsets/labs/dns-tunnel`). On 2026-12-09 a full run of the student flow on a fresh build graded `Y` for all six results and `lab_complete`, and the `forged` fixture still failed `lab_complete`. Note that an RPZ block survives a lab restart: the boot-time tunnel run is then blocked at its first query and `tunnel-client.service` shows as failed until the block is cleared and the service is started again. Run `stoplab dns-tunnel` to collect the student's archive. Use `gradelab dns-tunnel` to grade collected archives. The evidence provides a lab exercise check within the student VM, not a tamper-proof record. `assessment.txt` is written in the resolver user's own home directory, and the student holds `sudo` on that container, so a student can still edit `assessment.txt`, `blocks.log` (with `sudo`), or the collected archive to show any set of markers. Treat the automated result as a convenience for honest runs and, where integrity matters, corroborate it against the student's report and a live demonstration rather than the file alone.

## Troubleshooting

- If `lab_check.py analysis` reports that the window does not contain the incident, the capture was started after the tunnel ran: capture again and restart `tunnel-client.service` inside the window. If it reports no background traffic, capture for longer.
- If the tunnel run is blocked at once (`BLOCKED seq=0` in `~/tunnel-client.log` on `victim`), an earlier block is still in place: `sudo ~/apply_block.sh --clear` on the resolver.
- If the case probe fails at baseline, inspect `sudo ~/apply_block.sh --list`. With no block present, compare the three individualized case settings and inspect `/tmp/fixlocal.output` and `systemctl is-active named`.
- If a policy update succeeds and the expected reply is absent, inspect `/var/log/named/rpz.log`. Clear policies for a fresh run with `sudo ~/apply_block.sh --clear`.
- Query logs in this setup lack response codes. The policy probe measures observable resolver behavior. Delivery to the authority is measured on `evil-ns`: `~/exfil.log` has one `CHUNK` line per received chunk.

## Comparing fresh and archived results

For a fresh run, compare the received file's SHA-256 digest with the digest of the source file used in that run. The archived trials used an earlier version of the 315-byte sample. Replacing a sample token changed the digest while preserving the file size.

The two benign studies reused the same five seeds in separate recordings. The five-minute study compares the first two minutes with all five. The ten-minute study compares the first five minutes with all ten. Each shorter window is part of its longer window, so compare the two rates within each recording and avoid adding their counts.

References: [NPS Labtainers](https://nps.edu/web/c3o/labtainers), [ISC BIND 9 Administrator Reference Manual](https://bind9.readthedocs.io/en/stable/reference.html).
