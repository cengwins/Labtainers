# tls-fingerprint-c2 — Detecting TLS Command-and-Control Beacons Without Decryption

CENG519 Network Security term project (METU). A reusable Labtainers laboratory
that walks a student through the full **Benign → Attack → Observe → Detect →
Defend → Verify** cycle for a C2 implant that hides inside HTTPS on port 443.

- **Author:** Ceren Karaoğlan (2580686)
- **Course fork:** https://github.com/cerominci/Labtainers, branch
  `project/2580686-tls-fingerprinting`
- **Upstream:** https://github.com/cengwins/Labtainers
- **PR title:** `[LAB] tls-fingerprint-c2: TLS fingerprinting C2 detection laboratory`

## The idea

The payload of a TLS connection is encrypted and port 443 cannot be blocked,
so the defender only has metadata. Two pieces of metadata are visible to a
passive gateway:

1. **The ClientHello**, sent in cleartext. Its cipher list, extensions and
   groups reflect the client's TLS library, summarised as a **JA3** or
   **JA4** fingerprint.
2. **Connection timing.** An implant checks in with its C2 server at a
   regular interval; people do not.

The student builds a detector on both signals and watches an attacker defeat
them one at a time: a custom TLS stack is caught by its fingerprint, shuffling
the cipher order breaks JA3 but not JA4, reusing a legitimate library defeats
fingerprinting entirely and leaves only timing, and enough jitter defeats
timing as well. The lab ends with the realistic false positive of a
legitimate periodic client.

None of the existing Labtainers exercises compute TLS client fingerprints or
use handshake metadata as a detection signal (closest: `ssl`, `snort`,
`pcapanalysis`, `netflow`).

## Topology

```
 INTERNAL 172.25.1.0/24                EXTERNAL 198.51.100.0/24
┌──────────────────┐   ┌──────────────────┐   ┌──────────────────────┐
│ workstation .10  │   │ gateway          │   │ webserver .20        │
│ traffic_gen.py   ├───┤ .1   router  .1  ├───┤ nginx, TLS 443       │
│ beacon.py        │   │ fingerprint.py   │   ├──────────────────────┤
└──────────────────┘   │ detector.py      │   │ c2server  .30        │
                       │ iptables         │   │ c2_server.py, TLS 443│
                       └──────────────────┘   └──────────────────────┘
```

Every packet between the workstation and the servers crosses the gateway in
both directions (each side's default route is the gateway), so the gateway
sees every handshake and can drop a single flow.

| Name | Address | Role |
|---|---|---|
| `www.example.lab` | 198.51.100.20 | legitimate web server |
| `updates.example.lab` | 198.51.100.20 | legitimate periodic "update checker" target |
| `cdn-update.lab` | 198.51.100.30 | C2 server, disguised as a CDN |

## What's here

```
labs/tls-fingerprint-c2/
  config/        start.config (2 networks, 4 containers), parameter.config
  dockerfiles/   one Dockerfile per container
  workstation/   beacon.py         implant: naive | shuffle | mimic, --jitter
                 traffic_gen.py    benign HTTPS: requests, curl, openssl, update checker
  c2server/      c2_server.py      TLS listener, logs every check-in
  webserver/     nginx site config
  gateway/       fingerprint.py    pcap/live capture, TCP reassembly, ClientHello
                                   parser, GREASE filtering, JA3 + JA4
                 detector.py       blocklist + timing (CV) detector, iptables block
                 evaluate.py       per-handshake TP/FP/TN/FN, F1, delay -> CSV
                 capture.py        stdlib pcap writer (tcpdump fallback)
                 test.pcap         known capture for the fingerprint objective
  instr_config/  goals.config, results.config (6 automatically assessed objectives)
  docs/          student_guide.md, instructor_guide.md
  eval/          run_all.sh, capture.py, plot.py, results/  (reproducible experiment)
  tests/         selftest.py  (developer regression test, not part of the built lab)
```

## Build and run

On a Labtainers host, from the `labtainer-student` directory:

```bash
rebuild tls-fingerprint-c2
```

Benign traffic starts automatically on the workstation. The student then
follows [`docs/student_guide.md`](docs/student_guide.md):

```bash
# gateway: watch the handshakes
sudo python3 fingerprint.py              # finds the internal interface itself
# workstation: start the implant
python3 beacon.py --mode naive --count 20
# gateway: detect and block
sudo python3 detector.py -m combined -b bad_ja4.txt --cv 0.20 --block
```

Progress is checked with `checkwork tls-fingerprint-c2`.

## Automated assessment

| Goal | Evidence |
|---|---|
| `attack_generated` | `CHECKIN src=172.25.1.10` in the C2 server's log |
| `fingerprint_correct` | `fingerprint.py` prints the expected JA4 for `test.pcap` |
| `naive_detected` | detector output contains `reason=fingerprint` |
| `mimic_detected` | detector output contains `reason=timing` |
| `block_effective` | detector installed a DROP rule for the C2 address |
| `legit_preserved` | the web server keeps answering the workstation |

## Individualisation

`parameter.config` gives each student a different beacon interval (4–9 s),
which changes the timing evidence and the threshold the student must choose.

## Experimental evaluation

```bash
bash eval/run_all.sh        # ~8 minutes; lab must be running
python3 eval/plot.py        # summary.md, f1_matrix.png, jitter_recall.png
```

`run_all.sh` captures six conditions at the gateway (naive, shuffle, mimic,
and mimic with 25 %, 50 % and 100 % jitter) while a controlled benign workload
runs, builds the blocklist from the naive capture, and replays every capture
through all four detector modes at CV thresholds 0.1, 0.2, 0.3 and 0.5, plus
0.3 with the web server as a trusted destination. Results, the captures and
the blocklist are in `eval/results/`; see `eval/results/summary.md`.

Expected outcome:

| Condition | JA3 | JA4 | Timing | Combined |
|---|:---:|:---:|:---:|:---:|
| naive | ✓ | ✓ | ✓ | ✓ |
| shuffle | ✗ | ✓ | ✓ | ✓ |
| mimic | ✗ | ✗ | ✓ | ✓ |
| mimic + large jitter | ✗ | ✗ | ✗ | ✗ |
| benign update checker | – | – | false positive unless trusted | same |

## Tests

```bash
python3 tests/selftest.py
```

Checks the JA4 of `test.pcap`, the blocklist logic, and the timing detector on
fixed, jittered, bursty and trusted traffic. Needs only Python 3.

## Known limitations

- The benign clients use Python, curl and OpenSSL; no real browser is
  included, so browser extension shuffling and GREASE are only covered by the
  parser, not by live traffic.
- The labtainer base images ship an OpenSSL without ML-KEM, so the
  post-quantum hybrid key share (X25519MLKEM768) appears only in `test.pcap`,
  not in live traffic. `fingerprint.py` reports it (`pq=yes`).
- On Apple Silicon hosts the x86 containers run under qemu, which cannot
  run `iptables` or `tcpdump` inside the gateway. The detector then blocks
  with a reject route (`route add -host <c2> reject`) and
  `gateway/capture.py` replaces `tcpdump`;
  every task and goal still works (see the instructor guide).
- The timing detector keys on (source, destination, SNI, JA4); an implant
  that rotates destinations or SNI per check-in splits its own history.
- `legit_preserved` checks that the web server served the workstation; it
  does not check the ordering relative to the block.

## Acknowledgements

- JA3: J. Althouse, J. Atkinson, J. Atkins (Salesforce), BSD-3-Clause —
  https://github.com/salesforce/ja3
- JA4 (TLS client fingerprint): FoxIO, BSD-3-Clause —
  https://github.com/FoxIO-LLC/ja4
- GREASE values: RFC 8701. TLS 1.3 ClientHello layout: RFC 8446.
- The parser, detector, beacon, traffic generator, C2 server and evaluation
  scripts were written for this project from the specifications above; no
  third-party code is included.
- Labtainers framework: Naval Postgraduate School.
