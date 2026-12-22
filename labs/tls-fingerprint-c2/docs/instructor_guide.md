# TLS Fingerprint C2 Detection Lab — Instructor Guide

## Architecture

Four containers on two virtual networks (`config/start.config`):

| Container | Networks | Address | Role |
|-----------|----------|---------|------|
| workstation | INTERNAL | 172.25.1.10 | Runs the implant (`beacon.py`) and benign traffic (`traffic_gen.py`). Default route is the gateway. |
| gateway | INTERNAL + EXTERNAL | 172.25.1.1 / 198.51.100.1 | Router and monitor. Runs `fingerprint.py` and `detector.py`, installs the iptables block. |
| webserver | EXTERNAL | 198.51.100.20 | nginx over TLS, the benign HTTPS target. |
| c2server | EXTERNAL | 198.51.100.30 | TLS listener that logs each check-in to `/var/log/c2/c2.log`. |

Both directions of workstation↔outside traffic are forced through the gateway
by the `LAB_GATEWAY` directives, so the monitor sees every handshake and the
block is effective in both directions. The gateway's `fixlocal.sh` enables
`net.ipv4.ip_forward`.

## Threat model

- **Protected system:** an internal LAN whose only path out is the gateway.
- **Attacker:** controls an implant on the workstation plus the external
  c2server. Can choose the implant's TLS parameters, copy a legitimate
  client's TLS stack, and vary the beacon interval. Cannot break TLS and has
  no access to the gateway.
- **Objective:** maintain a persistent covert channel over port 443 without
  being blocked.
- **Defender:** passive at the gateway; extracts handshake features, flags the
  implant, and blocks its flow while keeping legitimate TLS working.

## Student-written components

All under BSD-style/first-party authorship; `scapy` is **not** used — the
parser reads raw packets with the standard library.

- `gateway/fingerprint.py` — TCP reassembly of the client stream, ClientHello
  parsing, GREASE filtering (RFC 8701), JA3 and JA4 computation. Also reports
  whether a post-quantum key-exchange group (e.g. X25519MLKEM768, 0x11ec) is
  offered.
- `gateway/detector.py` — fingerprint blocklist plus a beacon-timing check
  (coefficient of variation of inter-handshake gaps per src/dst/SNI/JA4), and
  the iptables block.
- `workstation/beacon.py` — implant with three modes.
- `workstation/traffic_gen.py` — benign traffic in several TLS stacks, plus a
  deliberately periodic "update checker" (`updates.example.lab`, served by the
  webserver). Passing the webserver address in a trusted-destination file
  (`detector.py -t`) removes this false positive.
- `c2server/c2_server.py` — TLS listener and check-in log.

## Expected attack behaviour and detection matrix

| Attack mode | JA3 blocklist | JA4 blocklist | Timing | Combined |
|-------------|:---:|:---:|:---:|:---:|
| naive (fixed TLS 1.2 cipher list) | catch | catch | catch | catch |
| shuffle (random cipher order) | miss | catch | catch | catch |
| mimic (`requests` stack) | miss | miss | catch | catch |
| mimic + jitter 0.6 | miss | miss | miss | miss |
| benign update-checker (30 s) | — | — | **false positive** | **false positive** |

The last two rows are the analytical payoff: the defense has a hard limit
(jittered mimicry), and a naive timing threshold produces a realistic false
positive on a legitimate periodic client. Students should discuss both.

Why JA4 survives shuffle: JA3 concatenates the cipher list in wire order, so
reordering changes the MD5. JA4 sorts the ciphers (and the non-SNI/ALPN
extensions) before hashing, so the sorted string — and the hash — is stable.
Verified: in the reference runs all shuffle handshakes share one JA4
(`t12...`) while every JA3 differs.

## Reference answers (abridged)

- **1.1** Benign clients differ in cipher list/order and extension set. `curl`,
  `requests` and `openssl` each use their own defaults; two invocations of the
  same tool share a JA4.
- **2.1** `test.pcap`: JA3 `e8df55bdfa49d878dc07891c00a025ce`,
  JA4 `t13d171100_ab0a1bf427ad_8e6e362c5eac`. JA4 part A = TLS version + SNI
  present + cipher/extension counts + ALPN; part B = hash of the sorted cipher
  list; part C = hash of the sorted extensions and signature algorithms.
- **3.1** Yes, `reason=fingerprint match=ja3`.
- **4.1** JA3 misses (hash changes each connection), JA4 catches (sorted).
- **5.1** Fingerprint matches benign, so only timing (low CV) catches it. The
  benign 30 s update-checker is also flagged — the realistic false positive.
- **6.1** Beacon is dropped; `www.example.lab` still loads. The rule matches
  only `-s 172.25.1.10 -d 198.51.100.30 --dport 443` (or, with the reject-route
  fallback, only the C2 address), so other flows pass. Without `-t
  trusted.txt` the update checker's timing alert also blocks the web server
  after about two and a half minutes: the false positive from 5.1 turning into
  an outage, which is why Task 6 adds the trusted list first.
- **7.1** Timing misses (CV rises above threshold). The attacker pays with a
  slower, less predictable channel.

## Automated assessment

`instr_config/results.config` and `goals.config` define six goals:

1. `attack_generated` — c2server log shows a check-in from 172.25.1.10.
2. `fingerprint_correct` — the student's `fingerprint.py` output on `test.pcap`
   contains the known JA4.
3. `naive_detected` — detector output contains `reason=fingerprint`.
4. `mimic_detected` — detector output contains `reason=timing`.
5. `block_effective` — detector output shows `BLOCKED ... 198.51.100.30`.
6. `legit_preserved` — nginx access log shows benign GET requests.

Goals 2–5 read `/var/log/tlslab/fingerprint.log` and
`/var/log/tlslab/detector.log`, which `fingerprint.py` and `detector.py` write
alongside their screen output.

## Parameterization

`config/parameter.config` randomizes the beacon interval (4–9 s) per student
via the lab seed, by replacing `BEACON_INTERVAL` in `workstation/beacon.conf`.
Further per-student variation (C2 SNI, implant cipher list, timing threshold)
can be added the same way; interval alone already prevents a single shared
"answer" timing value.

## Known limitations / troubleshooting

**Apple Silicon (ARM) hosts.** Labtainers images are x86; on an ARM host they
run under qemu user-mode emulation (`binfmt_misc`). qemu does not translate
the kernel interfaces used by `iptables` (legacy socket options and
nf_tables netlink), by `ip rule`/`ip route` changes, or by `tcpdump`'s BPF
capture. The lab handles this: `detector.py --block` falls back to
`route add -host <c2> reject` (net-tools, a plain ioctl that qemu translates;
connections then fail at once with "No route to host") and prints
`BLOCKED ... via reject route`, which satisfies the `block_effective` goal; `capture.py` on the gateway replaces
`tcpdump` for saving pcaps. `fingerprint.py` and `detector.py` capture with
a plain `AF_PACKET` socket and are not affected. The fallback blocks the destination for every internal host, not only the
source pair; with one workstation the effect is the same. To clear it:
`sudo route del -host 198.51.100.30 reject`.
The evaluation script (`eval/run_all.sh`) captures from the host inside the
gateway's network namespace for the same reason. Labtainers normally records a student's local programs through its
`capinout` wrapper, which re-runs the command line. Every command that starts
with `python3` is wrapped, and on qemu-emulated hosts the wrapper can stall a
long-running program until a key is pressed. The lab therefore runs its tools
as `./tool.py`, lists them in `gateway/_bin/ignorelocal` and
`workstation/_bin/ignorelocal` so they are not wrapped, and has
`fingerprint.py` and `detector.py` write their output to
`/var/log/tlslab/*.log`, which `results.config` reads. After changing lab files, `rebuild -f tls-fingerprint-c2`:
`tar` keeps old modification times, and a plain rebuild may keep the old
images. If the VM clock is far off,
Docker Hub's TLS certificate is rejected during `rebuild`; fix the clock first.

- The lab uses self-signed certificates; all clients use `verify=False`. This
  is intentional (the point is the handshake, not PKI).
- Under x86 emulation on Apple Silicon, container build and first start are
  slow; allow a few minutes.
- If the c2 log stays empty, confirm the c2 service is up
  (`systemctl status c2`) and that the workstation's default route is the
  gateway (`ip route`).
- The timing check needs at least `--min` handshakes before it can judge a
  flow; very short captures will not trigger it.

## PQC note (future work)

`fingerprint.py` flags whether each ClientHello offers a hybrid post-quantum
group. With a PQ-capable benign client (e.g. a recent OpenSSL or a Go binary),
the lab extends naturally to the NSA's December 2026 push toward post-quantum
cryptography: the gateway can passively inventory which internal clients still
offer classical-only key exchange. The base image's OpenSSL may not support
ML-KEM, so this is left as an optional extension.
