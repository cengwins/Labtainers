# TLS Fingerprint C2 Detection Lab — Student Guide

## Learning objectives

After this lab you will be able to:

- Explain why the TLS ClientHello leaks the identity of the client's TLS
  library even though the rest of the connection is encrypted.
- Compute JA3 and JA4 fingerprints from a captured ClientHello.
- Explain why JA4 resists cipher-order randomization while JA3 does not.
- Detect periodic C2 beaconing from handshake timing when the fingerprint
  alone is not enough.
- Apply a targeted iptables block and confirm that legitimate traffic still
  works.
- Describe the limits of passive fingerprinting against an attacker who
  mimics a real client and randomizes timing.

## Background

Most command-and-control (C2) channels hide inside HTTPS on port 443. The
payload is encrypted, so content inspection is impossible, and blocking by
port would also block normal web traffic. However, the first message of a TLS
handshake — the ClientHello — is sent in the clear and reflects the client's
TLS stack: its cipher list, extensions, and supported groups. Malware built on
a custom TLS stack usually produces a ClientHello that differs from a browser.

**JA3** hashes the ClientHello fields in the order they appear. If an attacker
randomizes the cipher order, the JA3 hash changes on every connection.
**JA4** sorts the ciphers and extensions before hashing, so reordering does not
change it. You will see both behaviours directly.

A fingerprint cannot catch an implant that uses the *same* TLS library as a
legitimate program. For that case you will use a second signal: C2 implants
tend to "beacon" at regular intervals, so near-constant spacing between
handshakes is itself suspicious.

## Lab topology

```
   internal-net 172.25.1.0/24                 external-net 198.51.100.0/24
  ┌──────────────┐        ┌──────────────┐        ┌────────────────────┐
  │ workstation  │        │  gateway     │        │ webserver 198.51.100.20
  │ 172.25.1.10  ├────────┤ .1    │   .1 ├────────┤ nginx, HTTPS (benign)
  │ beacon.py    │        │ fingerprint  │        ├────────────────────┤
  │ traffic_gen  │        │ detector     │        │ c2server 198.51.100.30
  └──────────────┘        │ iptables     │        │ TLS 443, logs check-ins
                          └──────────────┘        └────────────────────┘
```

All traffic from the workstation to the outside passes through the gateway,
which can see every ClientHello.

## Setup

When the lab starts, the webserver and c2server come up automatically and the
workstation begins generating benign HTTPS traffic in the background. You drive
the attack from the **workstation** terminal and the defense from the two
**gateway** terminals.

## Tasks

### Task 1 — Observe the handshakes

On a **gateway** terminal, find the interface that faces the internal
network (the one holding 172.25.1.1) and keep its name in a variable. Do this
in each gateway terminal you use:

```
ip -o -4 addr show | grep 172.25.1.1
export LAN=$(ip -o -4 addr show | awk '/172\.25\.1\.1\// {print $2}')
echo $LAN
```

Then capture traffic on it:

```
sudo tcpdump -i $LAN -w /tmp/observe.pcap tcp port 443
```

Let it run for about a minute, then stop it with Ctrl-C.

> **If `tcpdump` fails** (for example `ioctl failed: Inappropriate ioctl for
> device`) **or saves an empty file**, Labtainers is running under x86
> emulation, e.g. on an Apple Silicon Mac. Use the lab's own capture tool
> instead; it writes the same pcap format and prints how many packets it saved:
> `sudo ./capture.py $LAN /tmp/observe.pcap` (stop with Ctrl-C).
> Use it the same way wherever this guide says `tcpdump`. Look at a couple of
ClientHellos:

```
./fingerprint.py -r /tmp/observe.pcap -v
```

**Question 1.1.** List two fields in the ClientHello that differ between the
benign clients. Which clients share the same JA4, and why?

### Task 2 — Validate your fingerprint extractor

A reference capture with one known ClientHello is provided. Run:

```
./fingerprint.py -r test.pcap -v
```

**Question 2.1.** Record the JA3 and JA4 of the capture. The raw JA4 string is
printed with `-v`; explain what each of the three parts of the JA4 encodes.

### Task 3 — Attack 1: the naive beacon

On a **gateway** terminal, start a capture in the background first:

```
sudo tcpdump -i $LAN -w /tmp/naive.pcap tcp port 443 &
# or: sudo ./capture.py $LAN /tmp/naive.pcap &
```

Then, on the **workstation**, start the implant in its default mode and let
it finish its 8 check-ins:

```
./beacon.py --mode naive --count 8
```

Back on the gateway, stop the capture and fingerprint it:

```
sudo pkill -INT tcpdump        # or: sudo pkill -INT -f capture.py
./fingerprint.py -r /tmp/naive.pcap
```

The stopped capture prints its summary after your prompt, so the terminal can
look busy; press Enter once to get a clean prompt.

Find the fingerprint that repeats for the flow to `198.51.100.30`. Put its JA3
and JA4 on their own lines in two files, `bad_ja3.txt` and `bad_ja4.txt`.

Now run the detector against the capture:

```
./detector.py -r /tmp/naive.pcap -m ja3 -b bad_ja3.txt
```

**Question 3.1.** Did the detector alert on the beacon? What was the reason?

### Task 4 — Attack 2: cipher shuffling

Start a capture into `/tmp/shuffle.pcap` on the gateway as in Task 3, then on
the **workstation**:

```
./beacon.py --mode shuffle --count 8
```

Stop the capture and run the detector twice:

```
./detector.py -r /tmp/shuffle.pcap -m ja3 -b bad_ja3.txt
./detector.py -r /tmp/shuffle.pcap -m ja4 -b bad_ja4.txt
```

**Question 4.1.** Which mode still catches the beacon, and which fails?
Explain why in terms of how JA3 and JA4 are built.

### Task 5 — Attack 3: client mimicry

Start a capture into `/tmp/mimic.pcap` on the gateway, then on the
**workstation**:

```
./beacon.py --mode mimic --count 8
```

The implant now uses the same library as the benign `requests` traffic. Stop
the capture and try the fingerprint detector:

```
./detector.py -r /tmp/mimic.pcap -m ja4 -b bad_ja4.txt
```

It should miss the beacon. Now use timing instead:

```
./detector.py -r /tmp/mimic.pcap -m timing --min 5 --cv 0.20
```

**Question 5.1.** Why does the fingerprint detector fail here but timing
succeeds? Look at the alerts: is any *benign* flow also flagged? Which one, and
why is it a realistic false positive?

### Task 6 — Block and verify

A detector that blocks on every alert would also block the benign flow you
found in Question 5.1, and with it a server people need. Before you turn
blocking on, list that server as a trusted destination, which the timing check
skips. On a **gateway** terminal:

```
echo 198.51.100.20 > trusted.txt
```

Then run the detector live, with blocking enabled:

```
sudo ./detector.py -m combined -b bad_ja4.txt -t trusted.txt --min 5 --cv 0.20 --block
```

(Try it once without `-t trusted.txt` if you like, and see what happens to
`www.example.lab` after a minute. Undo such a block with
`sudo route del -host 198.51.100.20 reject` or `sudo iptables -F FORWARD`.)

On the **workstation**, run a beacon:

```
./beacon.py --mode naive --count 20
```

The first check-in gets through; after that every attempt fails with
`No route to host`. The beacon keeps retrying forever (`--count` counts only
successful check-ins), so stop it with Ctrl-C once you see a few failures.

Watch for a `BLOCKED` line naming `198.51.100.30` in the detector terminal
(benign `HANDSHAKE` lines may push it up; `grep BLOCKED
/var/log/tlslab/detector.log` finds it). The line ends with the
mechanism that was used: `via iptables` normally, or `via reject route` when
iptables is unavailable (x86 emulation on Apple Silicon). Show the rule on
the gateway:

```
sudo iptables -L FORWARD -n        # if the line said "via iptables"
route -n                           # if it said "via reject route": look for !H
```

Then confirm the block is targeted. On the **workstation**:

```
curl -k -o /dev/null -w "%{http_code}\n" https://www.example.lab/
./beacon.py --mode naive --count 1     # fails at once; Ctrl-C to stop
```

**Question 6.1.** After the block, does the beacon still reach the c2server?
Does `www.example.lab` still load? Explain how one rule blocks the implant
without harming the web traffic.

### Task 7 — Evasion with jitter (analysis)

First stop the live detector (Ctrl-C) and lift the block from Task 6, or the
beacon cannot reach its server. On the **gateway**:

```
sudo route del -host 198.51.100.30 reject   # if Task 6 said "via reject route"
sudo iptables -F FORWARD                    # if Task 6 said "via iptables"
route -n
```

If `route -n` still shows a `198.51.100.30 … !H` line, run the `route del`
command again until it answers `No such process`.

Start a capture into `/tmp/jitter.pcap` as in Task 3, then on the
**workstation**:

```
./beacon.py --mode mimic --jitter 0.6 --count 10
```

Stop the capture and run the timing detector on it:

```
./detector.py -r /tmp/jitter.pcap -m timing -t trusted.txt --min 5 --cv 0.20
```

**Question 7.1.** What happens to the detection? What does the attacker give up
by adding this much jitter?

## Check your work

From the `labtainer-student` directory on the host:

```
checkwork tls-fingerprint-c2
```

## Questions to hand in

Answer 1.1, 2.1, 3.1, 4.1, 5.1, 6.1, 7.1 above, plus:

- **Q8.** TLS 1.3 Encrypted Client Hello (ECH) hides the SNI and more of the
  handshake. How would it affect each of your two detection signals?
- **Q9.** Would you deploy the fingerprint blocklist or an allowlist of known
  good fingerprints in a real network? Give one advantage and one risk of each.
