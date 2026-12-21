# `dns-nxdomain-anomaly` — DNS NXDOMAIN Anomaly Detection Lab

A Labtainers network security laboratory developed for **CENG 519 (Network Security)** at METU by Burak Zaifoğlu (2522233) and Furkan Taşdemir (2834711).

## Overview

Malware that uses a Domain Generation Algorithm (DGA) generates large sequences of domain names until one registered by the attacker resolves to its command-and-control (C2) server, leaving a stream of `NXDOMAIN` responses. Benign hosts also trigger `NXDOMAIN`s through typos, DNS search-domain suffixes, browser random probes, and misconfigured applications.

In this lab, students defend a segmented two-subnet enterprise network:
- Observe DNS answers passively on both the internal **resolver** and the **router**.
- Compare a count-based **threshold** detector, a **behavioral** detector (query volume, NXDOMAIN ratio, and failed-name diversity) and a **CUSUM** detector (cumulative sum of newly failed names).
- Classify each client (`benign`, `misconfigured`, `infected`) without false alarms.
- Enforce a router DNS policy and compare **DNS-level (BIND9 RPZ)** vs. **network-level (iptables)** quarantine before the malware resolves its C2 name.
- Quantitatively evaluate all three detectors across DGA rates, dictionary-based names, slow-drip ramps, and sensitivity settings.

## Topology

- **`CLIENT_LAN` (`172.30.10.0/24`)**: `client1`, `client2`, `client3` (unique per-student randomized IP addresses `.101–.199`). Which client is benign, misconfigured or infected is also randomized per student (`ROLE_PERM`, `nxlab_role.sh`).
- **`SERVICES` (`172.30.20.0/24`)**: `resolver` (`.10`, BIND9 + RPZ + sensor/detector), `web` (`.20`, internal HTTP sites)
- **`router` (`.10.1` / `.20.1`)**: IPv4 forwarding, DNS policy (`fwpolicy.sh`), second DNS sensor/detector, `iptables` quarantine

## Building and Running

Requires a Labtainers VM with at least **2 vCPUs and 4 GB RAM** (**4 vCPUs and 6 GB RAM recommended** to prevent container stalls).

```bash
rebuild dns-nxdomain-anomaly
# Complete the tasks in docs/dns-nxdomain-anomaly.pdf (or docs/read_first.txt)
stoplab
checkwork dns-nxdomain-anomaly
```

For instructors grading multiple student `.lab` archives placed in `~/labtainer_xfer/dns-nxdomain-anomaly/`:

```bash
cd scripts/labtainer-instructor
gradelab dns-nxdomain-anomaly
```

## Documentation and Tests

- **Student Lab Manual:** `docs/dns-nxdomain-anomaly.pdf` (and quick guide in `docs/read_first.txt`)
- **Automated Assessment:** 11 goals in `instr_config/goals.config` and `instr_config/results.config`
- **Offline Unit Tests:** `python3 -m unittest discover -s labs/dns-nxdomain-anomaly/tests -v`
