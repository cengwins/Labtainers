# slow-scan

Labtainers lab for CENG 519: detecting low-and-slow TCP port scans with a
long-window, failure-rate detector, compared against a classic 60 s threshold
detector.

## Topology

```text
   attacker 172.20.0.10          client 172.20.0.20
   (network2: python3, nmap, nc) (network2 + curl, sshpass)
            |                             |
   =========+=== SLOWSCAN_LAN 172.20.0.0/24 ===+=========
                          |
               victim 172.20.0.30
               (network.ssh2: sshd via xinetd, + python3-scapy)
```

One flat L2 segment, so no router and no static routes are needed.
`GATEWAY 172.20.0.100` is only Docker's link to the host.
Other labs use 172.20.0.0/24 too (denyhost, httplab, sshlab, ...). Only one of
them can run at a time.

## Victim services

All start automatically: `victim/_bin/fixlocal.sh` enables them on the first
start, so they also come back after `stoplab` / `labtainer slow-scan`.

| Port | Service | Files (under `victim/_system/`) |
|---|---|---|
| 22 | sshd, started per connection by xinetd (`network.ssh2` base) | `etc/rc.local`, `etc/tmpfiles.d/sshd.conf` (create `/run/sshd`) |
| 80 | `MyHTTPServer.py` (Python 3), logs to `/var/log/myhttplogfile.txt` | `usr/bin/MyHTTPServer.py`, `etc/systemd/system/httpserver.service`, `var/www/html/index.html` |
| Personal port in 8000–8499 | Inventory banner service | `usr/bin/testsvc.py`, `etc/systemd/system/testsvc1.service` |
| Personal port in 9000–9499 | Backup banner service | `usr/bin/testsvc.py`, `etc/systemd/system/testsvc2.service` |
| 7001–7016 | Application cluster, served by one `testsvc.py` process | `etc/systemd/system/slowscan-cluster.service` |

Inside the victim: `sudo systemctl status httpserver testsvc1 testsvc2 --no-pager` and `ss -tln`.

## Monitoring and detection

| Unit | Command | Output |
|---|---|---|
| `slowscan-monitor` | `monitor.py --iface eth0 --victim 172.20.0.30` (scapy, tcpdump fallback) | `/var/log/slowscan/conn.log`: one line per connection attempt, `result=OK/FAIL/TIMEOUT` |
| `slowscan-baseline` | 60-second window and the student's distinct-port threshold | `/var/log/slowscan/baseline.log` |
| `slowscan-proposed` | 600-second window, the same threshold, and a 70% failure-rate condition | `/var/log/slowscan/proposed.log` |

```text
2026-11-20T10:15:03 src=172.20.0.10 sport=40312 dst=172.20.0.30 dport=22 result=OK
2026-11-20T10:15:00 HEARTBEAT mode=proposed window=600 threshold=12 fail_ratio=0.70 events=42
2026-11-20T10:17:05 ALERT mode=proposed src=172.20.0.10 dst=172.20.0.30 ports=12 attempts=13 fail=0.92 first_seen=2026-11-20T10:15:03 delay=122
```

Watch them live in the victim: `sudo tail -f /var/log/slowscan/*.log`.
Replay a recorded log (both modes see identical input):
`python3 victim/_system/usr/bin/detector.py --mode proposed --replay tests/fixtures/slow_scan_10s.log`.

## Attack

`attacker/scan.py` (in the attacker's home directory) makes one TCP connection
per port and reports how the victim answered:

| State | Packets | `conn.log` result |
|---|---|---|
| `open` | SYN, SYN-ACK, ACK | `OK` |
| `closed` | SYN, RST | `FAIL` |
| `filtered` | SYN, no answer before `--timeout` (what a blocked attacker sees) | `TIMEOUT` |

```text
2026-11-20T10:15:00 START target=172.20.0.30 ports=30 delay=10 jitter=0 order=listed seed=7 timeout=1 evade=off
2026-11-20T10:15:00 port 20 closed
2026-11-20T10:15:20 port 22 open
2026-11-20T10:19:50 END status=complete probed=30 open=2 closed=28 filtered=0 cover=0
open ports: 22, 80
```

Reference presets, run on the attacker as `python3 scan.py 172.20.0.30 ...`:

| Preset | Options | Takes | Baseline | Proposed |
|---|---|---|---|---|
| Fast, finds the personal ports | `--ports 1-9999 --delay 0.005` | 1 min | alert | alert |
| Slow | `--ports 20-40,75-83 --delay 10` | 5 min | silent | alert |
| Evasion | `--ports 20-40,75-83 --delay 10 --evade 80` | 10 min | silent | silent |
| Too slow | `--ports 20-34 --delay 70` | 16 min | silent | silent |

- **Delay:** measured from the start of one probe to the start of the next.
  `--jitter 0.3` varies it by up to 30% and `--random-order` shuffles the ports.
  `--seed` repeats both; a run without it prints the seed it used.
- **Evasion:** `--evade` makes a connection to a known-open port before every
  probe. About half of the attempts then succeed, so the failure rate stays
  below the proposed detector's 70%. Those lines end in `cover`.
- **Too slow:** the proposed detector misses a scan whose delay is at least
  600 s / (threshold - 1). That is 67 s for a threshold of 10 and 46 s for 14,
  so 70 s works for every student.
- **Lab only:** targets outside 172.20.0.0/24 and the gateway (the Docker host)
  are refused unless `--allow-outside-lab` is given.

For comparison with a real tool, use `nmap -sT -T5 172.20.0.30` (fast) and
`nmap -sT -T1 -p 20-40 172.20.0.30` (15 s between probes). Labtainers records
the output of both tools for the instructor: `scan.py` as a student program,
and nmap through `attacker/_bin/treataslocal`.

## Benign traffic and defense

The client starts `slowscan-benign.service` at boot. After a 30-second warm-up,
it browses the victim's portal, makes short SSH logins, checks the four main
services, and contacts the cluster endpoints in rotating order. The outage is
simulated by retrying a retired port for two minutes. The victim's regular
services stay up. Each action and outcome is recorded on the client in
`/var/log/slowscan/benign.log`.

For an offline schedule preview, run the following from this lab directory.
For a timed evaluation run on the client, stop `slowscan-benign.service` first
and run `/usr/bin/benign_traffic.py` with the same seed and duration, plus
`--test-ports` followed by the two assigned ports. Use `--disable` once per
activity that should be skipped.

```bash
python3 client/_system/usr/bin/benign_traffic.py --seed 519 --duration 900 --dry-run
```

The victim's firewall responder is off at boot. Use `sudo slowscan-defense on`
to make future proposed-detector alerts trigger a ten-minute TCP block. It
writes `BLOCK` and `UNBLOCK` entries to `/var/log/slowscan/response.log`. The
victim and gateway are protected. `sudo slowscan-defense off` clears the
responder's blocks. `sudo slowscan-reset` clears those blocks and both
detectors' current windows, writes `RESET` markers, and restores the previous
defense setting.

## Parameterization and assessment

Labtainers derives two test-service ports and a detector threshold of 10–14
from the student's identity. The client checks the same personal ports that
the victim serves, and the assessment uses those settings. The application
cluster still uses TCP ports 7001–7016. In an instructor test instance, use
`rebuild slow-scan -f -p` to start a new session with a different test email.
The runtime checker reads the assigned settings from the running containers.

Run `stoplab slow-scan` to collect a session. Labtainers calls the victim's
`prestop` hook and packs the eight assessment results and their raw logs into
the `.lab` archive under `~/labtainer_xfer/slow-scan/`. Run `gradelab slow-scan`
from the instructor tools to grade an archive in that directory. Inside the
victim, `~/.local/bin/prestop` prints the current evidence summary without
ending the session. See the [sample assessment output](docs/sample-assessment.md)
for examples from the actual Labtainers grader.

The grader looks for observations in the relevant episode. A reset or more
than two minutes of inactivity begins a new episode. A fresh baseline
heartbeat is required to credit a missed slow episode. Defense credit needs
connection attempts after a block and evidence of successful client traffic
during the block.

## Build and run (Linux host with Labtainers)

```bash
export LABTAINER_DIR=~/Labtainers
cd $LABTAINER_DIR/scripts/labtainer-student
rebuild slow-scan          # add -f after deleting/renaming files
```

## Checks

| Script | Where | What |
|---|---|---|
| `tests/check_lab.py` | anywhere with Python 3 | static checks: layout, start.config (through Labtainers' own parser), topology, Dockerfiles, base-image assumptions, victim services, monitor/detector units, monitor-to-detector log format, scanner limits, Python 3.8 syntax, LF line endings, no bytecode in images |
| `tests/test_check_lab.py` | anywhere with Python 3 | mutation tests that prove `check_lab.py` catches real mistakes |
| `tests/test_services.py` | anywhere with Python 3 | runs `testsvc.py` and `MyHTTPServer.py` on localhost: banners, HTTP 200/404, log format parsed by Labtainers' `getTS` |
| `tests/test_monitor.py` | anywhere with Python 3 (+ scapy for the end-to-end test) | SYN/SYN-ACK/RST/timeout logic, retransmissions, tcpdump parsing; pcap -> `monitor.py` -> `detector.py` |
| `tests/test_scan.py` | anywhere with Python 3 | open/closed/filtered results, delay and jitter bounds, seeds, refused targets, output lines; evasion and too-slow scans against `detector.py` |
| `tests/test_detector.py` | anywhere with Python 3 | plan 7.4 scenarios in both modes, window/ratio/cooldown edges, out-of-order lines, `--replay`, `--follow` as a real process |
| `tests/scenarios.py` | anywhere with Python 3 | generates `tests/fixtures/*.log` (fast scan, slow scans at 10/30/50/60 s, health check, web, outage, mixed) |
| `tests/runtime_check.sh` | Labtainers host, lab running | images, containers, IPs, packages, users, services, ports, RST on closed ports, `scan.py`, monitor/detector units, conn.log lines, fast-scan alerts (`--slow`: runs `slowscan-reset`, then a slow scan from the attacker over threshold + 2 ports; baseline silent, proposed alerts) |
| `tests/solve.sh` | Labtainers host, lab running | reference solution: a complete student session (fast scan, slow scan, slow scan with the defense on), then `stoplab` and `gradelab`; fails unless every objective passes |

```bash
python3 labs/slow-scan/tests/check_lab.py
python3 -m unittest discover -s labs/slow-scan/tests -v
bash labs/slow-scan/tests/runtime_check.sh          # --rebuild to build first, --slow for the 2.5 min slow scan
bash labs/slow-scan/tests/solve.sh                  # about 7 min; use a fresh lab: rebuild slow-scan -f
```

`tests/` lives outside the container directories, so it never ends up in an image.
