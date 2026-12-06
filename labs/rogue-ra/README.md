# rogue-ra -- Rogue IPv6 Router Advertisement

A Labtainers lab in which a host that relies on SLAAC/NDP is attacked with
forged ICMPv6 Router Advertisements, detected by a passive monitor, and
protected with a layered host-level RA guard.  Addresses and attack timing are
parameterized per student.

## Topology

```
        VICTIM_LAN 172.25.10.0/24 / 2001:db8:<L1A>:<L1B>::/64
   +-----------+    +-----------+    +-----------+    +-----------+
   |  victim   |    | attacker  |    |  monitor  |    |  router   |
   | .10 / IID |    | .66 / IID |    | .20 / IID |    | .1 / ::1  |
   +-----------+    +-----------+    +-----------+    +-----+-----+
                                                             |
                             SERVER_LAN 172.25.20.0/24 / 2001:db8:<L2A>:<L2B>::/64
                                                             |
                                                       +-----+-----+
                                                       |  server   |
                                                       | .10 / IID |
                                                       +-----------+
```

The random prefix hextets and host interface identifiers are defined in
`/home/ubuntu/lab_env.sh` on every container.  The router advertises the
victim LAN prefix with radvd.  The victim has a static global address but no
static default route: it learns `fe80::a8bb:ccff:fe00:1` (the router) from
RAs.  The router MAC is fixed so the attack and defense can target its known
link-local address.

## Attack

`attacker/rogue_ra.py` supports three modes:

| Mode | Behaviour |
|------|-----------|
| `spoof-legit` (default) | RAs with the legitimate router's link-local address but the attacker's MAC, Router Lifetime 0 |
| `own` | RAs from the attacker's own link-local address (classic rogue router) |
| `redirect` | own link-local address, long lifetime, a fake on-link prefix and a fake RDNSS DNS server |

The default attack makes the victim remove its legitimate default route, so it
cannot reach the server.  The redirect variant also poisons the victim's
prefix and DNS view.

## Detection

`monitor/ra_detector.py` learns the legitimate router, its prefix and its
RDNSS addresses from the first well-formed RA, then raises alerts for:

* `unknown_router` -- RA from a different link-local address;
* `ll_mac_mismatch` -- learned router address sent from a different MAC;
* `legit_router_withdraw` -- learned router advertises lifetime 0;
* `rogue_prefix` -- a new on-link prefix;
* `rogue_dns` -- a new RDNSS address;
* `suspicious_ra_before_learning` -- malformed/withdrawing RA before learning.

Alerts are JSON lines in `~/.local/result/alerts.jsonl` with an id and epoch
timestamp.

## Defense

`victim/harden_host.sh` applies a layered defense: an `ip6tables` rule that
drops RAs whose Ethernet source is not the real router (legacy backend, then
`ip6tables-nft`), `accept_ra_defrtr=0`, a static default route via the
legitimate router, and a pinned neighbor entry.  It then probes ICMPv6, HTTP
and DNS and writes `DEFENSE_OK` / `RECOVERY_OK`.  If neither ip6tables backend
is usable it falls back to `accept_ra=0` and keeps the static route.

## Benign traffic

`victim/benign_traffic.sh` performs three ordinary operations per cycle: an
HTTP fetch of a per-student token, an AAAA lookup of `server.rogue-ra.test`
against the lab DNS server, and an ICMPv6 echo request.  It logs per-protocol
latency and an aggregate `RESULT OK`/`RESULT FAIL`.  The server runs a small
standard-library DNS server (`server/dns_server.py`) and Python's
`http.server`.

## Layout

```
config/start.config        containers, IPv4 networks, fixed MACs
config/parameter.config    per-student prefixes, IIDs, interval, fake values, token
dockerfiles/               one student Dockerfile per container
router/                    radvd configuration in _system/etc/rc.local
victim/                    benign traffic, checks, host defense, lab_env.sh
attacker/                  forged RA tool
monitor/                   RA detector
server/                    IPv6 HTTP and DNS servers, token
instr_config/              automated assessment (results + goals)
evaluation/                generated CSV/JSON/Markdown evaluation output
tools/evaluate.py          evaluation harness
tools/fix-permissions.sh   restore executable bits after a Windows checkout
docs/                      student manual and instructor guide
```

## Build and run

From the Labtainers repository root, on a Linux host with Docker:

```bash
bash labs/rogue-ra/tools/fix-permissions.sh
rebuild rogue-ra
```

`rebuild` builds the five student images and creates the two Docker networks.
All IPv6
addresses, routes, radvd, the HTTP server and the DNS server are configured
from `_system/etc/rc.local`, so no manual setup is required.

The lab uses the opt-in `IPV6 yes` NETWORK option.  The option is implemented
in this repository by `scripts/labtainer-student/bin/ParseStartConfig.py` and
`labutils.py`; if only the `labs/rogue-ra` directory is copied into an older
Labtainers checkout, apply that small change first (it is described in the
instructor guide).

The student tasks are in `docs/student-manual.md`; the expected results,
assessment mapping, evaluation procedure and design notes are in
`docs/instructor-guide.md`.

## Evaluation

With the lab running, execute:

```bash
python3 labs/rogue-ra/tools/evaluate.py --reps 3 \
    --scenarios baseline,spoof,own,redirect,defense
```

The harness resets the victim between runs, drives each scenario, and writes
`evaluation/results.csv`, `evaluation/results.json` and
`evaluation/summary.md`.  It measures TP/FP/TN/FN, precision, recall, F1,
detection delay, benign success/failure counts, recovery time and monitor CPU
overhead.

The committed run (three repetitions of all five scenarios) detected 12 of 12
attack runs with no baseline false positives (precision, recall and F1 all
1.00). Detection delay was 0.28 s mean / 0.21 s median, benign success fell
from 100% at baseline to 37.5% during an attack, recovery after the defense
took 1.20 s mean / 0.66 s median, and the monitor used 0.039% CPU on average.
The instructor guide contains the full table and per-run discussion.

## Assessment

| Goal | Artifact |
|------|----------|
| `attack_ran` | `attacker:.local/result/attack.log` contains `sent RA` |
| `attack_detected` | `monitor:.local/result/alerts.jsonl` contains `ALERT` |
| `detection_mismatch` | alerts contain `ll_mac_mismatch` |
| `detection_unknown` | alerts contain `unknown_router` |
| `detection_prefix` | alerts contain `rogue_prefix` |
| `detection_dns` | alerts contain `rogue_dns` |
| `defense_worked` | `victim:.local/result/defense_status.txt` contains `DEFENSE_OK` |
| `recovery_verified` | `defense_status.txt` contains `RECOVERY_OK` |
| `benign_traffic` | `victim:.local/result/benign.log` contains `RESULT OK` |
| `attack_impact` | `benign.log` contains `RESULT FAIL` |
| `benign_http` | `benign.log` contains `HTTP OK` |
| `benign_dns` | `benign.log` contains `DNS OK` |
| `benign_icmp` | `benign.log` contains `ICMP OK` |

## Notes

* Labtainers' `start.config` only assigns IPv4 addresses, so IPv6 is
  configured by the containers themselves at boot.  Interfaces are found by
  their IPv4 address (Docker interface names are not stable).
* Both NETWORK sections in `config/start.config` use `IPV6 yes`.  This makes
  Docker create the bridge networks with IPv6 enabled and install its IPv6
  FORWARD rules.  Without those rules, modern Docker hosts drop bridged IPv6
  frames because the host's IPv6 FORWARD policy is DROP, so Router
  Advertisements never reach the victim.  Docker also assigns each network a
  ULA prefix and each container an automatic address/default route; the
  startup scripts remove those values so that the victim learns its only
  default route from the legitimate router's RAs.
* The router's link-local address (`fe80::a8bb:ccff:fe00:1`) comes from the
  fixed MAC in `start.config`.  Start a fresh instance (`labtainer rogue-ra
  -r`) after a previous run; otherwise Docker may reuse an old endpoint with a
  random MAC and the attack would target the wrong link-local address.
* The Dockerfiles `chmod 0755 /etc/rc.local` so a lost executable bit in a
  non-POSIX checkout cannot break the lab.
* The detector intentionally does not catch an attacker that spoofs both the
  router's link-local address and its MAC; that limitation is discussed in
  the student manual and the instructor guide.

## Acknowledgements

DeepSeek V4.1 Flash was utilized to generate sections of this work, including
text, tables, graphs, code, etc.

This lab builds on the Labtainers framework and uses open-source components
including `radvd`, Scapy, and Python's `http.server`.  Their respective
licenses and documentation apply.
