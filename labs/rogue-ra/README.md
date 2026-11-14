# rogue-ra -- Rogue IPv6 Router Advertisement

A Labtainers lab in which a host that relies on SLAAC/NDP is attacked with a
forged ICMPv6 Router Advertisement, detected by a passive monitor, and
protected with a host-level RA guard.

## Topology

```
        VICTIM_LAN 172.25.10.0/24 / 2001:db8:1:1::/64
   +-----------+    +-----------+    +-----------+    +-----------+
   |  victim   |    | attacker  |    |  monitor  |    |  router   |
   | .10 / ::10|    | .66 / ::66|    | .20 / ::20|    | .1 / ::1  |
   +-----------+    +-----------+    +-----------+    +-----+-----+
                                                            |
                              SERVER_LAN 172.25.20.0/24 / 2001:db8:1:2::/64
                                                            |
                                                      +-----+-----+
                                                      |  server   |
                                                      | .10 / ::10|
                                                      +-----------+
```

The router advertises `2001:db8:1:1::/64` on `VICTIM_LAN` with radvd.  The
victim has a static global address but no static default route: it learns
`fe80::a8bb:ccff:fe00:1` (the router) from RAs.

## Attack

`attacker/rogue_ra.py` sends RAs that carry the legitimate router's
link-local address but are sent from the attacker's MAC, with Router
Lifetime 0.  The victim removes its legitimate default route and cannot reach
`2001:db8:1:2::10` (server).

## Detection

`monitor/ra_detector.py` learns the legitimate router from the first
well-formed, non-zero-lifetime RA, then alerts when the link-local source no
longer matches the Ethernet source (`ll_mac_mismatch`) or when an unknown
router appears (`unknown_router`).

## Defense

`victim/harden_host.sh` installs an `ip6tables` rule that drops RAs whose
Ethernet source is not the real router, removes the bogus default route, and
installs a static default route via the legitimate router.  It also pins the
router's link-local address to its real MAC.  The script tries the legacy
`ip6tables` backend and then `ip6tables-nft`; if neither can install the
rule, it falls back to `accept_ra=0` and keeps the static route.

## Layout

```
config/start.config        containers, IPv4 networks, fixed MACs
config/parameter.config    per-student attack interval and benign token
dockerfiles/               one student Dockerfile per container
router/                    radvd configuration in _system/etc/rc.local
victim/                    benign traffic, checks, host defense
attacker/                  forged RA tool
monitor/                   RA detector
server/                    IPv6 HTTP server and token
instr_config/              automated assessment (results + goals)
docs/                      student manual and instructor guide
tools/fix-permissions.sh   restore executable bits after a Windows checkout
```

## Build and run

From the Labtainers repository root, on a Linux host with Docker:

```bash
bash labs/rogue-ra/tools/fix-permissions.sh
rebuild rogue-ra
labtainer rogue-ra -r
```

`rebuild` builds the five student images and creates the two Docker networks.
The `-r` starts a fresh lab instance; use it whenever the lab has been run
before so the fixed MAC addresses in `start.config` are applied.  The first
start may omit it.  All IPv6 addresses, routes, radvd, and the HTTP server are
configured from `_system/etc/rc.local`, so no manual setup is required.

The lab uses the opt-in `IPV6 yes` NETWORK option.  The option is implemented
in this repository by `scripts/labtainer-student/bin/ParseStartConfig.py` and
`labutils.py`; if only the `labs/rogue-ra` directory is copied into an older
Labtainers checkout, apply that small change first (it is described in the
instructor guide).

The student tasks are in `docs/student-manual.md`; the expected results,
assessment mapping and design notes are in `docs/instructor-guide.md`.

## Assessment

| Goal | Artifact |
|------|----------|
| `attack_ran` | `attacker:.local/result/attack.log` contains `sent RA` |
| `attack_detected` | `monitor:.local/result/alerts.jsonl` contains `ALERT` |
| `defense_worked` | `victim:.local/result/defense_status.txt` contains `DEFENSE_OK` |
| `benign_traffic` | `victim:.local/result/benign.log` contains `RESULT OK` |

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
text, tables, graphs, code, etc.  All generated material was
reviewed, tested, and adapted by the author, who is responsible for the final
laboratory implementation and documentation.

This lab builds on the Labtainers framework and uses open-source components
including `radvd`, Scapy, and Python's `http.server`.  Their respective
licenses and documentation apply.
