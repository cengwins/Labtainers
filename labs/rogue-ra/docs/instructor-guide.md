# rogue-ra -- instructor guide

## Scenario

The victim is an IPv6 host that relies on SLAAC/NDP for its default router.
Both lab subnets use per-student `2001:db8:` prefixes and host interface
identifiers.  The attacker is a host on the same layer-2 segment.  It sends
forged Router Advertisements; the default variant impersonates the legitimate
router's link-local address (`fe80::a8bb:ccff:fe00:1`) while sending from the
attacker's MAC, with Router Lifetime 0.  The victim removes its legitimate
default route and loses connectivity to the server subnet.

The monitor learns the legitimate router, its on-link prefix and its RDNSS
addresses from the first well-formed RA.  It then alerts on:

| Reason | Meaning |
|--------|---------|
| `unknown_router` | RA from a link-local address other than the learned router |
| `ll_mac_mismatch` | learned router's link-local source sent from a different MAC |
| `legit_router_withdraw` | learned router advertises Router Lifetime 0 |
| `rogue_prefix` | a new on-link prefix advertised by the router address |
| `rogue_dns` | a new RDNSS address advertised by the router address |
| `suspicious_ra_before_learning` | malformed/withdrawing RA seen before a router is learned |

The host defense drops RAs whose Ethernet source is not the real router
(`ip6tables -m mac`), sets `accept_ra_defrtr=0`, installs a static default
route via the legitimate router, pins the router's link-local address to its
real MAC, and probes ICMPv6, HTTP and DNS before writing `DEFENSE_OK` and
`RECOVERY_OK`.

## Attack variants

`attacker/rogue_ra.py` supports three modes:

| Mode | RA contents | Primary detector signal |
|------|-------------|-------------------------|
| `spoof-legit` (default) | real router link-local, attacker MAC, lifetime 0 | `ll_mac_mismatch` (and `legit_router_withdraw` when the source matches) |
| `own` | attacker's own link-local, long lifetime (black-hole route) | `unknown_router` |
| `redirect` | attacker's own link-local, long lifetime, fake prefix + fake RDNSS | `unknown_router`, `rogue_prefix`, `rogue_dns` |

## Threat model

| Item | Description |
|------|-------------|
| Asset | The victim's IPv6 default route, DNS configuration and its connectivity to the benign server. |
| Adversary | A host on the same layer-2 segment (`VICTIM_LAN`) that can send raw IPv6 packets. |
| Capabilities | The adversary can spoof the IPv6 source address and send RAs at an arbitrary rate.  In the default variant it does **not** spoof the router's Ethernet address.  In `redirect` it advertises a fake prefix and DNS server. |
| Assumptions | The victim accepts RAs (`accept_ra=1`), there is no SEND (RFC 3971) and no switch-level RA-Guard, and the legitimate router is not under attack. |
| Impact | The victim removes its legitimate default route and loses connectivity to the server subnet (denial of service); a redirect variant can also poison its prefix and DNS view. |
| Out of scope | MAC spoofing, switch/RA-Guard attacks, attacks on the router itself, and IPv6 header manipulation beyond the RA. |

## Resources used by the scenario

The benign workload models ordinary client behavior on the victim:

* HTTP: fetch `token.txt` from `http://[$SERVER6]:$HTTP_PORT/` and compare it
  with the per-student token;
* DNS: resolve `server.rogue-ra.test` (AAAA) against the lab DNS server;
* ICMPv6: one echo request to the server.

Each cycle logs per-protocol status and latency plus one aggregate
`RESULT OK`/`RESULT FAIL`.  The server also logs every DNS query.

## Experimental evaluation

A harness automates the experiment on a running lab.  It resets the victim's
RA/route/iptables state between runs (without restarting containers), starts
the detector and benign traffic, waits for the router to be learned, then
drives a scenario.  It parses the same artifacts that the assessment uses and
writes per-run CSV plus JSON and Markdown summaries.

```bash
cd ~/Desktop/Labtainers
python3 labs/rogue-ra/tools/evaluate.py --reps 3 \
    --scenarios baseline,spoof,own,redirect,defense
```

Outputs are written to `labs/rogue-ra/evaluation/`:

* `results.csv` -- one row per scenario/rep;
* `results.json` -- machine-readable summary plus raw rows;
* `summary.md` -- human-readable summary.

Scenarios:

| Scenario | Attack | Purpose |
|----------|--------|---------|
| `baseline` | none | false-positive check |
| `spoof` | `spoof-legit` | default attack |
| `own` | `own` | plain rogue router |
| `redirect` | `redirect` | prefix/DNS hijack |
| `defense` | `spoof-legit`, then `harden_host.sh` while the attack continues | recovery and impact |

The harness uses short windows by default (8 s baseline, 10 s attack, 4 s
post-action); pass `--baseline`, `--attack` and `--post` to change them.
Detection is evaluated per scenario run: an attack run with at least one
post-attack ALERT is a true positive, an attack run without one is a false
negative, and a baseline run with an ALERT is a false positive.

### Measured results

The committed evaluation artifacts (`evaluation/results.csv`,
`evaluation/results.json`, `evaluation/summary.md`) hold the latest run.  The
harness reports:

| Metric | How it is computed |
|--------|--------------------|
| TP / FP / TN / FN | per scenario run, from ALERT timestamps versus the attack window |
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| F1 | 2 * precision * recall / (precision + recall) |
| Detection delay | first post-attack ALERT epoch minus attack start |
| Benign success rate | `RESULT OK` / (`RESULT OK` + `RESULT FAIL`) per phase |
| Blocked traffic | count of `RESULT FAIL` cycles during the attack window |
| Recovery time | first `RESULT OK` after the defense starts |
| Monitor overhead | mean `docker stats` CPU percentage of the monitor container |

Measured on 6 December 2026 with three repetitions of each scenario (8 s
baseline, 10 s attack, 4 s post-action window):

| Metric | Result |
|--------|--------|
| Runs (3 reps x 5 scenarios) | 15 |
| TP / FP / TN / FN | 12 / 0 / 15 / 0 |
| Precision / recall / F1 | 1.00 / 1.00 / 1.00 |
| Detection delay, mean / median (min-max) | 0.28 / 0.21 s (0.19-0.94 s) |
| Benign success, baseline | 100.0% (59 OK / 0 FAIL) |
| Benign success, during attack | 37.5% (15 OK / 25 FAIL) |
| Recovery time, mean / median | 1.20 / 0.66 s (3 runs) |
| Monitor CPU overhead, mean | 0.039 % |

All twelve attack runs were detected; none of the three baseline runs
produced a false alert. Benign success falls from 100% at baseline to
37.5% while an attack is active, and every defense run recorded both
`DEFENSE_OK` and `RECOVERY_OK`. The per-run data is in
`evaluation/results.csv`; `evaluation/summary.md` holds the same
summary in human-readable form.

## Expected results

| Step | Expected observation |
|------|----------------------|
| Baseline | `ip -6 route` shows `default via fe80::a8bb:ccff:fe00:1 ... proto ra`; `ping -6 $SERVER6` reports `0% packet loss`; `benign.log` contains `RESULT OK` for HTTP, DNS and ICMP |
| Attack | default route disappears or flaps; `ping -6` reports packet loss; `benign.log` contains `RESULT FAIL`; monitor records `ll_mac_mismatch` (or `unknown_router`/`rogue_prefix`/`rogue_dns` for the other modes) |
| Defense | `defense_status.txt` contains `DEFENSE_OK` and `RECOVERY_OK`; `ping -6` reports `0% packet loss`; `benign.log` returns to `RESULT OK` while the attack continues |

The detector rate-limits identical alerts to one every two seconds, so compare
episodes rather than individual RA packets.

## Automated assessment

`instr_config/results.config` extracts thirteen values and
`instr_config/goals.config` maps them to the following goals:

| Goal | Result | Meaning |
|------|--------|---------|
| `attack_ran` | `attack_sent` | the attacker sent at least one forged RA |
| `attack_detected` | `alerts` | the monitor recorded at least one ALERT |
| `detection_mismatch` | `detect_mismatch` | the default spoofed-router attack was identified |
| `detection_unknown` | `detect_unknown` | a plain rogue router was identified |
| `detection_prefix` | `detect_prefix` | the fake on-link prefix was identified |
| `detection_dns` | `detect_dns` | the fake RDNSS address was identified |
| `defense_worked` | `defense_ok` | the victim recorded `DEFENSE_OK` |
| `recovery_verified` | `recovery_ok` | the victim recorded `RECOVERY_OK` |
| `benign_traffic` | `benign_ok` | at least one complete benign cycle succeeded |
| `attack_impact` | `benign_fail` | the attack actually disrupted benign traffic |
| `benign_http` | `http_ok` | an HTTP fetch succeeded |
| `benign_dns` | `dns_ok` | a DNS query succeeded |
| `benign_icmp` | `icmp_ok` | an ICMPv6 echo succeeded |

Run the standard Labtainers grading workflow (for example `checkwork` while
the lab is running, or `gradelab` on the collected artifact zip) to evaluate
the goals.

## Parameterization

`config/parameter.config` generates the per-student values.  All RAND_REPLACE
entries use hexadecimal bounds and are replaced in `lab_env.sh` on all five
containers, in the same parse order and with the same lab seed:

| Value | Range | Purpose |
|-------|-------|---------|
| `LAN1_A`, `LAN1_B` | `0x1000-0x1fff`, `0x2000-0x2fff` | victim LAN prefix `2001:db8:<A>:<B>::/64` |
| `LAN2_A`, `LAN2_B` | `0x3000-0x3fff`, `0x4000-0x4fff` | server LAN prefix |
| `VICTIM_IID` | `0x5000-0x5fff` | victim IID |
| `MONITOR_IID` | `0x6000-0x6fff` | monitor IID |
| `ATTACKER_IID` | `0x7000-0x7fff` | attacker IID |
| `SERVER_IID` | `0x8000-0x8fff` | server IID |
| `FAKE_A`, `FAKE_B` | `0x9000-0x9fff`, `0xa000-0xafff` | fake prefix for `redirect` |
| `FAKE_DNS_IID` | `0xb000-0xbfff` | fake DNS address for `redirect` |
| `ATTACK_RATE` | 300-900 ms | default attack interval in `attack_defaults.sh` |
| `BENIGN_TOKEN_*` | seed-derived MD5 | shared HTTP token on server and victim |

Verify with `cat ~/lab_env.sh` and `cat ~/attack_defaults.sh` on the lab
containers.  Different ranges keep host identifiers distinct, while the same
seed keeps all containers consistent.

## Design notes and limitations

* **IPv6 over IPv4 networks.** Labtainers' `start.config` assigns IPv4
  addresses only, so each container configures its IPv6 addresses, routes and
  services from `_system/etc/rc.local`.  Interfaces are discovered by their
  IPv4 address instead of assuming `eth0`/`eth1`.
* **rc.local ordering.** The base image's `waitparam.service` runs before
  `rc-local.service`, so parameterized files (`lab_env.sh`, `token.txt`) are
  ready when `rc.local` executes.  The Dockerfiles also `chmod 0755
  /etc/rc.local` so a lost executable bit in the repository cannot break the
  lab.
* **Router identity.** The router MAC and link-local address are fixed on
  purpose: the attack and defense both target `fe80::a8bb:ccff:fe00:1`.
  Prefixes, host IIDs, the fake prefix/DNS and the attack interval are
  randomized per student.
* **Spoofing variant.** If the attacker also spoofs the router's MAC, the
  detector's link-local/MAC comparison no longer catches the attack.  Real
  defenses for that variant are Switch/RA-Guard and SEND (RFC 3971); this is
  a good discussion point for question 2 in the student manual.
* **Recovery without the defense.** When the attacker stops, the legitimate
  router's next RA restores the default route within a few seconds.  The
  defense task is therefore performed while the attack is still running.
* **Clean starts.** Start a fresh instance (`labtainer rogue-ra -r`) after a
  previous run.  Reusing Docker endpoints can leave the router with a random
  MAC, in which case the attack and the defense would not target the
  legitimate link-local address.
* **Docker IPv6.** Both lab networks use `IPV6 yes` in `config/start.config`.
  Docker therefore creates the bridge networks with IPv6 enabled and installs
  its ip6tables FORWARD rules.  This is required: on current Docker hosts the
  IPv6 FORWARD policy is DROP, and a purely IPv4 Docker network has no IPv6
  ACCEPT rules, so bridged Router Advertisements and Neighbor Discovery
  packets are silently discarded and the victim never learns a default
  route.  Docker also assigns a ULA prefix and an automatic IPv6
  address/default route to each container; the `rc.local` scripts remove
  those automatic values before adding the lab's `2001:db8:` addresses, so
  the victim's only default route is the one learned from the real router's
  RAs.
* **Evaluation reset.** The harness resets the victim's `ip6tables`, sysctls,
  address and default route between runs instead of restarting all five
  containers.  Restarting the full lab takes minutes on a loaded host and
  made the measurement loop impractical.

## Troubleshooting

| Symptom | Check |
|---------|-------|
| No default route on the victim | `systemctl status radvd` on the router; `ip -6 addr` on both sides; `sysctl net.ipv6.conf.all.disable_ipv6` |
| Victim receives no RAs at all | confirm both networks report `EnableIPv6: true` in `docker network inspect`; `docker network ls` should show fresh `victim_lan`/`server_lan` networks.  If an old IPv4-only network survived, run `stoplab` (or `docker network rm victim_lan server_lan`) and start again |
| Detector sees no packets | run it with `sudo`; check the interface found by the IPv4 address; `tcpdump -i <iface> icmp6` |
| Attack has no effect | confirm the victim's `accept_ra=1` and `accept_ra_defrtr=1`; confirm the attacker sends from the victim LAN; confirm the router's `VICTIM_LAN` link-local is `fe80::a8bb:ccff:fe00:1` (start a fresh instance with `-r` if not) |
| Defense cannot install the MAC rule | both `ip6tables` and `ip6tables-nft` failed; the fallback sets `accept_ra=0` and keeps the static route.  Check `defense_rules.txt` and the `defense.log` line that names the backend used |
| Benign HTTP never succeeds | source `~/lab_env.sh` and run `wget -O - "http://[$SERVER6]:$HTTP_PORT/token.txt"` from the victim; check `/var/log/rogue-ra-http.log` on the server |
| Benign DNS never succeeds | check `/var/log/rogue-ra-dns.log` on the server and `dns_queries.log`; run `dig -6 AAAA "$SERVER_NAME" "@$SERVER6"` from the victim |
| `docker exec` hangs | check the host load; a system package update (`unattended-upgrade`/`dpkg`) can starve the containers.  Wait for it to finish and retry |
