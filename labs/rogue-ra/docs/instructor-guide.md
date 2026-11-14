# rogue-ra -- instructor guide

## Scenario

The victim is an IPv6 host that relies on SLAAC/NDP for its default router.
The attacker sends forged Router Advertisements that impersonate the
legitimate router's link-local address (`fe80::a8bb:ccff:fe00:1`) but are
sent from the attacker's MAC (`aa:bb:cc:00:00:66`) with Router Lifetime 0.
The victim removes its legitimate default route and loses connectivity to
the server subnet.

The monitor learns the legitimate router from the first well-formed RA with a
non-zero lifetime and alerts when the link-local source no longer matches the
Ethernet source (`ll_mac_mismatch`), or when an unknown router appears.

The host defense drops RAs whose Ethernet source is not the real router
(`ip6tables -m mac`), removes the bogus default route, and installs a static
default route via the legitimate router.  It tries the legacy `ip6tables`
backend and then `ip6tables-nft`, because some kernels/containers provide only
one of them.  If neither backend can install the rule, it instead sets
`accept_ra=0` on the interface, which ignores all Router Advertisements while
the static route remains.

## Threat model

| Item | Description |
|------|-------------|
| Asset | The victim's IPv6 default route and its connectivity to the benign server. |
| Adversary | A host on the same layer-2 segment (`VICTIM_LAN`) that can send raw IPv6 packets. |
| Capabilities | The adversary can spoof the IPv6 source address (the router's link-local address) and can send RAs at an arbitrary rate. In the default variant it does **not** spoof the router's Ethernet address. |
| Assumptions | The victim accepts RAs (`accept_ra=1`), there is no SEND (RFC 3971) and no switch-level RA-Guard, and the legitimate router is not under attack. |
| Impact | The victim removes its legitimate default route and loses connectivity to the server subnet (denial of service). |
| Out of scope | MAC spoofing, switch/RA-Guard attacks, attacks on the router itself, and IPv6 header manipulation beyond the RA. |

## Experimental evaluation

The artifacts support a small quantitative evaluation.  Run the lab in three
phases and keep the logs:

1. **Baseline** -- start the benign traffic and the detector, do not attack for
   at least 30 seconds.  Any alert in this phase is a false positive (FP).
2. **Attack** -- start `run_attack.sh` for at least 30 seconds.  Alerts whose
   timestamp falls in the attack window are true positives (TP); an attack
   window with no alert is a false negative (FN).
3. **Defense** -- run `harden_host.sh` while the attack continues, then stop the
   attack.  The `DEFENSE_OK` marker confirms the recovery.

Useful measurements:

| Metric | How to obtain it |
|--------|------------------|
| TP | ALERT records in `monitor:~/.local/result/alerts.jsonl` with a timestamp inside the attack window |
| FP | ALERT records outside the attack window (baseline or after the attack stops) |
| FN | attack windows in which no alert was recorded |
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| F1 | 2 * precision * recall / (precision + recall) |
| Detection latency | first alert timestamp minus the first `sent RA` timestamp in `attacker:~/.local/result/attack.log` |
| Recovery time | first `RESULT OK` in `victim:~/.local/result/benign.log` after `defense_status.txt` was written |

The detector deliberately rate-limits identical alerts to one every two
seconds, so compare *episodes* rather than individual RA packets.

## Expected results

| Step | Expected observation |
|------|----------------------|
| Baseline | `ip -6 route` shows `default via fe80::a8bb:ccff:fe00:1 ... proto ra`; `ping -6 2001:db8:1:2::10` reports `0% packet loss`; `benign.log` contains `RESULT OK` |
| Attack | default route disappears or flaps; `ping -6` reports packet loss; `benign.log` contains `RESULT FAIL`; monitor prints `ALERT ll_mac_mismatch` |
| Defense | `defense_status.txt` contains `DEFENSE_OK`; `ping -6` reports `0% packet loss`; `benign.log` returns to `RESULT OK` |

## Automated assessment

`instr_config/results.config` extracts four values:
`attack_sent`, `alerts`, `defense_ok`, `benign_ok`.
`instr_config/goals.config` maps them to four goals:

| Goal | Result | Meaning |
|------|--------|---------|
| `attack_ran` | `attack_sent` | the attacker sent at least one forged RA |
| `attack_detected` | `alerts` | the monitor recorded at least one ALERT |
| `defense_worked` | `defense_ok` | the victim recorded `DEFENSE_OK` |
| `benign_traffic` | `benign_ok` | at least one benign HTTP fetch succeeded |

Run the standard Labtainers grading workflow (for example `checkwork` while
the lab is running, or `gradelab` on the collected artifact zip) to evaluate
the goals.

## Parameterization

`config/parameter.config` provides two per-student values:

1. **Attack interval** -- `RAND_REPLACE` replaces `__INTERVAL_MS__` in
   `attacker:attack_defaults.sh` with a value between 300 and 900 ms.
   Verify with `cat ~/attack_defaults.sh` on the attacker.
2. **Benign token** -- `HASH_REPLACE` derives the same MD5 token from the lab
   instance seed for `server:token.txt` and `victim:token.txt`.  The victim
   only counts a fetch as successful when the returned token matches its own
   copy, so the result cannot be faked by serving an arbitrary page.

## Design notes and limitations

* **IPv6 over IPv4 networks.** Labtainers' `start.config` assigns IPv4
  addresses only, so each container configures its IPv6 addresses, routes and
  services from `_system/etc/rc.local`.  Interfaces are discovered by their
  IPv4 address instead of assuming `eth0`/`eth1`.
* **rc.local ordering.** The base image's `waitparam.service` runs before
  `rc-local.service`, so parameterized files (such as `token.txt`) are ready
  when `rc.local` executes.  The Dockerfiles also `chmod 0755 /etc/rc.local`
  so a lost executable bit in the repository cannot break the lab.
* **Spoofing variant.** If the attacker also spoofs the router's MAC, the
  detector's link-local/MAC comparison no longer catches the attack.  Real
  defenses for that variant are Switch/RA-Guard and SEND (RFC 3971); this is
  a good discussion point for question 2 in the student manual.
* **Recovery without the defense.** When the attacker stops, the legitimate
  router's next RA restores the default route within a few seconds.  The
  defense task is therefore performed while the attack is still running.
* **Fixed MACs and clean starts.** `start.config` assigns fixed MACs so the
  router's `VICTIM_LAN` link-local address is deterministic.  Start a fresh
  instance (`labtainer rogue-ra -r`) after a previous run; reusing Docker
  endpoints can leave the router with a random MAC, in which case the attack
  and the defense would not target the legitimate link-local address.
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
  RAs.  The `IPV6` network option is a small, opt-in addition to
  `ParseStartConfig.py` and `CreateSubnets` in `labutils.py`; labs that do
  not set it are unchanged.

## Troubleshooting

| Symptom | Check |
|---------|-------|
| No default route on the victim | `systemctl status radvd` on the router; `ip -6 addr` on both sides; `sysctl net.ipv6.conf.all.disable_ipv6` |
| Victim receives no RAs at all | confirm both networks report `EnableIPv6: true` in `docker network inspect`; `docker network ls` should show fresh `victim_lan`/`server_lan` networks.  If an old IPv4-only network survived, run `stoplab` (or `docker network rm victim_lan server_lan`) and start again |
| Detector sees no packets | run it with `sudo`; check the interface found by the IPv4 address; `tcpdump -i <iface> icmp6` |
| Attack has no effect | confirm the victim's `accept_ra=1` and `accept_ra_defrtr=1`; confirm the attacker sends from the victim LAN; confirm the router's `VICTIM_LAN` link-local is `fe80::a8bb:ccff:fe00:1` (start a fresh instance with `-r` if not) |
| Defense cannot install the MAC rule | both `ip6tables` and `ip6tables-nft` failed; the fallback sets `accept_ra=0` and keeps the static route.  Check `defense_rules.txt` and the `defense.log` line that names the backend used |
| Benign traffic never succeeds | `curl -g -6 http://[2001:db8:1:2::10]:8080/token.txt` from the victim; check `systemctl status`/`/var/log/rogue-ra-http.log` on the server |
