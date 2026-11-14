# Rogue IPv6 Router Advertisement (`rogue-ra`)

## Overview

IPv6 hosts normally configure themselves with **SLAAC** and learn their
default router from **ICMPv6 Router Advertisements (RAs)**.  The protocol has
no built-in authentication, so any host on the link can advertise itself as a
router.  In this lab you will attack a host with a forged RA, watch a monitor
detect the attack, and then harden the victim against it.

The lab has two IPv6 subnets:

| Container | Network    | IPv4        | IPv6                     | Role |
|-----------|------------|-------------|--------------------------|------|
| `router`  | VICTIM_LAN | 172.25.10.1 | 2001:db8:1:1::1          | Legitimate IPv6 router (radvd) |
| `router`  | SERVER_LAN | 172.25.20.1 | 2001:db8:1:2::1          | Router for the server subnet |
| `victim`  | VICTIM_LAN | 172.25.10.10| 2001:db8:1:1::10         | Host that uses SLAAC/RA |
| `attacker`| VICTIM_LAN | 172.25.10.66| 2001:db8:1:1::66         | Sends forged RAs |
| `monitor` | VICTIM_LAN | 172.25.10.20| 2001:db8:1:1::20         | Passive RA detector |
| `server`  | SERVER_LAN | 172.25.20.10| 2001:db8:1:2::10         | Benign IPv6 HTTP server |

The router's link-local address on `VICTIM_LAN` is
`fe80::a8bb:ccff:fe00:1` (EUI-64 of MAC `aa:bb:cc:00:00:01`).
The victim deliberately has **no static default route**: it must learn one
from the legitimate router's RAs.

All containers run with passwordless `sudo`.

Artifacts used by the automated assessment are written to
`~/.local/result/` on each container.

## Starting the lab

Build the lab images once with:

```bash
rebuild rogue-ra
```

Then start it with `labtainer rogue-ra`, or with `labtainer rogue-ra -r` if
the lab has been run before.  `-r` creates a fresh instance so the fixed MAC
addresses in `start.config` are applied; the router's link-local address
`fe80::a8bb:ccff:fe00:1` depends on them.

## Learning objectives

1. Explain how SLAAC and NDP depend on unauthenticated Router Advertisements.
2. Send a forged RA that makes a host discard its legitimate default router.
3. Detect the attack by validating the RA's link-local address against its
   Ethernet source address.
4. Apply a host-level RA guard and restore connectivity.
5. Evaluate the attack and the defense using logs and measurements.

## Tasks

### 1. Establish the baseline (victim)

In the **victim** terminal:

```bash
./start_benign.sh
sleep 4
tail -n 5 ~/.local/result/benign.log
./check_victim.sh
```

`benign.log` should contain `RESULT OK` lines and `check_victim.sh` should
show a default route learned from `fe80::a8bb:ccff:fe00:1` and `0% packet
loss`.  Leave the benign traffic running.

### 2. Start the detector (monitor)

In the **monitor** terminal:

```bash
./run_detector.sh
```

Wait until the detector prints:

```
learned legitimate router ll=fe80::a8bb:ccff:fe00:1 mac=aa:bb:cc:00:00:01
```

Do not continue until the legitimate router has been learned.

### 3. Launch the attack (attacker)

In the **attacker** terminal:

```bash
./run_attack.sh
```

The tool prints one `sent RA` line per forged advertisement.  It sends
Router Advertisements that carry the **real router's link-local address** but
are sent from the **attacker's Ethernet address**, with Router Lifetime 0.

### 4. Observe the effect (victim and monitor)

In the **victim** terminal:

```bash
./check_victim.sh
tail -n 5 ~/.local/result/benign.log
```

The default route should disappear (or flap) and `ping -6` should report
packet loss.  The benign traffic log should switch to `RESULT FAIL`.

In the **monitor** terminal you should see alert lines such as:

```
ALERT ll_mac_mismatch src_ll=fe80::a8bb:ccff:fe00:1 src_mac=aa:bb:cc:00:00:66
```

### 5. Defend the victim (attack still running)

In the **victim** terminal:

```bash
./harden_host.sh
./check_victim.sh
cat ~/.local/result/defense_status.txt
```

`harden_host.sh` installs an `ip6tables` RA guard that drops advertisements
whose Ethernet source is not the real router, removes the bogus default
route, and installs a static default route via the legitimate router.  It
tries the legacy `ip6tables` backend first and, if that filter table is
unavailable, the `ip6tables-nft` backend.  Only if neither backend can
install the rule does it fall back to `accept_ra=0`, which makes the host
ignore all Router Advertisements while keeping the static route.

`defense_status.txt` should contain `DEFENSE_OK`, `check_victim.sh` should
show `0% packet loss`, and `benign.log` should return to `RESULT OK`.

### 6. Stop the tools

Stop `run_attack.sh` (attacker) and `run_detector.sh` (monitor) with
`Ctrl-C`.  Inspect the collected evidence:

```bash
# attacker
cat ~/.local/result/attack.log

# monitor
cat ~/.local/result/alerts.jsonl

# victim
cat ~/.local/result/defense_rules.txt
```

## Questions

1. Why does the victim accept the forged RA even though the Ethernet source
   address belongs to another host?
2. The detector compares the RA's link-local source with the EUI-64 address
   derived from the Ethernet source.  Which attack variant would defeat this
   check, and what defense would still work?
3. What happens if the attacker is stopped before the defense is applied?
   Why is the effect only temporary?
4. Why is a static default route on the victim a valid mitigation in this
   lab, and why is it not a general solution in a real network?
5. Which of the three RA fields (source address, Router Lifetime, source
   link-layer option) is most useful for detection, and why?

## Cleanup

Leave the lab with `stoplab` on the host.  Your artifacts are collected
automatically for grading.
