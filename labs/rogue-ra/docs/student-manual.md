# Rogue IPv6 Router Advertisement (`rogue-ra`)

## Overview

IPv6 hosts normally configure themselves with **SLAAC** and learn their
default router from **ICMPv6 Router Advertisements (RAs)**.  The protocol has
no built-in authentication, so any host on the link can advertise itself as a
router.  In this lab you will attack a host with forged RAs, watch a passive
monitor detect the attack, and then harden the victim while the attack is
still running.

The lab has two IPv6 subnets and five containers:

| Container | Network    | Role |
|-----------|------------|------|
| `router`  | both       | Legitimate IPv6 router (radvd) |
| `victim`  | VICTIM_LAN | Host that relies on SLAAC/RA for its default route |
| `attacker`| VICTIM_LAN | Sends forged RAs (three variants) |
| `monitor` | VICTIM_LAN | Passive RA detector |
| `server`  | SERVER_LAN | Benign IPv6 HTTP and DNS server |

The IPv4 addresses are fixed (victim `172.25.10.10`, attacker
`172.25.10.66`, monitor `172.25.10.20`, server `172.25.20.10`, router
`172.25.10.1`/`172.25.20.1`).  The IPv6 addresses are **per-student**: the
lab instance seed generates two random `/64` prefixes, random host interface
identifiers, a random attack interval, and a random fake prefix/DNS pair.

The shared definitions live in `/home/ubuntu/lab_env.sh` on every container.
Source it to see this instance's values:

```bash
. ~/lab_env.sh
echo "$LAN1_PREFIX  $LAN2_PREFIX"
echo "$VICTIM6  $SERVER6  $SERVER_NAME"
```

The router's link-local address on `VICTIM_LAN` is always
`fe80::a8bb:ccff:fe00:1` (the EUI-64 address of the fixed router MAC
`aa:bb:cc:00:00:01`).  The victim deliberately has **no static default
route**: it must learn one from the legitimate router's RAs.

All containers run with passwordless `sudo`.  Artifacts used by the
automated assessment are written to `~/.local/result/` on each container.

## Starting the lab

Build the lab images and run with:

```bash
cd scripts/labtainer-student
rebuild rogue-ra
```


## Tasks

### 1. Establish the baseline (victim)

In the **victim** terminal:

```bash
./start_benign.sh
sleep 6
tail -n 8 ~/.local/result/benign.log
./check_victim.sh
```

`benign.log` should contain `HTTP OK`, `DNS OK`, `ICMP OK` and one
`RESULT OK` line per cycle.  `check_victim.sh` should show a default route
learned from `fe80::a8bb:ccff:fe00:1` and `0% packet loss`.  Leave the benign
traffic running.

### 2. Start the detector (monitor)

In the **monitor** terminal:

```bash
./run_detector.sh
```

Wait until the detector prints a line like:

```
learned legitimate router ll=fe80::a8bb:ccff:fe00:1 mac=aa:bb:cc:00:00:01 ...
```

Do not continue until the legitimate router, its prefix and its DNS
information have been learned.

### 3. Launch the attacks

In the **attacker** terminal, run each variant for about 50 advertisements
and wait a few seconds between them so the legitimate router can recover.

The default variant withdraws the real router's route (lifetime 0).  The
`own` variant advertises a long-lived route through the attacker, which does
not forward traffic, so the victim black-holes its server traffic.

The tool prints one `sent RA` line per forged advertisement.  For each
variant, repeat the observation steps below and note which detector reasons
appear. 

#### 3.1 Spoof-legit attack (default)

In the **attacker** terminal:

```bash
./run_attack.sh --count 50 
```

In the **victim** terminal, while the attack is running:

```bash
./check_victim.sh
tail -n 8 ~/.local/result/benign.log
```

#### 3.2 Rogue router with a long lifetime

In the **attacker** terminal:

```bash
./run_attack.sh --mode own --count 50 
```

In the **victim** terminal, while the attack is running:

```bash
./check_victim.sh
tail -n 8 ~/.local/result/benign.log
```

#### 3.3 Own router + fake prefix + fake DNS

In the **attacker** terminal:

```bash
./run_attack.sh --mode redirect --count 50 
```

In the **victim** terminal, while the attack is running:

```bash
./check_victim.sh
tail -n 8 ~/.local/result/benign.log
```

### 4. Observe the effect (victim and monitor)

The default route should disappear or flap and `ping -6` should report packet
loss.  The benign traffic log should switch to `RESULT FAIL`.

In the **monitor** terminal you should see alert lines.  The default
`spoof-legit` attack produces:

```
ALERT ll_mac_mismatch src_ll=fe80::a8bb:ccff:fe00:1 src_mac=aa:bb:cc:00:00:66
```

The `own` variant produces `unknown_router`; the `redirect` variant also
produces `rogue_prefix` and `rogue_dns`.  Alerts are stored as JSON lines in
`~/.local/result/alerts.jsonl`.

### 5. Defend the victim

In the **victim** terminal, run:

```bash
./harden_host.sh
```

Then follow the steps 3 and 4 again. After that run:

```bash
cat ~/.local/result/defense_status.txt
```

`harden_host.sh` applies a layered defense:

* an `ip6tables` rule that drops RAs whose Ethernet source is not the real
  router (legacy backend first, then `ip6tables-nft`);
* `accept_ra_defrtr=0`, so a later RA cannot remove the static route;
* a static default route via the legitimate router;
* a pinned neighbor entry for the router's link-local address;
* a recovery probe that checks ICMPv6, HTTP and DNS.

`defense_status.txt` should contain both `DEFENSE_OK` and `RECOVERY_OK`.
`check_victim.sh` should again show `0% packet loss`, and `benign.log` should
return to `RESULT OK` within a few seconds while the attack continues.

### 6. Stop the tools and inspect evidence

Stop `run_attack.sh` and `run_detector.sh` with `Ctrl-C`, then inspect:

```bash
# attacker
cat ~/.local/result/attack.log

# monitor
cat ~/.local/result/alerts.jsonl

# victim
cat ~/.local/result/defense.log ~/.local/result/defense_rules.txt
cat ~/.local/result/benign.log

# server
cat ~/.local/result/dns_queries.log
```

## Evaluation
Under the Labtainers directory, run:

```bash
python3 labs/rogue-ra/tools/evaluate.py --reps 3 \
    --scenarios baseline,spoof,own,redirect,defense
```
evaluation results will be created in /rogue-ra/evaluation folder.

## Automated Assessment
In order to create automated assessment results, run:

```bash
cd scripts/labtainer-student
`checkwork`. 
```

It will create the results in the labtainer_xfer/rogue-ra/rogue-ra.grades.txt file.

## Cleanup
Leave the lab with `stoplab` on the host.
