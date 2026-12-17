# Rogue DHCP Attack Detection & Automated Layer-2 Mitigation (Labtainers)

**Course:** CENG519 — Network Security Laboratory (Term Project)  
**Author:** Şerif Can TEKİN (Department of Computer Engineering, METU)  
**Repository:** [https://github.com/srfcntkn/Labtainers](https://github.com/srfcntkn/Labtainers) (Branch: `project/2448892-rogue-dhcp`)

A reproducible, session-parameterized, and automatically graded Labtainers module demonstrating DHCPv4 DORA race attacks (Option 3 gateway & Option 6 DNS poisoning) and real-time Layer-2 containment using an inline Linux bridge (`br0`) with Scapy and `ebtables`.

---

## Documentation

- **Student Laboratory Manual (3-page PDF):** [`docs/rogue-dhcp.pdf`](docs/rogue-dhcp.pdf)
- **Instructor & Evaluation Guide:** [`docs/INSTRUCTOR_GUIDE.md`](docs/INSTRUCTOR_GUIDE.md)

---

## Architecture & Containers

To prevent broadcast frames from bypassing inspection on a flat Docker bridge, the lab splits traffic into two isolated Docker networks (`SERVER_NET` and `CLIENT_NET`) bridged inline by `monitor:br0` with Spanning Tree Protocol disabled (`stp_state 0`).

```text
SERVER_NET (10.10.<X>.0/24)      monitor (.2)            CLIENT_NET
  legit-dhcp (.10) --+         +--------------+          (10.10.<X>.0/24)
                     +->[eth0]-|   br0 (L2)   |-[eth1]-> client
  attacker   (.20) --+         | stp_state=0  |          (DHCP lease)
                               +--------------+
```

| Container | Network(s) | MAC Address | IP / Key Components |
| :--- | :--- | :--- | :--- |
| `legit-dhcp` | `SERVER_NET` | `aa:ab:ac:ad:00:10` | IP `.10`, GW `.1` — authorized `dnsmasq` DHCP (`.100–.150`) & `corp.local` DNS |
| `attacker` | `SERVER_NET` | `aa:ab:ac:ad:00:20` | IP `.20` — `attack.py` (Scapy spoofer + UDP/53 fake DNS, `net.ipv4.ip_forward=1`) |
| `monitor` | `SERVER_NET` / `CLIENT_NET` | `eth0: aa:ab:ac:ad:00:02`<br>`eth1: aa:ab:ac:ad:00:03` | Bridge `br0` (`.2`) — `detector.py` (Scapy) & `policy_checker.py` (`ebtables`) |
| `client` | `CLIENT_NET` | `aa:ab:ac:ad:00:30` | DHCP lease — `dhclient`, `/etc/dhcp/dhclient-enter-hooks.d/force-resolv`, `traffic_generator.py` |

> **Why both `FORWARD` and `INPUT` chains?** When DHCP replies are broadcast frames, the Linux bridge processes them through `FORWARD` (relaying out `eth1` to `client`) and `INPUT` (local copy to `br0`, where `detector.py` sniffs). Dropping rogue UDP/67 frames in both chains blocks the victim-facing attack and suppresses duplicate alerts.

---

## Session Parameterization (`/etc/rogue-dhcp/config.env`)

`config/parameter.config` injects three per-session values via `RAND_REPLACE_UNIQUE` before startup:

| Parameter | Range | Affected Keys | Purpose |
| :--- | :---: | :--- | :--- |
| `SUBNET_OCTET` | `15–240` | `SUBNET_CIDR`, `LEGIT_*`, `ROGUE_*` | Randomizes `10.10.<SUBNET_OCTET>.0/24` |
| `ROGUE_HOST_OCTET` | `201–250` | `ROGUE_OFFER_IP` | Unique IP lease offered by `attack.py` |
| `LEASE_SECONDS` | `90–180` | `LEASE_TIME` | DHCP lease duration advertised (seconds) |

---

## Quick Start

> **Important:** Run all Labtainers host commands from `<Labtainers-root>/scripts/labtainer-student/`. Running them from the repository root prints `Config file ../../config/labtainer.config does not exists!`.

```bash
cd <Labtainers-root>/scripts/labtainer-student
labtainer rogue-dhcp
```

### Summary Workflow

1. **Task 1 — Baseline (`client`):**
   ```bash
   cat /etc/rogue-dhcp/config.env
   python3 /opt/rogue-dhcp/traffic_generator.py --cycles 2 --interval 1
   ip route | grep default && cat /etc/resolv.conf && dig +short corp.local
   ```
2. **Task 2 — Attack & Passive Detection (`monitor`, `attacker`, `client`):**
   ```bash
   # [monitor]
   sudo python3 /opt/rogue-dhcp/detector.py
   # [attacker]
   sudo python3 /opt/rogue-dhcp/attack.py
   # [client]
   sudo dhclient -r eth0 && sudo dhclient -1 eth0
   ip route | grep default && cat /etc/resolv.conf && dig +short corp.local
   python3 /opt/rogue-dhcp/traffic_generator.py --cycles 1 --interval 1
   ```
3. **Task 3 — Active Mitigation & Recovery (`monitor`, `client`):**
   ```bash
   # [monitor] Stop passive mode (Ctrl+C), then run:
   sudo python3 /opt/rogue-dhcp/detector.py --defend
   # [client] 1st renewal triggers ebtables rule; 2nd restores clean lease
   sudo dhclient -r eth0 && sudo dhclient -1 eth0
   sudo dhclient -r eth0 && sudo dhclient -1 eth0
   ip route | grep default && cat /etc/resolv.conf && dig +short corp.local
   # [monitor] Optional verification:
   sudo ebtables -L --Lc
   ```
4. **Task 4 — Grading & Shutdown (`host`, `monitor`):**
   ```bash
   # [host] from scripts/labtainer-student/
   checkwork rogue-dhcp
   stoplab rogue-dhcp

   # [monitor] Only if repeating an experiment:
   sudo python3 /opt/rogue-dhcp/policy_checker.py --clear
   ```

---

## Automated Grading Criteria (`checkwork rogue-dhcp`)

| Goal Name | Source Log File | Match Pattern | Pass Rule |
| :--- | :--- | :--- | :---: |
| `benign_traffic_ok` | `client:/var/log/client_traffic.log` | `"cycle"` | `count > 0` |
| `attack_detected` | `monitor:/var/log/detector.log` | `ALERT_ROGUE_DHCP` | `count > 0` |
| `attack_mitigated` | `monitor:/var/log/defense.log` | `BLOCK_APPLIED` | `count > 0` |
| `legit_service_verified` | `monitor:/var/log/detector.log` | `LEGIT_DHCP_VERIFIED` | `count > 1` |

---

## Recorded Sample Evaluation

From the post-hardening verification session (commit `6bf04a96`, December 17, 2026; `10.10.48.0/24`, rogue offer `.229`, `99 s` lease):

- **Inspected frames:** 16 (`8 DHCPOFFER`, `8 DHCPACK`; 9 Phase 2, 7 Phase 3)
- **Detection accuracy:** Precision `1.0000`, Recall `1.0000` (0 FP, 0 FN)
- **Reaction time (`--defend`):** `75.5 ms` (Scapy capture to `BLOCK_APPLIED`, `rc: 0`)
- **Dropped rogue traffic:** 2 frames (`604 bytes` total) per chain (`4` chain-level hits, `1,208 bytes` combined); client recovered to `.146/24` (GW `.1`, DNS `.10`)

---

## Known Limitations & Future Work

Because kernel `ebtables` mitigation filters by Ethernet source MAC, an attacker sharing the same ingress port (`eth0`) can spoof `LEGIT_SERVER_MAC`. Built-in guards skip auto-blocking (`BLOCK_SKIPPED_WHITELIST_MAC` / `BLOCK_REFUSED_WHITELIST_MAC`) to prevent self-DoS, but permanent protection requires **port-based DHCP Snooping** on trusted/untrusted switch ports. Natural extensions include adding a third untrusted access port, DHCP starvation rate-limiting, and IPv6 Rogue Router Advertisement filtering.

---

## References

1. R. Droms, *Dynamic Host Configuration Protocol*, IETF RFC 2131, Mar. 1997.
2. S. Alexander and R. Droms, *DHCP Options and BOOTP Vendor Extensions* (Option 3/6), IETF RFC 2132, Mar. 1997.
3. M. F. Thompson and C. E. Irvine, *Labtainers: A Framework for Parameterized Cybersecurity Labs Using Containers*, Proc. USENIX ASE, 2018.
4. B. De Schuymer et al., *ebtables: Ethernet Bridge Frame Table Administration*, Linux Netfilter Documentation.
5. Open-source tools used: Scapy, dnsmasq, and isc-dhcp-client.
