# Instructor & Evaluation Guide — `rogue-dhcp` (CENG519)

**Course:** CENG519 — Network Security Laboratory (Term Project)  
**Author:** Şerif Can TEKİN (Department of Computer Engineering, METU)  
**Repository:** https://github.com/srfcntkn/Labtainers (Branch: `project/2448892-rogue-dhcp`)  
**Related Docs:** [Student Manual (`rogue-dhcp.pdf`)](rogue-dhcp.pdf) · [Project Overview (`README.md`)](../README.md)

---

## 1. Host Setup & Rebuild Checklist

Always invoke Labtainers host commands from `<Labtainers-root>/scripts/labtainer-student/`. Running them from the repository root prints `Config file ../../config/labtainer.config does not exists!`.

```bash
cd <Labtainers-root>/scripts/labtainer-student
labtainer rogue-dhcp
```

After modifying files under `_system/` (baked into container images at build time):

```bash
stoplab rogue-dhcp && rebuild rogue-dhcp
```

Key implementation notes for instructors and TAs:

- **Inline bridge & deterministic MACs:** `fixlocal.sh` binds `eth0` (`aa:ab:ac:ad:00:02`, `SERVER_NET`) and `eth1` (`aa:ab:ac:ad:00:03`, `CLIENT_NET`) into `br0` (`.2`) on `monitor` with `stp_state 0` for zero startup delay.
- **Docker `/etc/resolv.conf` workaround:** `client` executes `/etc/dhcp/dhclient-enter-hooks.d/force-resolv` (must stay executable) so `dhclient` DNS updates do not fail with `device or resource busy`.
- **`exec_wrap.sh` heredoc truncation:** Inside container checks, prefer single-line `python3 -c '...'` or script files over multi-line `<< 'EOF'` heredocs.

---

## 2. Automated Grading & Submission Verification

`instr_config/results.config` and `instr_config/goals.config` evaluate four milestones:

| Goal Name | Source Log File | Match Pattern | Pass Rule |
| :--- | :--- | :--- | :---: |
| `benign_traffic_ok` | `client:/var/log/client_traffic.log` | `"cycle"` | `count > 0` |
| `attack_detected` | `monitor:/var/log/detector.log` | `ALERT_ROGUE_DHCP` | `count > 0` |
| `attack_mitigated` | `monitor:/var/log/defense.log` | `BLOCK_APPLIED` | `count > 0` |
| `legit_service_verified` | `monitor:/var/log/detector.log` | `LEGIT_DHCP_VERIFIED` | `count > 1` |

Verify that each student submission includes:

1. Randomized session parameters (`/etc/rogue-dhcp/config.env`: `SUBNET_OCTET` `15–240`, `ROGUE_HOST_OCTET` `201–250`, `LEASE_SECONDS` `90–180`) matching their logs.
2. `checkwork rogue-dhcp` output showing `Y` on all four goals.
3. Log excerpts from **`client_traffic.log`**, **`detector.log`**, and **`defense.log`**.
4. Written answers to **Q1–Q6** supported by concrete session evidence (timestamps, IPs, JSON snippets, or `ebtables -L --Lc` counters).

### Reference Benchmark (Recorded Sample Session)

From the post-hardening verification session (commit `6bf04a96`, December 17, 2026; `10.10.48.0/24`, rogue offer `.229`, `99 s` lease):

- **Inspected frames:** 16 (`8 DHCPOFFER`, `8 DHCPACK`; 9 Phase 2, 7 Phase 3)
- **Detection accuracy:** Precision `1.0000`, Recall `1.0000` (0 FP, 0 FN)
- **Reaction time (`--defend`):** `75.5 ms` (Scapy capture to `BLOCK_APPLIED`, `rc: 0`)
- **Dropped rogue traffic:** 2 frames (`604 bytes` total) per chain (`4` chain-level hits, `1,208 bytes` combined); client recovered to `.146/24` (GW `.1`, DNS `.10`)

---

## 3. Model Answer Key (Q1–Q6)

- **Q1 (Inline Bridge Architecture):** Placing all four containers on a single flat Docker network mimics an unmanaged switch where broadcast frames from `attacker` reach `client` directly and bypass `monitor`, defeating both passive inspection and inline `ebtables` drops. Splitting `SERVER_NET` and `CLIENT_NET` forces all traffic through `monitor:br0`. Setting `stp_state=0` eliminates the listening/learning startup delay in this loop-free 2-port topology.
- **Q2 (Dual `ebtables` Chains):** When DHCP replies are broadcast frames, `FORWARD` governs transit out `eth1` toward `client`, while `INPUT` governs local delivery to `br0` (where `detector.py` sniffs).
  - `FORWARD` only: blocks `client` poisoning, but `detector.py` continues receiving rogue frames and emitting duplicate alerts.
  - `INPUT` only: silences `detector.py` logs, while rogue frames still reach `client` and hijack its lease.
- **Q3 (Telemetry vs. Blocking on `multi_offer_anomaly`):** During a DORA race, both `legit-dhcp` and `attacker` answer the same transaction ID (`xid`), so `multi_offer_anomaly=true` can appear alongside legitimate responses too. Blocking solely on that flag risks dropping the authorized server (self-DoS); it must stay telemetry-only while enforcement relies on identity/option validation and the whitelist check.
- **Q4 (Stealthy MitM Indicator):** Because `attacker` enables `net.ipv4.ip_forward=1`, outbound ICMP pings remain reachable and keep `gateway_ping_ok: true` in `client_traffic.log`. Compromise is revealed instead by `ip route` (default gateway `.20`), `/etc/resolv.conf` (DNS `.20`), `dig +short corp.local` (`.20`), and `detector.log` (`ALERT_ROGUE_DHCP` with `IDENTITY_MISMATCH|UNEXPECTED_GATEWAY|UNEXPECTED_DNS`).
- **Q5 (MAC Spoofing & Self-DoS Defense):** `detector.py` checks `identity_ok` and `options_ok` independently. Even when MAC (`aa:ab:ac:ad:00:10`), IP (`.10`), and `server_id` (`.10`) match the whitelist, forged Option 3/6 (`.20`) triggers `options_ok=false` and `ALERT_ROGUE_DHCP` (`UNEXPECTED_GATEWAY|UNEXPECTED_DNS`). Because the frame carries `LEGIT_SERVER_MAC`, auto-blocking is skipped (`BLOCK_SKIPPED_WHITELIST_MAC` in `detector.log`; `CRITICAL_WHITELIST_MAC_SPOOF` / `BLOCK_REFUSED_WHITELIST_MAC` in `defense.log`) to prevent self-DoS against `legit-dhcp`. Enterprise switches eliminate this via **port-based DHCP Snooping**, allowing server replies only on physically trusted uplink ports.
- **Q6 (Docker Environment Constraint):** Docker bind-mounts `/etc/resolv.conf`, causing standard `dhclient-script` updates to fail with `device or resource busy`. Removing `/etc/dhcp/dhclient-enter-hooks.d/force-resolv` prevents Option 6 poisoning and recovery from updating `/etc/resolv.conf`, hiding DNS hijacking during `dig +short corp.local` checks.

---

## 4. Optional Challenge Walkthrough (Spoofed-MAC Scenarios)

Expected behavior on `monitor` across the four scenarios:

| Scenario | `identity_ok` | `options_ok` | Expected Action / Logs |
| :--- | :---: | :---: | :--- |
| **(a)** Legitimate reply (`.10`, `00:10`, Option 3 `.1` / Option 6 `.10`) | `true` | `true` | `alert_reason=OK`, `mitigation_action=NONE` |
| **(b)** Classic rogue reply (`.20`, `00:20`, Option 3/6 `.20`) | `false` | `false` | `BLOCK_REQUESTED` → `BLOCK_APPLIED` (`rc: 0`) |
| **(c)** Partial MAC spoof (`LEGIT_SERVER_MAC`, IP `.20`) | `false` | `false` / varies | Alert raised, `BLOCK_SKIPPED_WHITELIST_MAC` (no self-DoS) |
| **(d)** Full 3-tuple identity spoof + forged Option 3/6 (`.20`) | `true` | `false` | `UNEXPECTED_GATEWAY\|UNEXPECTED_DNS`, `BLOCK_SKIPPED_WHITELIST_MAC` |

Read-only verification snippet on `monitor`:

```bash
grep -in "def \|whitelist\|option" /opt/rogue-dhcp/detector.py /opt/rogue-dhcp/policy_checker.py | head -n 25
grep -E "ALERT_ROGUE_DHCP|BLOCK_SKIPPED_WHITELIST_MAC|BLOCK_REFUSED" /var/log/detector.log /var/log/defense.log || true
```

---

## 5. Troubleshooting Notes for Live Demos & Lab Sessions

- **Task 2 still yields a legitimate lease:** Confirm `attack.py` is running on `attacker`, clear stale `ebtables` rules on `monitor` (`sudo python3 /opt/rogue-dhcp/policy_checker.py --clear`), and re-run `sudo dhclient -r eth0 && sudo dhclient -1 eth0` on `client` (because DHCP replies race, `legit-dhcp` can occasionally answer first).
- **Resetting between experiments:** Run `sudo python3 /opt/rogue-dhcp/policy_checker.py --clear` on `monitor` to remove active drop rules without rebuilding containers.
- **No output or truncated commands inside container:** Avoid multi-line heredocs due to Labtainers' `exec_wrap.sh`; run single-line commands or standalone scripts.
