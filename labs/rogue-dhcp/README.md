# Rogue DHCP Attack Detection & Automated Layer-2 Mitigation (Labtainers)

A containerized, session-parameterized, and automatically graded Labtainers cybersecurity laboratory modeling Rogue DHCP attacks and real-time kernel-level Layer-2 (`ebtables`) mitigation.

## Topology & Components
- **`legit-dhcp` (`SERVER_NET`, `.10` / GW `.1`):** Authorized `dnsmasq` DHCP and local DNS (`corp.local`) server.
- **`attacker` (`SERVER_NET`, `.20`):** Scapy-based rogue DHCP spoofer (`attack.py`) and UDP/53 rogue DNS responder.
- **`monitor` (`br0` L2 Bridge, `.2`):** Inline Linux bridge connecting `SERVER_NET` (`eth0`) and `CLIENT_NET` (`eth1`), running Scapy inspection (`detector.py`) and automated `ebtables` containment (`policy_checker.py`).
- **`client` (`CLIENT_NET`):** Victim workstation running `dhclient` with `force-resolv` hook and automated probes (`traffic_generator.py`).

## Quick Start
```bash
# Build and launch the lab
labtainer rogue-dhcp

# Evaluate the 4 automated milestones after completing tasks
checkwork rogue-dhcp
