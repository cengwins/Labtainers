# c2-beacon-detection

Status: it documents
exactly what to run so the environment is reproducible with no undocumented
manual steps.

## Topology

| Container | Network(s) | Address(es) | Role |
|---|---|---|---|
| infected | INTERNAL | 10.77.10.x (per student) | simulated compromised host, runs beacon.py |
| benign | INTERNAL | 10.77.10.y (per student) | benign client, runs benign.py (browsing + periodic update check) |
| gateway | INTERNAL, EXTERNAL | 10.77.10.1 / 10.77.20.1 | routing + firewall mitigation point |
| server | EXTERNAL | 10.77.20.z (per student) | lab-only HTTP responder (server.py): web on 80, update service and C2 endpoint on per-student ports |
| tap | INTERNAL (tapped) | n/a | Labtainers network tap, no interactive terminal |
| monitor | TAP_LAN | 10.77.30.2 | passive observer, runs extract_flows.py / detect.py |

INTERNAL (10.77.10.0/24) is marked `TAP YES`, so `tap` captures all traffic
on it and delivers a live pcap (`/taps/internal.pcap`, named after the tapped network) to `monitor` over the isolated `TAP_LAN`
(10.77.30.0/24) -- the same mechanism used by the `dns` and `plc-traffic`
labs in this repository. `monitor` has no control over `gateway` or
`infected`; it only reads `/taps/internal.pcap`.

## Individualization

`config/parameter.config` derives per-student values from the lab instance
seed (the student's e-mail), so every student sees a different scenario:

| Parameter | Range | Used in |
|---|---|---|
| host part of infected / benign / server IPs | 11-200 (unique) | `start.config`, generator defaults |
| C2 port | 8000-8999 | `beacon.py` default, server `rc.local` |
| update-service port | 9000-9999 | `benign.py` default, server `rc.local` |
| beacon interval (s) | 6-15 | `beacon.py` default |
| update-check interval (s) | 20-45 | `benign.py` default |

The generators' defaults already point at the right server and ports, so no
addresses need to be typed. Use `hostname -I` on a container to see its
address.

## Running the lab

From `scripts/labtainers-student` on a Linux host with Docker (this repo's
designer tooling targets Linux; Windows/Mac Docker Desktop are not
supported by the Labtainers framework itself):

```
rebuild c2-beacon-detection
labtainer c2-beacon-detection
```

`server` starts its HTTP responder automatically via `rc.local`; no manual
step is required for it to be reachable.

## 1. Benign operation

On `benign`:

```
python3 ~/benign.py
```

Runs indefinitely with two activities: irregular web browsing to port 80
(uniform random 2-20 s gaps) and an automated software-update check to the
update service at a nearly constant interval (+/-3% jitter). The update
check is the lab's "hard negative": legitimate but periodic traffic. Leave it running in the background (`&`) or in its own
terminal tab.

## 2. Attack simulation

On `infected`, fixed-interval beaconing:

```
python3 ~/beacon.py
```

Jittered beaconing (same destination, randomized timing):

```
python3 ~/beacon.py --jitter 0.2
```

## 3. Observation

On `monitor`, after letting traffic run for a few minutes:

```
python3 ~/extract_flows.py
cat flows.csv
```

This reads the tap's live capture at `/taps/internal.pcap` and writes one row per
new TCP connection (all destination ports; use `--port N` to restrict),
grouped later by (source, destination, port).

## 4. Detection

Still on `monitor`:

```
python3 ~/detect.py
```

Groups flows by (src, dst, port), computes inter-arrival mean/stdev/CV per
group, and flags a group `suspicious` when it has enough observations and a
low coefficient of variation. Prints a summary table and writes
`report.json`. The `infected` -> `server` group should be flagged
`suspicious`. The benign browsing group should be `benign`, but the benign
update-check group is *also* flagged `suspicious` by this CV-only baseline
-- a false positive the student has to eliminate.

## 5. Defense

On `gateway`, once the suspicious source/destination pair has been
identified from `report.json`:

```
sudo ./defend.sh <infected_ip> <server_ip> <c2_port>
```

## 6. Verification

- On `infected`: beacon requests should now fail/time out.
- On `benign`: browsing and update checks should continue to succeed -- the mitigation is
  scoped to the specific (source, destination, port) tuple, not a blanket
  drop.
- To repeat the exercise, run `sudo ./reset_defense.sh` on `gateway` first.

## Known limitations

- No automated assessment yet (`instr_config` contains stubs only) --
- `detect.py` is the deliberately naive CV-only baseline; it flags the
  benign periodic update check as well as the beacon. Improving it is the
  next step.
