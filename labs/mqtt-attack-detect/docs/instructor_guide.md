# MQTT Attacks and Protocol-Aware Detection — Instructor / Solution Guide

**Lab:** `mqtt-attack-detect`  **Grade container:** `ids`

## 1. Architecture

Seven containers (six visible + one hidden tap). All MQTT traffic transits the
broker on `IOT_LAN` (172.30.0.0/24), which is mirrored by the Labtainers tap onto
`TAP_LAN` (172.31.0.0/24). The tap does not hand the IDS live IOT_LAN frames:
its labdump client streams the mirrored traffic to the netmon-based `ids`
container, which appends it to a growing capture under `/taps/` (normally
`/taps/iot_lan.pcap` on the Labtainers VM). The IDS follows that file, so it still sees every packet.

| Container | Addr | Role | Auto-started service |
|-----------|------|------|----------------------|
| broker | 172.30.0.10 | Mosquitto 1883, starts insecure | `mosquitto` (insecure `conf.d/lab.conf`) |
| sensors | 172.30.0.21 | 5 benign devices + retained secret | `mqtt-sensors.service` → `sensor_sim.py` |
| actuator | 172.30.0.22 | door-lock/HVAC, obeys `.../lock/cmd` | `mqtt-actuator.service` → `actuator.py` |
| operator | 172.30.0.3x | dashboard + benign generator/bursts | `mqtt-operator.service` → `op_dashboard.py` |
| attacker | 172.30.0.xx | rogue device, student workstation | none (student-driven) |
| ids | 172.31.0.3 | protocol-aware MQTT IDS | `mqtt-ids.service` → `lab/run_ids.sh` → `mqtt_ids.py --follow` |
| tap | — | hidden IOT_LAN→TAP_LAN mirror | n/a |

Benign services and the IDS start automatically after parameterization (from each
container’s `_bin/fixlocal.sh`). The student performs the attacks and the
hardening; the IDS logs alerts throughout.

## 2. Threat model

- **Protected:** smart-building MQTT bus (telemetry, a secret door code, an
  actuator command topic, an operator dashboard).
- **Attacker:** a rogue/compromised device on the IoT LAN. Has IP reachability to
  the broker and can craft arbitrary MQTT packets, but does **not** know the
  topic tree, the device ClientIds, or any credentials, and cannot sniff other
  hosts’ unicast traffic (switched LAN; L2 MitM out of scope).
- **Violated properties:** confidentiality (eavesdropping), integrity/authorization
  (command injection, retained poisoning), authentication (ClientId takeover),
  availability (flooding).
- **Defender:** passive tap + admin access to the broker. Detects and attributes
  attacks with low false positives, then hardens and verifies.

## 3. Reference solution

Benign traffic + IDS are already running at lab start. Execute, on `attacker`:

```bash
bash ~/solve.sh            # runs recon → inject → takeover → flood (A1–A4)
```

`solve.sh` performs:
- `mqtt_attack.py recon` — anonymous CONNECT; SUBSCRIBE `#` and `$SYS/#`; writes
  `recon_loot.txt` (secret line `ACCESSCODE=…`) and `lab/discovered.env`
  (SITE, actuator ClientId, command topic). **Discovery, not guessing.**
- `mqtt_attack.py inject` — PUBLISH `UNLOCK injected` to the discovered command
  topic; poisons retained `.../lock/state`.
- `mqtt_attack.py takeover` — connects with the discovered actuator ClientId
  (clean_session=False) three times, evicting the real actuator.
- `mqtt_attack.py flood <sec>` — hand-crafted CONNECT+PUBLISH flood at the
  individualized rate over raw TCP sockets.

Then harden and verify:

```bash
# on broker:
sudo bash ~/lab/harden.sh
# on attacker:
python3 ~/mqtt_attack.py verify      # writes verify_hardened.txt (HARDENING_OK)
```

`harden.sh` builds `/etc/mosquitto/passwd` from `lab/users.txt`, installs the
per-topic `acl.conf` (least privilege by role; `+` matches the per-student site),
switches the broker to `allow_anonymous false`, adds `max_connections` /
inflight / keepalive limits and `iptables` connlimit+hashlimit on 1883, and
restarts Mosquitto. The benign clients already send their credentials, so
telemetry survives; the anonymous attacker is refused.

Evaluation (on `ids`, after copying the attacker’s `~/attack_truth.log` to
`~/attack_truth.log` on the ids, e.g. with `cat` + copy/paste as in the student
manual, Task G; `analyze.py` reads the alerts from `/var/labresult/ids_alerts.log`):

```bash
python3 ~/analyze.py && cat ~/ids_report.txt
```

## 4. Detector design (`mqtt_ids.py`)

Stateful MQTT 3.1.1 parser over the tap. Only **behavioural** configuration
(`lab/ids.conf`): operator ClientId prefix, command-topic suffix, rate threshold
— **no hard-coded IPs**, so it survives per-student randomization.

Input: `lab/run_ids.sh` waits for the tap capture under `/taps/` (preferring
`IOT_LAN*.pcap`), replays it from the first byte into the FIFO `/tmp/ids.fifo`
with `tail -f` (the Labtainers `sharktap` pattern) and runs
`mqtt_ids.py --follow /tmp/ids.fifo`. `mqtt_ids.py --pcap <file>` does a one-shot
offline replay instead. Each packet is timed by its **capture timestamp**, not the
wall clock. As a result, the R4 rate window, the R3 collision and churn windows,
and detection delay come out the same whether the input is live or replayed.

| Rule | Fires on | Benign behaviour it spares |
|------|----------|----------------------------|
| R1 | SUBSCRIBE `#` / `$SYS/#` | operator’s scoped `site/<SITE>/+/telemetry` |
| R2 | PUBLISH to `*/cmd` from a non-`op-dashboard` ClientId | operator’s authorized commands |
| R3 | same ClientId from a 2nd IP, or reconnect churn | sensors reconnect with distinct, non-overlapping ClientIds; the evicted device (first IP seen for that ClientId) reclaiming its own session |
| R4 | per-source MQTT rate > threshold (1 s window) | operator config bursts stay below threshold |
| R5 | reserved/malformed/oversized packets | well-formed client traffic |

## 5. Expected automated assessment

`gradelab mqtt-attack-detect` evaluates six goals (`instr_config/goals.config`):

| Goal | Passes when |
|------|-------------|
| `eavesdrop_secret` | `recon_loot.txt` contains `ACCESSCODE=` (A1) |
| `command_injected` | `actuator.log` shows `EXEC UNLOCK applied` (A2) |
| `clientid_takeover` | broker log contains `already connected` (A3) |
| `ids_detects_all` | `ids_alerts.log` has ≥1 each of R1,R2,R3,R4 |
| `no_false_alarms` | 0 alerts naming 172.30.0.21 / .22 (benign devices) |
| `hardening_effective` | `verify_hardened.txt` has `HARDENING_OK` **and** operator still received telemetry |

Sample `ids_report.txt` from a real run (19 Dec 2026, Labtainers VM under x86
emulation; values vary per instance):

```
attacker IP (ground truth): 172.30.0.81
benign IPs: 172.30.0.21, 172.30.0.22, 172.30.0.33
Per-attack detection and delay:
  A1_RECON     (R1): DETECTED  delay=0.00s  alerts=1
  A2_INJECT    (R2): DETECTED  delay=0.00s  alerts=1
  A3_TAKEOVER  (R3): DETECTED  delay=3.06s  alerts=1
  A4_FLOOD     (R4): DETECTED  delay=0.23s  alerts=3
  TP=4  FN=0  FP=1
  false positives by benign source: {'172.30.0.33': 1}
  Precision = 0.800   Recall = 1.000   F1 = 0.889
Total alerts: 8
Alerts by rule: {'R2': 2, 'R1': 1, 'R5': 1, 'R3': 1, 'R4': 3}
```

The one false positive is an R2 on the operator (`cid=none`): the IDS saw an
authorized command on a connection whose CONNECT it had not observed, so it
could not attribute it to the `op-dashboard` ClientId. The R5 came from the
broker (a large PUBLISH split across TCP segments). Neither names a sensor or
the actuator, so `no_false_alarms` still passes; both are discussed in §7.
The R3 delay of about 3 s reflects that the takeover is flagged on the second
takeover round, about 3 s after the first.

## 6. Parameterization

`config/parameter.config`: randomized attacker/operator last octets (start.config),
HASH-derived per-student **site id**, **secret access code** and **actuator
ClientId**, and RAND flood-rate / IDS-threshold. Solutions cannot be copied and
the IDS cannot hard-code constants.

## 7. Known limitations & troubleshooting

- **TLS out of scope.** Plaintext MQTT 3.1.1 assumed (common on constrained
  devices). TLS would defeat the passive tap and is left as discussion.
- **R2 evasion:** an attacker that both avoids `$SYS`/`#` recon *and* spoofs the
  `op-dashboard` ClientId could inject a command undetected by R2 alone; discuss
  as a false-negative case (A1’s R1 normally catches the recon first).
- **R3 ownership** is learned from the first CONNECT seen for each ClientId.
  This works because the IDS replays the tap capture from its first byte, which
  includes the devices' start-up CONNECTs. If an attacker were to claim a
  ClientId before the real device ever connected, the roles would be inverted.
  Discuss this as an evasion.
- **Low-and-slow flooding** under the R4 threshold is intentionally detectable
  only by lowering the threshold at the cost of false positives — the core
  precision/recall trade-off (Q5/Q7).
- **Operator R2 false positive (observed in the real run).** If the IDS has no
  CONNECT for the connection that carries an authorized operator command (most
  likely because that CONNECT is not in the capture the IDS read), it cannot
  attribute the command to the `op-dashboard` ClientId and raises R2 with
  `cid=none`, `confidence=medium`. `analyze.py` counts this as a false positive
  (precision 0.80 in the sample run); the grader does not, because
  `no_false_alarms` only covers the fixed sensor/actuator addresses.
- **R5 on the broker (observed in the real run).** A large PUBLISH that spans
  two TCP segments looks truncated to the per-packet parser, so R5 can fire
  with the broker (172.30.0.10) as source. Reassembling TCP streams would remove
  it.
- **connlimit locks out one benign sensor client (observed on the real VM).**
  The sensors host runs six MQTT clients (five devices + `sensor-gateway`) from
  one IP, while `harden.sh` drops new SYNs above 5 concurrent connections per
  source (`--connlimit-above 5`). After hardening the broker held exactly 5
  connections from 172.30.0.21 and `sensor-occ-1` could not reconnect; the
  `MQTT_LIMIT` connlimit counter rises while the attacker is idle. Telemetry
  from the other devices still flows, so `hardening_effective` passes. Raising
  the limit above the largest legitimate host (or using per-user broker limits)
  avoids this; a good discussion point on defense vs. availability.
- **Grading limits.** The telemetry half of `hardening_effective` is already
  true before hardening (no `time_before`), and `ids_detects_all` does not check
  the alert source; `analyze.py` gives the source-aware evaluation.
- If the IDS logs nothing, confirm the tap is delivering traffic: on `ids`,
  `ls -l /taps` must show the IOT_LAN capture growing in size. On the
  Labtainers VM it is named `iot_lan.pcap` (lower case): `run_ids.sh` first
  tries `IOT_LAN*.pcap` and finds it through its fallback pattern. (`tcpdump` on `ids` shows no port-1883 traffic; the mirror arrives as
  the labdump stream on TAP_LAN and is written to `/taps/`.) Then check
  `systemctl status mqtt-ids` and `sudo journalctl -u mqtt-ids` for the
  `run_ids.sh: following /taps/...` line.
- To re-evaluate offline, run `sudo systemctl stop mqtt-ids` and then
  `sudo python3 ~/mqtt_ids.py --pcap /taps/iot_lan.pcap`. Because the replay uses
  capture timestamps, it rebuilds `ids_alerts.log` with the same alerts and times
  as the live run. Note that it overwrites the existing log.
- If benign clients cannot connect after hardening, re-check that `users.txt`
  matches the credentials embedded in the client `lab/*.conf` files.
