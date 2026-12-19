# mqtt-attack-detect — MQTT Attacks and Protocol-Aware Detection (Labtainers)

CENG519 Network Security term project (METU). A new, reusable Labtainers
laboratory that walks a student through the full **Benign → Attack → Observe →
Detect → Defend → Verify** cycle against an insecure MQTT (IoT
publish/subscribe) broker.

- **Authors:** Çağdaş Öztürk (2580884), Ali Rıza Kurt (2589117)
- **Course fork:** https://github.com/cagdassozturk/Labtainers, branch
  `project/2580884-mqtt-attack-detect`
- **Upstream:** https://github.com/cengwins/Labtainers
- **PR title:** `[LAB] mqtt-attack-detect: MQTT attack & protocol-aware detection laboratory`

## Topology

Seven containers: `broker` (Mosquitto, 172.30.0.10), `sensors` (.21),
`actuator` (.22), `operator`, `attacker`, `ids` (on `TAP_LAN`, 172.31.0.3) and a
hidden `tap` that mirrors `IOT_LAN` (172.30.0.0/24) onto `TAP_LAN`
(172.31.0.0/24). The IDS only sees mirrored traffic; it never sits in the path.

## What's here

```
labs/mqtt-attack-detect/
  config/        start.config, parameter.config (individualization), metadata
  dockerfiles/   7 Dockerfiles (broker, sensors, actuator, operator, attacker, ids, tap)
  broker/        insecure mosquitto config + lab/harden.sh (auth + ACL + iptables limits)
  sensors/       sensor_sim.py        (benign telemetry + retained secret)
  actuator/      actuator.py          (door-lock/HVAC, obeys command topic)
  operator/      op_dashboard.py      (dashboard + benign bursts, scoped wildcard)
  attacker/      mqtt_attack.py       (A1 recon, A2 inject, A3 takeover, A4 flood) + solve.sh
  ids/           mqtt_ids.py          (stateful protocol-aware IDS, rules R1–R5) + analyze.py
  tap/           hidden IOT_LAN → TAP_LAN mirror
  instr_config/  goals.config, results.config  (6 auto-assessed objectives)
  docs/          student_manual.md, instructor_guide.md, technical_summary.md
  tests/         selftest.py  (developer-only regression test, not part of the built lab)
```

## Build & run

From the Labtainers student workspace:

```bash
rebuild mqtt-attack-detect        # builds all 7 containers from a clean environment
```

Benign traffic and the IDS start automatically. Then, as the student (see
[`docs/student_manual.md`](docs/student_manual.md)):

```bash
# attacker terminal
python3 ~/mqtt_attack.py recon      # A1 eavesdrop the retained secret
python3 ~/mqtt_attack.py inject     # A2 command injection + retained poisoning
python3 ~/mqtt_attack.py takeover   # A3 duplicate-ClientId takeover
python3 ~/mqtt_attack.py flood 10   # A4 raw-socket flooding DoS (10 s)
# broker terminal
sudo bash ~/lab/harden.sh           # apply the defense
# attacker terminal
python3 ~/mqtt_attack.py verify     # attacks now fail, telemetry still flows
# ids terminal (after copying the attacker's ~/attack_truth.log here,
# see docs/student_manual.md, Task G)
python3 ~/analyze.py                # precision / recall / F1 / detection delay
```

`bash ~/solve.sh` on the attacker runs A1–A4 in one go (reference solution, see
[`docs/instructor_guide.md`](docs/instructor_guide.md)).

## Assess

```bash
stoplab mqtt-attack-detect                     # student side
mkdir -p ~/logs
cd ~/labtainer/labtainer-instructor
gradelab mqtt-attack-detect                    # instructor side
```

## Automated objectives

| Goal | Passes when |
|---|---|
| `eavesdrop_secret` | the attacker captured the per-student retained `ACCESSCODE` (A1) |
| `command_injected` | the actuator executed an attacker-originated `UNLOCK` (A2) |
| `clientid_takeover` | the broker dropped the actuator's session for a duplicate ClientId (A3) |
| `ids_detects_all` | the IDS raised R1, R2, R3 and R4 |
| `no_false_alarms` | no IDS alert names a benign device (sensors / actuator) as source |
| `hardening_effective` | after `harden.sh`, anonymous eavesdropping fails **and** benign telemetry still reaches the operator |

Evidence files are written to `/var/labresult/` inside the containers (outside
the home directory, so the Labtainers grader collects them). In the `gradelab`
table the helper column `fp_any` is expected to be **empty**: it means "no false
positive", so `no_false_alarms = not fp_any = Y`.

## Validation status

Validated on **19 Dec 2026** on the official Labtainers VM image (run under UTM
with x86 emulation on an Apple M1 host):

- `rebuild mqtt-attack-detect` builds all 7 containers from a clean environment
  and the benign services and IDS start automatically.
- The full scenario (A1–A4 → `harden.sh` → `verify`) runs end to end.
- `gradelab mqtt-attack-detect` reports **6/6 objectives = Y**.
- `analyze.py` on the same run: all four attacks detected (delays: R1 ≈ 0 s,
  R2 ≈ 0 s, R3 3.06 s, R4 0.23 s); TP = 4, FN = 0, FP = 1, so precision 0.80,
  recall 1.00, F1 0.889. The single false positive is an R2 on the operator
  (`cid=none`); one further R5 came from the broker (a PUBLISH split across TCP
  segments). Neither names a sensor or the actuator, so `no_false_alarms`
  passes. Both are explained in the instructor guide, §7.
- `tests/selftest.py` (developer regression test, no Docker needed) passes
  **14/14**: the attacker's own crafted packets trigger R1–R5 with precision,
  recall and F1 of 1.0, while the operator's scoped wildcard and authorized
  commands raise no alert.

Issues found and fixed during the real build:

| # | Problem | Fix |
|---|---|---|
| F1 | `python3-paho-mqtt` missing in the old base image | Dockerfiles use `labtainer.network2` |
| F2 | duplicate `persistence` / `log_dest` lines rejected by Mosquitto 1.6 | removed from broker configs |
| F3 | `harden.sh` failed on a missing password file | file created before `mosquitto_passwd` |
| F4 | Labtainers' boolean evaluator does not accept intermediate goals | goals reference result tags directly (`CONTAINS`) |
| F5 | grader ignored evidence files under `/home/ubuntu` | evidence moved to `/var/labresult/` |
| F6 | `operator.py` shadowed Python's stdlib `operator` module and the service crashed | renamed to `op_dashboard.py` |
| F7 | after F5, `analyze.py`, `solve.sh` and the student manual still pointed at the old evidence paths, so `analyze.py` reported nothing | defaults and docs point at `/var/labresult/`; manual explains copying `attack_truth.log` to the IDS |

Known caveat: under x86 emulation (QEMU) a Python command occasionally ends
with a transient `Segmentation fault`. This is an emulator artefact, not a lab
bug; run the same command again. Because `solve.sh` stops at the first
failure, running the attack commands one by one is more robust there. Native
x86 Labtainers hosts are not affected.

## Open-source publication

Contributed to the course Labtainers repository under its license; authors are
credited in the lab documentation and commit history. No real passwords, API
keys or captured traffic are committed; the only credentials in the repository
are the fixed lab-internal demo accounts in `broker/lab/users.txt` that
`harden.sh` provisions inside the containers. The per-student secret is
generated at build time by `parameter.config`.
