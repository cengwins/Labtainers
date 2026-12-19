# MQTT Attacks and Protocol-Aware Detection in an IoT Network
### Technical Summary — CENG519 Term Project, Milestone 3

**Authors:** Çağdaş Öztürk (2580884), Ali Rıza Kurt (2589117)
**Lab:** `labs/mqtt-attack-detect/` · **Framework:** Labtainers

---

## 1. Introduction

MQTT is the dominant publish/subscribe protocol for IoT and building automation.
Its security is entirely a deployment choice: authentication, per-topic
authorization and TLS are optional, wildcard subscriptions (`#`, `$SYS/#`) expose
whole topic trees, client identity is a self-declared *ClientId*, and a single
broker is an availability bottleneck. The attacks in this lab abuse **legitimate
protocol features**, not software bugs, so they cannot be patched away — they must
be recognized at the protocol level and closed by policy. This makes MQTT an
instructive vehicle for teaching protocol-aware detection and the false-positive
problem that comes with it.

## 2. Security Problem & Threat Model

A small smart-building network exposes an MQTT bus carrying telemetry, a secret
door access code, an actuator command topic and an operator dashboard. The
attacker is a rogue/compromised device on the same IoT LAN with IP reachability
to the broker and the ability to craft arbitrary MQTT packets, but **without**
knowledge of the topic tree, device ClientIds or credentials, and without L2 MitM.
Its objectives: (i) read telemetry and the secret code; (ii) issue unauthorized
actuator commands and poison retained state; (iii) take the actuator/broker
offline. The defender has a passive mirror of all LAN traffic and admin access to
the broker. Violated properties: confidentiality, integrity/authorization,
authentication, availability.

## 3. Laboratory Architecture

Six visible containers plus a hidden tap (§Instructor Guide, Table 1). `IOT_LAN`
(172.30.0.0/24) is mirrored by the Labtainers tap onto `TAP_LAN` (172.31.0.0/24),
where a `netmon`-based IDS passively parses every MQTT packet. The broker
(Mosquitto) starts deliberately insecure (`allow_anonymous true`, no ACL). Benign
services (sensors, actuator, operator) and the IDS auto-start after
parameterization; the student performs the attacks and the hardening. The whole
environment builds reproducibly with `rebuild mqtt-attack-detect`.

## 4. Benign Traffic

- **sensors** (`sensor_sim.py`): five devices publish jittered telemetry under
  `site/<SITE>/<dev>/telemetry` (QoS 0/1), retained `status`, keep-alives and
  occasional reconnects; a gateway device publishes the retained secret
  `ACCESSCODE=…` on a hidden topic.
- **actuator** (`actuator.py`): persistent session, subscribes to
  `site/<SITE>/lock/cmd`, executes `LOCK`/`UNLOCK`/`SETPOINT`, announces its
  ClientId via a retained `meta` message.
- **operator** (`op_dashboard.py`): subscribes with a **scoped** wildcard
  `site/<SITE>/+/telemetry` (never `#`/`$SYS`), sends occasional authorized
  commands, and emits periodic *configuration-push* bursts that deliberately
  resemble attack traffic — the primary source of candidate false positives.

## 5. Attack Implementation (`mqtt_attack.py`)

All student-written. Pub/sub abuse uses a normal client; **flooding is built from
hand-crafted MQTT control packets over raw TCP sockets** (no external tool).

- **A1 Recon/eavesdrop:** anonymous CONNECT; SUBSCRIBE `#` and `$SYS/#`; enumerate
  topics/ClientIds and capture the secret. Discovered site and actuator ClientId
  are written to `discovered.env` for later stages (discovery, not guessing).
- **A2 Injection/poisoning:** PUBLISH a forged `UNLOCK` to the discovered command
  topic; overwrite retained lock state.
- **A3 ClientId takeover:** connect with the discovered actuator ClientId to evict
  the real session (MQTT-3.1.4), repeated to keep it offline.
- **A4 Flooding DoS:** CONNECT+PUBLISH flood at the individualized rate.

Every action is timestamped to `attack_truth.log` (ground truth for evaluation).

## 6. Detection & Defense

**Detection (`mqtt_ids.py`)** — a stateful MQTT parser over the tap keeping
per-connection and per-ClientId state. Five behavioural rules: R1 scope-abusing
subscription (`#`/`$SYS/#`); R2 PUBLISH to a `*/cmd` topic from a non-operator
ClientId; R3 ClientId collision / reconnect churn; R4 per-source sliding-window
rate anomaly; R5 malformed/reserved/oversized packets. Configuration is purely
behavioural (operator ClientId prefix, command suffix, rate threshold) — **no
hard-coded addresses** — so it survives per-student randomization. Alerts are
timestamped with rule, source IP and ClientId.

**Defense (`harden.sh`)** — require authentication (`allow_anonymous false` +
password file), enforce a per-topic least-privilege ACL (`+` matches the
per-student site so the broker needs no individualized value), and add broker +
`iptables` connection/rate limits. Benign clients already authenticate, so
telemetry survives; the anonymous attacker is locked out.

## 7. Automated Assessment

Six objectives via Labtainers `goals.config`/`results.config`:

| Objective | Evidence | Mechanism |
|-----------|----------|-----------|
| `eavesdrop_secret` | `recon_loot.txt` ⊇ `ACCESSCODE=` | CONTAINS |
| `command_injected` | `actuator.log` ⊇ `EXEC UNLOCK applied` | CONTAINS |
| `clientid_takeover` | broker log ⊇ `already connected` | CONTAINS |
| `ids_detects_all` | ≥1 alert each of R1–R4 | STRING_COUNT + boolean |
| `no_false_alarms` | 0 alerts on 172.30.0.21/.22 | STRING_COUNT + integer_lessthan |
| `hardening_effective` | `HARDENING_OK` ∧ telemetry still received | CONTAINS + boolean |

Both config files parse cleanly through the real Labtainers `GoalsParser`/
`ParameterParser`.

## 8. Experimental Methodology & Results

Ground truth comes from the generators themselves: every benign and attack script
logs what it sent, with timestamps. `analyze.py` correlates the IDS alert log with
`attack_truth.log` and the known benign addresses to produce a confusion matrix,
precision/recall/F1 and per-attack detection delay. Research questions:

- **Q1** separation of A1–A4 from legitimate operator wildcards/commands/bursts →
  per-attack TP/FP/TN/FN, precision, recall, F1.
- **Q2** detection delay (first attack packet → first alert).
- **Q3** flood-intensity sweep (e.g. 10/100/1000 msg/s) vs recall, benign delivery
  ratio and broker CPU, with/without rate limiting.
- **Q4** attack success before/after hardening; blocked connections.
- **Q5** where detection fails (R4 threshold sensitivity; low-and-slow / operator
  mimicry evasion).

Representative single-run result (values vary per instance):
`TP=4, FN=0, FP=0; Precision=1.00, Recall=1.00, F1=1.00`; median detection delay
≈ 0.1 s. (Instructors reproduce the full sweep from a clean build.)

## 9. Discussion, Limitations & Conclusion

TLS is out of scope (plaintext MQTT 3.1.1 is assumed, as on many constrained
devices); encrypting the bus would defeat the passive tap and is left as
discussion. R2 alone can be evaded by an attacker that both avoids `#`/`$SYS`
recon and spoofs the operator ClientId; low-and-slow flooding under the R4
threshold trades off against false positives. These are the intended teaching
points: protocol-aware detection is a behavioural, false-positive-bounded problem,
and hardening must preserve availability. The lab delivers the full
Benign → Attack → Observe → Detect → Defend → Verify cycle as a reproducible,
automatically assessable, open-source Labtainers exercise reusable by future
Network Security students.
