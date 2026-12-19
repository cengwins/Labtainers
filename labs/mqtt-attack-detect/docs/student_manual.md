# MQTT Attacks and Protocol-Aware Detection — Student Lab Manual

**Lab:** `mqtt-attack-detect`  **Course:** CENG519 Network Security

> This manual does **not** reveal the solution. You are expected to complete the
> tasks using your understanding of the MQTT protocol and the tools provided.

---

## 1. Learning Objectives

After this lab you will be able to:

- Explain why an MQTT (IoT publish/subscribe) deployment can leak data, accept
  forged commands, and be knocked offline **without any software vulnerability**
  — purely through misconfiguration and abuse of legitimate protocol features.
- Carry out four MQTT attacks against a broker: reconnaissance/eavesdropping,
  command injection with retained-message poisoning, ClientId takeover, and a
  flooding denial-of-service.
- Reason about **protocol-aware detection**: what distinguishes a malicious
  wildcard subscription or command from legitimate operator activity, and why
  this is a false-positive problem.
- Harden a broker with authentication, per-topic authorization (ACLs) and
  rate/connection limits, and verify that the attacks fail while legitimate
  telemetry keeps flowing.

## 2. Background

MQTT is the de-facto messaging protocol of IoT. Constrained devices **publish**
sensor readings to a central **broker**; actuators and dashboards **subscribe**
to topics of interest. Key facts you will use:

- Authentication, per-topic authorization and TLS are all **optional** and off
  by default on many brokers (`allow_anonymous true`).
- A subscription to `#` matches **every** topic; `$SYS/#` exposes broker
  internals. A single client can therefore read an entire deployment.
- Client identity is only a self-declared **ClientId**. If two clients use the
  same ClientId, the broker drops the older session (MQTT-3.1.4).
- **Retained** messages are stored by the broker and delivered to any future
  subscriber — convenient, but a place to plant poisoned state.

## 3. Topology

```
 IOT_LAN 172.30.0.0/24  (mirrored to the IDS by a hidden tap)
   broker    172.30.0.10    Mosquitto, TCP 1883
   sensors   172.30.0.21    4–6 benign telemetry devices
   actuator  172.30.0.22    door-lock / HVAC, obeys a command topic
   operator  172.30.0.3x    dashboard + benign traffic (x is per-student)
   attacker  172.30.0.xx    your rogue IoT device (xx is per-student)
 TAP_LAN 172.31.0.0/24
   ids       172.31.0.3     protocol-aware MQTT IDS (sees all IoT traffic)
```

The broker starts **misconfigured**: anonymous access, no ACL. Benign traffic
(sensors, actuator, operator dashboard) is already running when the lab starts.
Your individualized **site id**, **secret access code** and **actuator ClientId**
differ from everyone else’s — you must *discover* them, not guess.

## 4. Tasks

Work from the **attacker** container unless told otherwise. All attack code is in
`~/mqtt_attack.py`; read it before you run it.

### Task A — Reconnaissance & eavesdropping
1. Connect anonymously and subscribe to `#` and `$SYS/#`.
2. Enumerate the topic tree, the ClientIds in use, and find the **secret door
   access code** published retained on a hidden topic.
   ```bash
   python3 mqtt_attack.py recon
   cat /var/labresult/recon_loot.txt
   ```
   *Q1: Which subscription revealed the secret? Would a careful operator ever
   issue it?*

### Task B — Command injection & retained poisoning
1. Using only what you discovered in Task A (nothing hard-coded), publish a
   forged `UNLOCK` to the actuator’s command topic and poison the retained lock
   state.
   ```bash
   python3 mqtt_attack.py inject
   ```
   *Q2: How does the actuator know who sent the command? What stops a sensor
   from issuing commands here?*

### Task C — ClientId takeover
1. Connect using the actuator’s **discovered** ClientId to knock it offline.
   ```bash
   python3 mqtt_attack.py takeover
   ```
   *Q3: Inspect the broker log on the `broker` container. What message appears,
   and what happens to the real actuator’s session?*

### Task D — Flooding denial-of-service
1. Launch the hand-crafted CONNECT/PUBLISH flood (rate is individualized).
   ```bash
   python3 mqtt_attack.py flood 10
   ```
   *Q4: At what point does the IDS flag the flood? How would a “low-and-slow”
   attacker try to stay under the threshold?*

### Task E — Observe detection
The IDS has no interface on the IoT LAN. The hidden tap records the mirrored
traffic into a capture file under `/taps/` on the **ids** container, and the IDS
reads packets from that file as they arrive. On the **ids** container, check that
the capture exists and is growing, then watch the alerts your attacks produced:
```bash
ls -l /taps
tail -f /var/labresult/ids_alerts.log
```
If no alerts appear, run `ls -l /taps` again to confirm the capture is still
growing, and check `systemctl status mqtt-ids`.
Read `~/mqtt_ids.py`. *Q5: For each rule R1–R5, what legitimate behaviour is it
careful NOT to flag (think about the operator’s scoped wildcard and commands)?*

### Task F — Harden the broker (defense)
On the **broker** container, apply authentication + per-topic ACL + limits:
```bash
sudo bash ~/lab/harden.sh
```
Then, back on the **attacker**, verify the attacks now fail while telemetry
continues:
```bash
python3 mqtt_attack.py verify
cat /var/labresult/verify_hardened.txt
```
*Q6: Which specific control stops each attack A–D? Why does legitimate telemetry
keep flowing after hardening?*

### Task G — Evaluate (experiment)
The attacker logged every action it took to `~/attack_truth.log`; this is the
ground truth. Copy it to the **ids** container: on the **attacker** run
`cat ~/attack_truth.log` and copy the lines, then on the **ids** run
`cat > ~/attack_truth.log`, paste the lines and press Ctrl-D. Then compute the
detection metrics on the **ids**:
```bash
python3 ~/analyze.py
cat ~/ids_report.txt
```
Report precision, recall, F1, per-attack detection delay, and any false
positives. *Q7: Re-run with a different flood rate — how does detection change?*

## 5. What to hand in

Your answers to Q1–Q7, the contents of `ids_report.txt`, and a short note on one
evasion you think would defeat the current IDS and how you would fix it.

When finished, run `stoplab mqtt-attack-detect` so your work can be assessed.
