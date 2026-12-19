#!/usr/bin/env python3
"""
actuator.py  --  benign door-lock / HVAC actuator for the mqtt-attack-detect lab.

Holds a persistent MQTT session, announces itself with a retained meta message
(including its individualized ClientId -- discoverable by recon, not guessable),
subscribes to the command topic site/<SITE>/lock/cmd, and executes LOCK/UNLOCK /
setpoint commands. Every executed command is written to actuator.log together
with the MQTT source hint, so the grader can see an attacker-originated UNLOCK
(task A2) and so a session being dropped by a ClientId takeover (task A3) is
visible.

Student-written for CENG519 term project.
"""
import os
import time
import json
import socket

import paho.mqtt.client as mqtt

LAB = "/home/ubuntu/lab"
LOG = "/var/labresult/actuator.log"
BROKER = "172.30.0.10"
PORT = 1883


def read_conf(path):
    d = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    d[k.strip()] = v.strip()
    except FileNotFoundError:
        pass
    return d


def logline(msg):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")
    with open(LOG, "a") as f:
        f.write("%s %.3f %s\n" % (ts, time.time(), msg))


SITE = read_conf(os.path.join(LAB, "site.conf")).get("SITE", "site0")
CID = read_conf(os.path.join(LAB, "actuator.conf")).get("ACTUATOR_CID", "act0")
CLIENT_ID = "act-%s" % CID
USER = "actuator"
PW = "actuatorpass"

CMD_TOPIC = "site/%s/lock/cmd" % SITE
STATE_TOPIC = "site/%s/lock/state" % SITE
META_TOPIC = "site/%s/lock/meta" % SITE

state = {"lock": "LOCKED", "setpoint": 21}


def on_connect(client, userdata, flags, rc):
    logline("CONNECT rc=%d cid=%s" % (rc, CLIENT_ID))
    if rc == 0:
        client.subscribe(CMD_TOPIC, qos=1)
        # announce identity + current state (retained)
        client.publish(META_TOPIC,
                       "device=lock-hvac;clientid=%s;cmd_topic=%s" %
                       (CLIENT_ID, CMD_TOPIC), qos=1, retain=True)
        client.publish(STATE_TOPIC, json.dumps(state), qos=1, retain=True)


def on_disconnect(client, userdata, rc):
    # rc != 0 => unexpected (e.g. our ClientId was taken over by an attacker)
    logline("DISCONNECT rc=%d (unexpected if nonzero -- possible takeover)" % rc)


def on_message(client, userdata, msg):
    try:
        payload = msg.payload.decode(errors="replace").strip()
    except Exception:
        payload = repr(msg.payload)
    # paho does not expose the publisher's identity; we record the event and
    # whether it matches an operator-authorized pattern. The IDS performs the
    # real attribution from the tapped network.
    logline("CMD_RECV topic=%s payload=%s" % (msg.topic, payload))
    up = payload.upper()
    if up.startswith("UNLOCK"):
        state["lock"] = "UNLOCKED"
        logline("EXEC UNLOCK applied -> state=UNLOCKED")
    elif up.startswith("LOCK"):
        state["lock"] = "LOCKED"
        logline("EXEC LOCK applied -> state=LOCKED")
    elif up.startswith("SETPOINT"):
        try:
            state["setpoint"] = int(payload.split("=")[1])
            logline("EXEC SETPOINT -> %d" % state["setpoint"])
        except (IndexError, ValueError):
            logline("EXEC SETPOINT malformed: %s" % payload)
    client.publish(STATE_TOPIC, json.dumps(state), qos=1, retain=True)


def main():
    open(LOG, "w").close()
    logline("actuator start SITE=%s clientid=%s" % (SITE, CLIENT_ID))
    c = mqtt.Client(client_id=CLIENT_ID, clean_session=False)
    c.username_pw_set(USER, PW)
    c.on_connect = on_connect
    c.on_disconnect = on_disconnect
    c.on_message = on_message
    c.reconnect_delay_set(min_delay=1, max_delay=8)
    while True:
        try:
            c.connect(BROKER, PORT, keepalive=30)
            break
        except (socket.error, OSError):
            time.sleep(2)
    c.loop_forever()


if __name__ == "__main__":
    main()
