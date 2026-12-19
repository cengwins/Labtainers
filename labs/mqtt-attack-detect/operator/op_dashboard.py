#!/usr/bin/env python3
"""
op_dashboard.py  --  benign operator dashboard + traffic generator.

Behaves like a legitimate building operator:
  * subscribes with a SCOPED wildcard  site/<SITE>/+/telemetry   (NOT '#' or
    '$SYS/#'), so a protocol-aware IDS must NOT flag it;
  * sends occasional authorized LOCK/UNLOCK/SETPOINT commands to the actuator;
  * periodically produces a short burst (configuration push) that superficially
    resembles an attack and stresses the IDS false-positive rate.

Everything received/sent is logged to operator_rx.log / operator.log so the
grader can confirm telemetry keeps flowing (before and after hardening) and the
experiment can label legitimate activity.

Student-written for CENG519 term project.
"""
import os
import time
import json
import random
import socket
import threading

import paho.mqtt.client as mqtt

LAB = "/home/ubuntu/lab"
LOG = "/home/ubuntu/operator.log"
RXLOG = "/var/labresult/operator_rx.log"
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


def logline(path, msg):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")
    with open(path, "a") as f:
        f.write("%s %.3f %s\n" % (ts, time.time(), msg))


SITE = read_conf(os.path.join(LAB, "site.conf")).get("SITE", "site0")
CLIENT_ID = "op-dashboard-main"
USER = "operator"
PW = "operatorpass"

TELE_SUB = "site/%s/+/telemetry" % SITE   # scoped wildcard = legitimate
STATE_SUB = "site/%s/lock/state" % SITE
CMD_TOPIC = "site/%s/lock/cmd" % SITE


def on_connect(client, userdata, flags, rc):
    logline(LOG, "CONNECT rc=%d cid=%s" % (rc, CLIENT_ID))
    if rc == 0:
        client.subscribe([(TELE_SUB, 0), (STATE_SUB, 1)])
        logline(LOG, "SUBSCRIBE %s (scoped wildcard, legitimate)" % TELE_SUB)


def on_message(client, userdata, msg):
    logline(RXLOG, "RX %s %s" % (msg.topic, msg.payload.decode(errors="replace")[:80]))


def command_loop(client):
    cmds = ["LOCK", "UNLOCK", "SETPOINT=22", "SETPOINT=20"]
    while True:
        time.sleep(random.uniform(25, 45))
        cmd = random.choice(cmds)
        client.publish(CMD_TOPIC, cmd, qos=1)
        logline(LOG, "OP_CMD %s -> %s (authorized)" % (cmd, CMD_TOPIC))


def burst_loop(client):
    """Benign 'configuration push': a short burst of legitimate publishes.
    Deliberately resembles attack traffic to exercise the IDS FP rate."""
    while True:
        time.sleep(random.uniform(70, 120))
        logline(LOG, "BURST start (config push)")
        for i in range(20):
            client.publish("site/%s/config/push" % SITE,
                           json.dumps({"seq": i, "ts": time.time()}), qos=0)
            time.sleep(0.05)
        logline(LOG, "BURST end")


def main():
    open(LOG, "w").close()
    open(RXLOG, "w").close()
    logline(LOG, "operator start SITE=%s" % SITE)
    c = mqtt.Client(client_id=CLIENT_ID, clean_session=False)
    c.username_pw_set(USER, PW)
    c.on_connect = on_connect
    c.on_message = on_message
    c.reconnect_delay_set(min_delay=1, max_delay=8)
    while True:
        try:
            c.connect(BROKER, PORT, keepalive=30)
            break
        except (socket.error, OSError):
            time.sleep(2)
    c.loop_start()
    threading.Thread(target=command_loop, args=(c,), daemon=True).start()
    threading.Thread(target=burst_loop, args=(c,), daemon=True).start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
