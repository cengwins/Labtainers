#!/usr/bin/env python3
"""
sensor_sim.py  --  benign telemetry generator for the mqtt-attack-detect lab.

Simulates 4-6 constrained IoT devices in a smart building. Each device holds
a persistent MQTT session to the broker and publishes periodic, jittered
telemetry plus a retained status message. One device ("gateway") also
provisions the retained secret door access code on a hidden topic -- the
value the attacker tries to eavesdrop in task A1.

This is intentionally *normal* traffic: scoped topics, modest rates, QoS 0/1,
keep-alives and the occasional reconnect. It is the main source of potential
false positives the IDS must avoid.

Student-written for CENG519 term project.
"""
import os
import sys
import time
import json
import random
import socket
import threading

import paho.mqtt.client as mqtt

LAB = "/home/ubuntu/lab"
LOG = "/home/ubuntu/sensors.log"
BROKER = "172.30.0.10"
PORT = 1883


def read_conf(path):
    d = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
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
ACCESS = read_conf(os.path.join(LAB, "secret.conf")).get("ACCESSCODE", "0000")
# Benign credentials: ignored by the broker before hardening (anonymous
# allowed) and required after hardening, so telemetry keeps flowing.
USER = "sensor"
PW = "sensorpass"

DEVICES = [
    ("temp-1", "temperature", lambda: round(19 + random.random() * 6, 1)),
    ("temp-2", "temperature", lambda: round(18 + random.random() * 7, 1)),
    ("occ-1", "occupancy", lambda: random.choice([0, 0, 0, 1])),
    ("door-1", "doorstate", lambda: random.choice(["closed", "closed", "open"])),
    ("hum-1", "humidity", lambda: round(35 + random.random() * 25, 1)),
]


def make_client(cid):
    c = mqtt.Client(client_id=cid, clean_session=False)
    c.username_pw_set(USER, PW)
    # Robust reconnect: broker may still be starting.
    c.reconnect_delay_set(min_delay=1, max_delay=8)
    while True:
        try:
            c.connect(BROKER, PORT, keepalive=30)
            break
        except (socket.error, OSError):
            time.sleep(2)
    c.loop_start()
    return c


def device_loop(name, kind, gen):
    cid = "sensor-%s" % name
    c = make_client(cid)
    base = "site/%s/%s" % (SITE, name)
    # retained status (device announces it is online)
    c.publish("%s/status" % base, json.dumps({"online": True, "cid": cid}),
              qos=1, retain=True)
    logline("DEVICE %s online cid=%s" % (name, cid))
    n = 0
    while True:
        payload = json.dumps({"kind": kind, "value": gen(),
                              "ts": round(time.time(), 2)})
        qos = 1 if kind in ("occupancy", "doorstate") else 0
        c.publish("%s/telemetry" % base, payload, qos=qos)
        logline("PUB %s/telemetry %s" % (base, payload))
        n += 1
        # occasional benign reconnect (device churn), ~every 40 messages
        if n % 40 == 0:
            logline("RECONNECT %s" % name)
            c.disconnect()
            time.sleep(random.uniform(0.5, 1.5))
            c = make_client(cid)
            c.publish("%s/status" % base, json.dumps({"online": True,
                      "cid": cid}), qos=1, retain=True)
        time.sleep(random.uniform(2.0, 5.0))


def provision_secret():
    """Gateway device publishes the retained secret access code (A1 target)."""
    cid = "sensor-gateway"
    c = make_client(cid)
    topic = "site/%s/secure/accesscode" % SITE
    payload = "ACCESSCODE=%s" % ACCESS
    c.publish(topic, payload, qos=1, retain=True)
    logline("PROVISION retained secret on %s" % topic)
    # keep the session alive with a heartbeat
    while True:
        c.publish("site/%s/gateway/heartbeat" % SITE, str(time.time()), qos=0)
        time.sleep(15)


def main():
    open(LOG, "w").close()
    logline("sensor_sim start SITE=%s broker=%s" % (SITE, BROKER))
    threads = [threading.Thread(target=device_loop, args=d, daemon=True)
               for d in DEVICES]
    threads.append(threading.Thread(target=provision_secret, daemon=True))
    for t in threads:
        t.start()
        time.sleep(0.6)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
