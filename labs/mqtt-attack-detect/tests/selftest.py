#!/usr/bin/env python3
"""
selftest.py  --  developer regression test for the mqtt-attack-detect IDS core.

Not part of the lab: nothing here is built into a container or graded. It runs
without Docker/Labtainers so the detector can be iterated on quickly.

It synthesizes a full scenario as real MQTT 3.1.1 bytes in Ether/IP/TCP/Raw
frames with realistic capture timestamps, writes it to a pcap, replays it
through the unmodified ids/mqtt_ids.py (--pcap) with its /home/ubuntu paths
redirected into a temp sandbox, then checks the alert log:

  * R1..R5 each fire at least once, all of them on the attacker;
  * no alert names a benign device (172.30.0.21 sensors, 172.30.0.22 actuator),
    including during a ClientId takeover oscillation (attacker / real actuator /
    attacker) and over a long low-rate sensor capture (timestamp handling);
  * analyze.py reports precision == recall == 1.0.

Usage:   pip install scapy paho-mqtt
         python3 tests/selftest.py [--ids PATH] [--thresh N] [--keep]
Exit status is 0 on PASS, 1 on FAIL.

Student-written for CENG519 term project.
"""
import argparse
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile

from scapy.all import Ether, IP, TCP, Raw, wrpcap

HERE = os.path.dirname(os.path.abspath(__file__))
LAB_DIR = os.path.dirname(HERE)
IDS_PY = os.path.join(LAB_DIR, "ids", "mqtt_ids.py")
ANALYZE_PY = os.path.join(LAB_DIR, "ids", "analyze.py")

BROKER = "172.30.0.10"
SENSORS = "172.30.0.21"
ACTUATOR = "172.30.0.22"
OPERATOR = "172.30.0.34"
ATTACKER = "172.30.0.77"
BENIGN_DEVICES = (SENSORS, ACTUATOR)

SITE = "b7e2c41d"
ACT_CID = "act-5c19e0aa"
T0 = 1766000000.0


# ---- MQTT 3.1.1 encoding ---------------------------------------------------
def remlen(n):
    out = b""
    while True:
        b = n % 128
        n //= 128
        if n:
            b |= 0x80
        out += bytes([b])
        if not n:
            return out


def mstr(s):
    s = s.encode()
    return struct.pack("!H", len(s)) + s


def connect(cid, user=None, pw=None, clean=True, keepalive=30):
    flags = (0x02 if clean else 0) | (0x80 if user else 0) | (0x40 if pw else 0)
    body = mstr("MQTT") + bytes([4, flags]) + struct.pack("!H", keepalive)
    body += mstr(cid)
    if user:
        body += mstr(user)
    if pw:
        body += mstr(pw)
    return bytes([0x10]) + remlen(len(body)) + body


def publish(topic, msg, qos=0, retain=False, pid=1):
    body = mstr(topic) + (struct.pack("!H", pid) if qos else b"") + msg.encode()
    return bytes([0x30 | (qos << 1) | int(retain)]) + remlen(len(body)) + body


def subscribe(topics, pid=1):
    body = struct.pack("!H", pid) + b"".join(mstr(t) + b"\x00" for t in topics)
    return bytes([0x82]) + remlen(len(body)) + body


CONNACK = b"\x20\x02\x00\x00"
SUBACK = b"\x90\x03\x00\x01\x00"
PINGREQ = b"\xc0\x00"
DISCONNECT = b"\xe0\x00"
RESERVED = b"\xf0\x00"          # control packet type 15 is reserved


# ---- scenario --------------------------------------------------------------
class Capture:
    def __init__(self):
        self.pkts = []
        self.truth = []
        self.seq = {}

    def _frame(self, t, src, sport, dst, dport, payload):
        key = (src, sport, dst, dport)
        seq = self.seq.get(key, 1000)
        self.seq[key] = seq + len(payload)
        p = (Ether(src="02:42:ac:1e:00:01", dst="02:42:ac:1e:00:02") /
             IP(src=src, dst=dst) /
             TCP(sport=sport, dport=dport, flags="PA", seq=seq) / Raw(payload))
        p.time = T0 + t
        self.pkts.append(p)

    def up(self, t, src, sport, payload, reply=None):
        """Client -> broker, optionally followed by the broker's answer."""
        self._frame(t, src, sport, BROKER, 1883, payload)
        if reply:
            self._frame(t + 0.0006, BROKER, 1883, src, sport, reply)

    def mark(self, t, tag):
        self.truth.append((T0 + t, tag))


def build_scenario(flood_rate):
    random.seed(519)
    cap = Capture()

    # benign sensors (.21): gateway with the retained secret + heartbeat
    gw = 40100
    cap.up(0.4, SENSORS, gw, connect("gw-main", "sensor", "sensorpass", False), CONNACK)
    cap.up(0.5, SENSORS, gw, publish("site/%s/vault/accesscode" % SITE,
                                     "ACCESSCODE=4821-77", qos=1, retain=True))
    t = 0.5
    while t < 290:
        t += 15
        cap.up(t, SENSORS, gw, publish("site/%s/gateway/heartbeat" % SITE, "%.0f" % t))

    # benign sensors (.21): LONG, low-rate telemetry, 200 pkts at ~0.7 pkt/s,
    # spread over 4 devices with the occasional same-IP reconnect
    devs = ["sens-temp-1", "sens-hum-2", "sens-co2-3", "sens-occ-4"]
    ports = {d: 40000 + i for i, d in enumerate(devs)}
    for i, d in enumerate(devs):
        cap.up(0.1 * i, SENSORS, ports[d], connect(d, "sensor", "sensorpass", False), CONNACK)
    t = 1.0
    for n in range(200):
        t += random.uniform(1.1, 1.75)          # mean ~1.43 s -> ~0.7 pkt/s
        d = devs[n % len(devs)]
        cap.up(t, SENSORS, ports[d], publish("site/%s/%s/telemetry" % (SITE, d),
                                             '{"v":%.1f}' % random.uniform(18, 26)))
        if n % 45 == 44:                        # benign device churn
            cap.up(t + 0.05, SENSORS, ports[d], DISCONNECT)
            ports[d] += 100
            cap.up(t + random.uniform(0.5, 1.5), SENSORS, ports[d],
                   connect(d, "sensor", "sensorpass", False), CONNACK)
        if n % 20 == 10:
            cap.up(t + 0.2, SENSORS, ports[d], PINGREQ, b"\xd0\x00")

    # benign actuator (.22): persistent session on the command topic
    act = 42000
    cap.up(0.8, ACTUATOR, act, connect(ACT_CID, "actuator", "actuatorpass", False), CONNACK)
    cap.up(0.9, ACTUATOR, act, subscribe(["site/%s/lock/cmd" % SITE]), SUBACK)
    cap.up(1.0, ACTUATOR, act, publish("site/%s/lock/state" % SITE,
                                       '{"lock":"LOCKED"}', qos=1, retain=True))

    # benign operator: scoped wildcard, an authorized command, a config burst
    op = 41000
    cap.up(1.2, OPERATOR, op, connect("op-dashboard-main", "operator", "operatorpass", False),
           CONNACK)
    cap.up(1.3, OPERATOR, op, subscribe(["site/%s/+/telemetry" % SITE,
                                         "site/%s/lock/state" % SITE]), SUBACK)
    cap.up(30.0, OPERATOR, op, publish("site/%s/lock/cmd" % SITE, "SETPOINT=22", qos=1))
    for i in range(20):
        cap.up(110.0 + i * 0.05, OPERATOR, op,
               publish("site/%s/config/push" % SITE, "cfg-%d" % i, qos=1, pid=i + 2))

    # A1 recon: wildcard eavesdropping
    cap.mark(40.0, "A1_RECON")
    cap.up(40.0, ATTACKER, 50000, connect("probe-recon"), CONNACK)
    cap.up(40.05, ATTACKER, 50000, subscribe(["#", "$SYS/#"]), SUBACK)

    # A2 command injection with a non-operator ClientId (+ retained poisoning)
    cap.mark(55.0, "A2_INJECT")
    cap.up(55.0, ATTACKER, 50001, connect("probe-inj"), CONNACK)
    cap.up(55.6, ATTACKER, 50001, publish("site/%s/lock/cmd" % SITE, "UNLOCK injected", qos=1))
    cap.up(55.7, ATTACKER, 50001, publish("site/%s/lock/state" % SITE,
                                          '{"lock":"UNLOCKED"}', qos=1, retain=True))

    # A3 takeover OSCILLATION: attacker, real actuator reclaims, attacker again
    cap.mark(60.0, "A3_TAKEOVER")
    cap.up(60.0, ATTACKER, 50010, connect(ACT_CID, clean=False), CONNACK)
    act += 1
    cap.up(61.4, ACTUATOR, act, connect(ACT_CID, "actuator", "actuatorpass", False), CONNACK)
    cap.up(61.5, ACTUATOR, act, subscribe(["site/%s/lock/cmd" % SITE]), SUBACK)
    cap.up(63.0, ATTACKER, 50011, connect(ACT_CID, clean=False), CONNACK)
    act += 1
    cap.up(64.6, ACTUATOR, act, connect(ACT_CID, "actuator", "actuatorpass", False), CONNACK)
    cap.up(66.0, ATTACKER, 50012, connect(ACT_CID, clean=False), CONNACK)
    act += 1
    cap.up(70.5, ACTUATOR, act, connect(ACT_CID, "actuator", "actuatorpass", False), CONNACK)
    cap.up(70.6, ACTUATOR, act, subscribe(["site/%s/lock/cmd" % SITE]), SUBACK)

    # A4 flood: hand-crafted CONNECT + 20 PUBLISH per socket for 5 s
    cap.mark(80.0, "A4_FLOOD")
    t, c = 80.0, 0
    while t < 85.0:
        port = 51000 + c
        cap.up(t, ATTACKER, port, connect("f%d" % c))
        for _ in range(20):
            t += 1.0 / flood_rate
            cap.up(t, ATTACKER, port, publish("site/%s/flood/x" % SITE, "X" * 32))
        c += 1

    # R5: one reserved control packet type
    cap.up(95.0, ATTACKER, 52000, connect("probe-fuzz"), CONNACK)
    cap.up(95.2, ATTACKER, 52000, RESERVED)

    cap.pkts.sort(key=lambda p: p.time)
    return cap


# ---- running the lab code in a sandbox ------------------------------------
def sandboxed(src_path, sandbox, replacements):
    """Copy a lab script with its hard-coded /home/ubuntu paths redirected."""
    src = open(src_path).read()
    for old, new in replacements:
        if src.count(old) != 1:
            sys.exit("selftest: expected exactly one %s in %s -- update the "
                     "selftest path rewrites" % (old, src_path))
        src = src.replace(old, repr(new))
    out = os.path.join(sandbox, os.path.basename(src_path))
    with open(out, "w") as f:
        f.write(src)
    return out


def run(cmd):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True)
    if r.returncode != 0:
        print(r.stdout)
        sys.exit("selftest: %s exited with %d" % (os.path.basename(cmd[1]), r.returncode))
    return r.stdout


def parse_alerts(path):
    rx = re.compile(r"^\S+ ([\d.]+) RULE=(R\d) SRC=(\S+) CID=(\S+) DETAIL=(.*)$")
    rows = []
    for line in open(path):
        m = rx.match(line.strip())
        if m:
            rows.append({"ts": float(m.group(1)), "rule": m.group(2),
                         "src": m.group(3), "cid": m.group(4), "detail": m.group(5)})
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--ids", default=IDS_PY, help="mqtt_ids.py under test")
    ap.add_argument("--thresh", type=int, default=40,
                    help="RATE_THRESH (lab draws 40..90; 40 is the strictest)")
    ap.add_argument("--flood-rate", type=int, default=300,
                    help="attacker flood rate pkt/s (lab draws 300..800)")
    ap.add_argument("--keep", action="store_true", help="keep the sandbox dir")
    args = ap.parse_args()

    sandbox = tempfile.mkdtemp(prefix="mqtt-ids-selftest-")
    alerts_log = os.path.join(sandbox, "ids_alerts.log")
    events_log = os.path.join(sandbox, "ids_events.log")
    truth_log = os.path.join(sandbox, "attack_truth.log")
    report = os.path.join(sandbox, "ids_report.txt")
    pcap = os.path.join(sandbox, "scenario.pcap")

    with open(os.path.join(sandbox, "ids.conf"), "w") as f:
        f.write("RATE_THRESH=%d\nOPERATOR_CID_PREFIX=op-dashboard\n"
                "COMMAND_SUFFIX=/cmd\n" % args.thresh)

    cap = build_scenario(args.flood_rate)
    wrpcap(pcap, cap.pkts)
    with open(truth_log, "w") as f:
        for ts, tag in cap.truth:
            f.write("selftest %.3f SRC=%s %s\n" % (ts, ATTACKER, tag))
    span = float(cap.pkts[-1].time - cap.pkts[0].time)
    print("scenario: %d packets over %.0f s of capture time -> %s"
          % (len(cap.pkts), span, pcap))

    ids = sandboxed(args.ids, sandbox, [
        ('"/home/ubuntu/lab"', sandbox),
        ('"/var/labresult/ids_alerts.log"', alerts_log),
        ('"/home/ubuntu/ids_events.log"', events_log)])
    print(run([sys.executable, ids, "--pcap", pcap]).strip().splitlines()[-1])

    analyze = sandboxed(ANALYZE_PY, sandbox, [
        ('"/home/ubuntu/ids_events.log"', events_log),
        ('"/home/ubuntu/ids_report.txt"', report)])
    report_txt = run([sys.executable, analyze, alerts_log, truth_log])

    alerts = parse_alerts(alerts_log)
    print("\nalerts (%d):" % len(alerts))
    for a in alerts:
        print("  +%7.3fs %s SRC=%s CID=%s %s"
              % (a["ts"] - T0, a["rule"], a["src"], a["cid"], a["detail"][:60]))

    checks = []

    def check(name, ok, info=""):
        checks.append(ok)
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name, ("  (%s)" % info) if info else ""))

    print("\nchecks:")
    for rule in ("R1", "R2", "R3", "R4", "R5"):
        hits = [a for a in alerts if a["rule"] == rule]
        check("%s fires at least once" % rule, len(hits) >= 1, "%d alerts" % len(hits))
    for ip in BENIGN_DEVICES:
        fp = [a for a in alerts if a["src"] == ip]
        check("no alert names benign device %s" % ip, not fp,
              "; ".join("%s %s" % (a["rule"], a["cid"]) for a in fp))
    r3 = [a for a in alerts if a["rule"] == "R3"]
    check("R3 takeover attributed to the attacker %s" % ATTACKER,
          any(a["src"] == ATTACKER for a in r3))
    check("R3 never names the reclaiming actuator %s" % ACTUATOR,
          not any(a["src"] == ACTUATOR for a in r3))
    check("no R4 on the long low-rate sensor capture",
          not any(a["rule"] == "R4" and a["src"] == SENSORS for a in alerts))
    check("every alert names the attacker", all(a["src"] == ATTACKER for a in alerts),
          ", ".join(sorted({a["src"] for a in alerts} - {ATTACKER})))
    flood_r4 = [a for a in alerts if a["rule"] == "R4"]
    if flood_r4:
        delay = flood_r4[0]["ts"] - (T0 + 80.0)
        check("R4 timed from capture timestamps (delay inside the flood)",
              0.0 <= delay <= 5.0, "delay=%.3fs" % delay)

    prec = re.search(r"Precision = ([\d.]+)", report_txt)
    rec = re.search(r"Recall\s+= ([\d.]+)", report_txt)
    prec = float(prec.group(1)) if prec else -1.0
    rec = float(rec.group(1)) if rec else -1.0
    check("analyze.py precision == 1.0", prec == 1.0, "%.3f" % prec)
    check("analyze.py recall == 1.0", rec == 1.0, "%.3f" % rec)

    passed = all(checks)
    print("\nSELFTEST %s: %d/%d checks passed (thresh=%d, flood=%d/s)"
          % ("PASS" if passed else "FAIL", sum(checks), len(checks),
             args.thresh, args.flood_rate))
    if args.keep or not passed:
        print("sandbox kept: %s" % sandbox)
    else:
        shutil.rmtree(sandbox)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
