#!/usr/bin/env python3
"""Connection-state Slowloris detector.

Runs on the victim and sniffs that host's own NIC. A Docker bridge does not
deliver other hosts' unicast to a fourth container, so this is the on-host
agent described in the proposal. When the attacker is flagged, this process
applies the request timeout and the per-IP cap on this host.

  DETECTED  many connections stay incomplete (no header blank line) for
            longer than slow_seconds
  BENIGN    the source finishes requests and stays under that concurrency

Thresholds come from /home/ubuntu/detector.conf (the student writes this):

    conc_threshold=<int>
    slow_seconds=<int>
    max_byte_rate=<number>

MEASURE lines in the log show the live counts to measure against.
Grading reads /home/ubuntu/detector.summary, which is truncated on startup
so a fresh run replaces an earlier bad threshold.

    sudo python3 ~/detector.py
"""

from __future__ import print_function

import os
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_logic import FlowTable, classify
from scapy.all import IP, Raw, TCP, sniff

VICTIM_IP = "172.25.0.VICTIMHOST"
VICTIM_PORT = LISTEN_PORT
ATTACKER_IP = "172.25.0.ATTACKERHOST"
BENIGN_IP = "172.25.0.BENIGNHOST"
DEFAULT_CONC = CONC_LIMIT
DEFAULT_SLOW = SLOW_LIMIT
DEFAULT_RATE = RATE_LIMIT
LOG_TAG = LOGSTEM
STUDENT_HOME = "/home/ubuntu"
CONF_PATH = os.path.join(STUDENT_HOME, "detector.conf")
LOG_PATHS = (
    os.path.join(STUDENT_HOME, "detector.log"),
    os.path.join(STUDENT_HOME, "detector_%s.log" % LOG_TAG),
)
SUMMARY_PATH = os.path.join(STUDENT_HOME, "detector.summary")
MITIGATION_PATH = os.path.join(STUDENT_HOME, "mitigation.log")
mitigation_done = False
next_retry = 0
CHECK_EVERY = 2
# A decision later than this is outside the documented detection window.
# The clock starts at the first sniffed packet, or at seed time when the
# socket was already open. It is not the attack's original start time.
DETECTION_WINDOW_S = 60

table = FlowTable()
labels = {}
lock = threading.Lock()
conc_threshold = 0
slow_seconds = 0
max_byte_rate = 0.0


def _write(path, line, truncate=False):
    mode = "w" if truncate else "a"
    with open(path, mode) as fh:
        fh.write(line + "\n")


def role_of(src):
    if src == ATTACKER_IP:
        return "attacker"
    if src == BENIGN_IP:
        return "benign"
    return "other"


def log(msg, summary=False):
    line = "%s DETECTOR %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line, flush=True)
    for path in LOG_PATHS:
        _write(path, line)
    if summary:
        _write(SUMMARY_PATH, line)


def _connlimit_present(port):
    return subprocess.call([
        "iptables", "-C", "INPUT", "-p", "tcp", "--syn", "--dport", str(port),
        "-m", "connlimit", "--connlimit-above", "12", "--connlimit-mask", "32",
        "-j", "REJECT", "--reject-with", "tcp-reset",
    ]) == 0


def _reqtimeout_ready():
    conf = "/etc/apache2/mods-enabled/reqtimeout.conf"
    enabled = "/etc/apache2/mods-enabled/reqtimeout.load"
    if not os.path.isfile(conf) or not os.path.exists(enabled):
        return False
    with open(conf) as fh:
        text = fh.read()
    return any(line.split()[:2] == ["RequestReadTimeout", "header=12-25,MinRate=1"]
               for line in text.splitlines())


def apply_mitigation(port):
    """Apply the timeout and per-IP cap after a behavioral detection.

    The known lab role is not consulted. MITIGATION_VERIFIED is written only
    after both controls are observed in effect. A failed attempt can be retried.
    """
    global mitigation_done, next_retry
    if mitigation_done or time.monotonic() < next_retry:
        return
    conf = (
        "<IfModule reqtimeout_module>\n"
        "    RequestReadTimeout header=12-25,MinRate=1 body=10,MinRate=1\n"
        "</IfModule>\n"
    )
    try:
        with open("/etc/apache2/mods-available/reqtimeout.conf", "w") as fh:
            fh.write(conf)
        subprocess.check_call(["a2enmod", "reqtimeout"], timeout=10)
        subprocess.check_call(["apache2ctl", "configtest"], timeout=10)
        try:
            subprocess.check_call(["systemctl", "restart", "apache2"], timeout=8)
        except (subprocess.SubprocessError, FileNotFoundError):
            subprocess.check_call(["apache2ctl", "restart"], timeout=15)
        if not _connlimit_present(port):
            subprocess.check_call([
                "iptables", "-A", "INPUT", "-p", "tcp", "--syn", "--dport", str(port),
                "-m", "connlimit", "--connlimit-above", "12", "--connlimit-mask", "32",
                "-j", "REJECT", "--reject-with", "tcp-reset",
            ], timeout=10)
        if not (_reqtimeout_ready() and _connlimit_present(port)):
            raise RuntimeError("controls_not_verified")
        with socket.create_connection(("127.0.0.1", port), timeout=3):
            pass
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        next_retry = time.monotonic() + 15
        log("MITIGATION_FAILED %s" % exc, summary=True)
        return
    _write(MITIGATION_PATH, "MITIGATION_VERIFIED", truncate=True)
    mitigation_done = True
    log("MITIGATION_VERIFIED port=%s cap=12" % port, summary=True)


def load_conf():
    conc = None
    slow = None
    max_rate = None
    if not os.path.isfile(CONF_PATH):
        return int(DEFAULT_CONC), int(DEFAULT_SLOW), float(DEFAULT_RATE)
    with open(CONF_PATH) as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = [x.strip() for x in line.split("=", 1)]
            if key == "conc_threshold":
                conc = int(val)
            elif key == "slow_seconds":
                slow = int(val)
            elif key == "max_byte_rate":
                max_rate = float(val)
    if conc is None or slow is None or max_rate is None:
        return int(DEFAULT_CONC), int(DEFAULT_SLOW), float(DEFAULT_RATE)
    if conc < 1 or slow < 1 or max_rate <= 0:
        raise SystemExit(
            "%s must set positive conc_threshold, slow_seconds, and max_byte_rate"
            % CONF_PATH)
    return conc, slow, max_rate


def _hex_ip_port(field):
    ip_hex, port_hex = field.split(":")
    raw = int(ip_hex, 16)
    ip = ".".join(str((raw >> (8 * i)) & 0xFF) for i in range(4))
    return ip, int(port_hex, 16)


def seed_existing_sockets():
    """Parked Slowloris sockets may be silent between drips.

    Read established connections from /proc/net/tcp so a detector started
    after the attack is already running can still age and flag them.
    """
    now = time.time()
    added = 0
    try:
        lines = open("/proc/net/tcp").read().splitlines()[1:]
    except Exception as exc:
        log("seed failed %s" % exc, summary=True)
        return 0
    want = int(VICTIM_PORT)
    for line in lines:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "01":
            continue
        local_ip, local_port = _hex_ip_port(parts[1])
        remote_ip, remote_port = _hex_ip_port(parts[2])
        if local_port != want:
            continue
        key = (remote_ip, remote_port)
        if key in table.flows:
            continue
        table.flows[key] = {
            "buf": b"", "start": now, "complete": False, "bytes": 0,
            "seeded": True}
        added += 1
    log("seeded %d established sockets" % added, summary=True)
    return added


def find_iface_for_ip(ip):
    try:
        out = subprocess.check_output(
            ["ip", "-o", "-4", "addr", "show"], universal_newlines=True)
    except Exception as exc:
        raise SystemExit("cannot list interfaces: %s" % exc)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[2] != "inet":
            continue
        iface = parts[1].split("@")[0]
        addr = parts[3].split("/")[0]
        if addr == ip:
            return iface
    raise SystemExit("no interface owns %s; is routing set up?" % ip)


def on_packet(pkt):
    if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
        return
    ip, tcp = pkt[IP], pkt[TCP]
    if ip.dst != VICTIM_IP or int(tcp.dport) != VICTIM_PORT:
        return
    payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
    with lock:
        table.on_packet(ip.src, int(tcp.sport), payload, int(tcp.flags), time.time())


def evaluate():
    while True:
        time.sleep(CHECK_EVERY)
        now = time.time()
        with lock:
            aged, oldest, rates = table.aged_incomplete(now, slow_seconds)
            done = dict(table.completed)
            fresh = classify(aged, done, conc_threshold,
                             byte_rates=rates, max_byte_rate=max_byte_rate)
        sources = set(aged) | set(done)
        for src in sorted(sources):
            log("MEASURE src=%s aged_incomplete=%d completed=%d byte_rate=%.1f"
                % (src, aged.get(src, 0), done.get(src, 0), rates.get(src, 0.0)))
        for src, label in fresh.items():
            if labels.get(src) == label:
                continue
            # DETECTED replaces BENIGN if the source later crosses the threshold.
            if label == "BENIGN" and labels.get(src) == "DETECTED":
                continue
            labels[src] = label
            role = role_of(src)
            if label == "DETECTED":
                delay = now - oldest.get(src, now)
                origin = table.origin_for(src)
                window = "yes" if delay <= DETECTION_WINDOW_S else "no"
                log("DETECTED SLOWLORIS role=%s src=%s slow_open_conns=%d "
                    "conc_threshold=%d slow_seconds=%ds detection_delay=%.1fs "
                    "origin=%s detection_within_window=%s"
                    % (role, src, aged.get(src, 0), conc_threshold,
                       slow_seconds, delay, origin, window),
                    summary=True)
            else:
                log("BENIGN role=%s src=%s completed_conns=%d slow_open_conns=%d"
                    % (role, src, done.get(src, 0), aged.get(src, 0)),
                    summary=True)
        # Retry a failed activation even when the source label hasn't changed.
        if "DETECTED" in fresh.values():
            apply_mitigation(VICTIM_PORT)


def main():
    global conc_threshold, slow_seconds, max_byte_rate
    conc_threshold, slow_seconds, max_byte_rate = load_conf()
    iface = find_iface_for_ip(VICTIM_IP)
    # Truncate the graded summary so an earlier bad threshold does not stick.
    _write(SUMMARY_PATH, "", truncate=True)
    _write(MITIGATION_PATH, "", truncate=True)
    log("start watching victim=%s:%d iface=%s conc_threshold=%d slow_seconds=%ds"
        % (VICTIM_IP, VICTIM_PORT, iface, conc_threshold, slow_seconds),
        summary=True)
    seed_existing_sockets()
    threading.Thread(target=evaluate, daemon=True).start()
    sniff(iface=iface, filter="tcp port %d" % VICTIM_PORT,
          prn=on_packet, store=False)


if __name__ == "__main__":
    main()
