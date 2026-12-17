#!/usr/bin/env python3
import os
import sys
import time
import json
import subprocess
from datetime import datetime

DEFENSE_LOG = "/var/log/defense.log"
BLOCKED_FILE = "/tmp/blocked_rogues.txt"

def load_whitelist_mac(path="/etc/rogue-dhcp/config.env"):
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line.startswith("LEGIT_SERVER_MAC="):
                    return line.split("=", 1)[1].strip().strip('"').strip("'").lower()
    return "aa:ab:ac:ad:00:10"

WHITELIST_MAC = load_whitelist_mac()

def load_blocked():
    if not os.path.exists(BLOCKED_FILE):
        return set()
    with open(BLOCKED_FILE) as f:
        return set(line.strip() for line in f if line.strip())

def save_blocked(entry):
    with open(BLOCKED_FILE, "a") as f:
        f.write(entry + "\n")

def block_rogue(rogue_mac, rogue_ip, reason="ROGUE_DHCP_DETECTED"):
    rogue_mac = rogue_mac.lower()
    if rogue_mac == WHITELIST_MAC:
        record = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "epoch": round(time.time(), 4),
            "action": "BLOCK_REFUSED_WHITELIST_MAC",
            "reason": reason,
            "rogue_mac": rogue_mac,
            "rogue_ip": rogue_ip,
            "note": "Refused to block authorized server MAC to prevent self-DoS.",
        }
        line = json.dumps(record)
        print(f"[DEFENSE] {line}", flush=True)
        with open(DEFENSE_LOG, "a") as f:
            f.write(line + "\n")
        return False

    key = f"{rogue_mac}|{rogue_ip}"
    blocked = load_blocked()
    if key in blocked:
        return False

    cmds = [
        f"ebtables -A FORWARD -s {rogue_mac} -p IPv4 --ip-proto udp --ip-sport 67 -j DROP",
        f"ebtables -A INPUT -s {rogue_mac} -p IPv4 --ip-proto udp --ip-sport 67 -j DROP",
    ]
    results = []
    for c in cmds:
        r = subprocess.run(c, shell=True, capture_output=True, text=True)
        results.append({"cmd": c, "rc": r.returncode, "err": r.stderr.strip()})

    save_blocked(key)
    record = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "epoch": round(time.time(), 4),
        "action": "BLOCK_APPLIED",
        "reason": reason,
        "rogue_mac": rogue_mac,
        "rogue_ip": rogue_ip,
        "commands": results,
    }
    line = json.dumps(record)
    print(f"[DEFENSE] {line}", flush=True)
    with open(DEFENSE_LOG, "a") as f:
        f.write(line + "\n")
    return True

def clear_blocks():
    subprocess.run("ebtables -F FORWARD", shell=True)
    subprocess.run("ebtables -F INPUT", shell=True)
    subprocess.run("iptables -I FORWARD -i br0 -o br0 -j ACCEPT", shell=True)
    if os.path.exists(BLOCKED_FILE):
        os.remove(BLOCKED_FILE)
    print("[DEFENSE] Tum bloklama kurallari temizlendi.", flush=True)

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--clear":
        clear_blocks()
    elif len(sys.argv) >= 3:
        block_rogue(sys.argv[1], sys.argv[2], "MANUAL_ENFORCEMENT")
    else:
        print("Kullanim: policy_checker.py <MAC> <IP> | --clear")
