#!/usr/bin/env python3
import os
import time
import json
import subprocess
import argparse
from datetime import datetime

LOG_FILE = "/var/log/client_traffic.log"

def load_config(path="/etc/rogue-dhcp/config.env"):
    cfg = {}
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg

CFG = load_config()
LEGIT_GW = CFG.get("LEGIT_GATEWAY", "10.10.10.1")
NET_PREFIX = ".".join(LEGIT_GW.split(".")[:3]) + "."

def run_cmd(cmd):
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return res.stdout.strip()

def get_net_state():
    ip_addr = run_cmd(f"ip -4 -o addr show eth0 | grep '{NET_PREFIX}' | awk '{{print $4}}'")
    gw = run_cmd("ip route | awk '/^default/ {print $3}'")
    dns = run_cmd("awk '/^nameserver/ {print $2; exit}' /etc/resolv.conf")
    dns_ans = run_cmd("dig +short +time=1 +tries=1 corp.local")
    ping_ok = subprocess.run(f"ping -c 1 -W 1 {LEGIT_GW} >/dev/null 2>&1", shell=True).returncode == 0
    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "epoch": round(time.time(), 4),
        "client_ip": ip_addr,
        "default_gw": gw,
        "resolv_dns": dns,
        "corp_local_resolved": dns_ans,
        "gateway_ping_ok": ping_ok,
    }

def renew_dhcp():
    run_cmd("sudo dhclient -r eth0 2>/dev/null || true")
    run_cmd(f"sudo ip addr del $(ip -4 -o addr show eth0 | grep '{NET_PREFIX}' | awk '{{print $4}}') dev eth0 2>/dev/null || true")
    run_cmd("sudo dhclient -1 eth0")

def main():
    parser = argparse.ArgumentParser(description="Benign network traffic & DHCP client generator")
    parser.add_argument("--cycles", type=int, default=4, help="Number of traffic cycles")
    parser.add_argument("--interval", type=float, default=2.0, help="Seconds between cycles")
    parser.add_argument("--renew-every", type=int, default=2, help="Renew DHCP every N cycles")
    args = parser.parse_args()

    for i in range(1, args.cycles + 1):
        if args.renew_every > 0 and (i - 1) % args.renew_every == 0:
            renew_dhcp()
        state = get_net_state()
        state["cycle"] = i
        line = json.dumps(state)
        print(f"[CLIENT] {line}", flush=True)
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")
        if i < args.cycles:
            time.sleep(args.interval)

if __name__ == "__main__":
    main()
