#!/usr/bin/env python3
"""
block_agent.py - runs on the gateway and accepts block requests from the monitor.

Protocol (one line per TCP connection to 10.0.0.1:7070):
    BLOCK <ip> [reason...]     add "-s <ip> -j DROP" to the SCAN_BLOCK chain
    UNBLOCK <ip>               remove that rule
    LIST                       list blocked addresses

Only the monitor (10.0.0.2) may send requests.  Addresses on the allow-list
(/etc/scanlab/allowlist) are never blocked; such requests are refused and
logged, so false alarms remain visible.
All decisions are logged to /var/log/scanlab/blocks.log.
"""
import ipaddress
import socket
import subprocess
import time

LISTEN = ("10.0.0.1", 7070)
MONITOR = "10.0.0.2"
ALLOWLIST = "/etc/scanlab/allowlist"
LOG = "/var/log/scanlab/blocks.log"


def log(msg):
    line = "%s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    with open(LOG, "a") as f:
        f.write(line + "\n")
    return line


def allowlist():
    nets = []
    try:
        with open(ALLOWLIST) as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line:
                    nets.append(ipaddress.ip_network(line, strict=False))
    except OSError:
        pass
    return nets


def rule_exists(ip):
    return subprocess.call(["iptables", "-C", "SCAN_BLOCK", "-s", ip, "-j", "DROP"],
                           stderr=subprocess.DEVNULL) == 0


def handle(line):
    parts = line.strip().split()
    if not parts:
        return "ERR empty"
    cmd = parts[0].upper()
    if cmd == "LIST":
        out = subprocess.run(["iptables", "-S", "SCAN_BLOCK"], capture_output=True, text=True).stdout
        return "OK " + " ".join(l.split()[3] for l in out.splitlines() if " -s " in l)
    if cmd not in ("BLOCK", "UNBLOCK") or len(parts) < 2:
        return "ERR usage: BLOCK <ip> [reason] | UNBLOCK <ip> | LIST"
    try:
        ip = str(ipaddress.ip_address(parts[1]))
    except ValueError:
        return "ERR bad address"
    reason = " ".join(parts[2:]) or "-"
    if cmd == "UNBLOCK":
        while rule_exists(ip):
            subprocess.call(["iptables", "-D", "SCAN_BLOCK", "-s", ip, "-j", "DROP"])
        log("UNBLOCKED %s" % ip)
        return "OK unblocked %s" % ip
    if any(ipaddress.ip_address(ip) in n for n in allowlist()):
        log("REFUSED %s allowlisted reason=%s" % (ip, reason))
        return "REFUSED %s is on the allow-list" % ip
    if rule_exists(ip):
        return "OK %s already blocked" % ip
    subprocess.call(["iptables", "-A", "SCAN_BLOCK", "-s", ip, "-j", "DROP"])
    log("BLOCKED %s reason=%s" % (ip, reason))
    return "OK blocked %s" % ip


def main():
    while True:  # wait until gw_setup has created the address and the chain
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(LISTEN)
            break
        except OSError:
            srv.close()
            time.sleep(1)
    srv.listen(16)
    log("block_agent listening on %s:%d" % LISTEN)
    while True:
        conn, (peer, _) = srv.accept()
        with conn:
            conn.settimeout(5)
            if peer != MONITOR:
                log("REJECTED request from %s" % peer)
                conn.sendall(b"ERR not allowed\n")
                continue
            try:
                data = conn.recv(1024).decode(errors="replace")
                reply = handle(data)
            except Exception as e:  # keep the agent alive
                reply = "ERR %s" % e
            conn.sendall((reply + "\n").encode())


if __name__ == "__main__":
    main()
