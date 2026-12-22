#!/usr/bin/python3
"""Apply/remove a lab-only operator-selected SYN block without changing other rules."""
import argparse
import fcntl
import json
from pathlib import Path
import subprocess

from lab_config import load_config
CHAIN = "SYNFLOOD-MITIGATION"


def iptables(*args, check=True):
    return subprocess.run(["iptables", *args], check=check, text=True,
                          capture_output=True, timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("apply", "remove", "status"))
    parser.add_argument("--source", choices=("10.77.1.10", "10.77.1.20"), default="10.77.1.10")
    args = parser.parse_args()
    port = load_config()["port"]
    rule = ["-p", "tcp", "-s", args.source, "-d", "10.77.2.10", "--dport", str(port),
            "--tcp-flags", "SYN,RST,ACK", "SYN", "-j", "DROP"]
    with open("/run/synflood-mitigation.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        exists = iptables("-S", CHAIN, check=False).returncode == 0
        if args.action == "apply":
            if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
                raise SystemExit("Restore kernel forwarding before applying a FORWARD-chain rule.")
            if not exists:
                iptables("-N", CHAIN)
            if iptables("-C", CHAIN, *rule, check=False).returncode:
                iptables("-A", CHAIN, *rule)
            if iptables("-C", "FORWARD", "-j", CHAIN, check=False).returncode:
                iptables("-I", "FORWARD", "1", "-j", CHAIN)
        elif args.action == "remove" and exists:
            if iptables("-C", CHAIN, *rule, check=False).returncode == 0:
                iptables("-D", CHAIN, *rule)
            if len(iptables("-S", CHAIN).stdout.splitlines()) == 1:
                if iptables("-C", "FORWARD", "-j", CHAIN, check=False).returncode == 0:
                    iptables("-D", "FORWARD", "-j", CHAIN)
                iptables("-X", CHAIN)
        status = iptables("-L", CHAIN, "-n", "-v", "-x", check=False)
        print(json.dumps({"action": args.action, "source": args.source, "target": "10.77.2.10",
                          "port": port, "rules": status.stdout,
                          "chain_exists": status.returncode == 0}, indent=2))


if __name__ == "__main__":
    main()

