#!/usr/bin/env python3
"""Student-side convenience checks for the Labtainers NDP exercise.

Runs on the Labtainers VM host. This is NOT a grader and does not alter
student evidence except when a user explicitly requests 'reset', which
stops an active switch capture, restores a changed server MAC, and reapplies
current trusted-port policy. It never deletes evidence or edits policy.json.
"""

import argparse
import ipaddress
import json
import re
import subprocess
import sys

LAB = "ndp-spoof-defense"
ROLES = ("client1", "client2", "server", "attacker", "switch")
EXE = {
    "client1": ("/usr/local/bin/ndp-measure",),
    "client2": ("/usr/local/bin/ndp-measure",),
    "attacker": ("/usr/local/bin/ndp-attack",),
    "switch": ("/usr/local/bin/ndp-scenario", "/usr/local/sbin/ndp_guard.py"),
    "server": ("/usr/local/bin/ndp-mac",),
}
EXPERIMENTS = ("targeted", "detect", "defended", "mac-change")
EVIDENCE = {
    "targeted": {"client1": ("client1.csv",), "client2": ("client2.csv",),
                 "attacker": ("attack.log",),
                 "switch": ("ingress.pcap", "firewall.txt", "policy.json")},
    "detect": {"client1": ("client1.csv",), "client2": ("client2.csv",),
               "attacker": ("attack.log",),
               "switch": ("ingress.pcap", "firewall.txt", "policy.json")},
    "defended": {"client1": ("client1.csv",), "client2": ("client2.csv",),
                 "attacker": ("attack.log",),
                 "switch": ("ingress.pcap", "firewall.txt", "policy.json")},
    "mac-change": {"client1": ("client1.csv",), "client2": ("client2.csv",),
                   "server": ("old_mac.txt", "new_mac.txt"),
                   "switch": ("firewall.txt", "policy.json")},
}


class DockerError(RuntimeError):
    pass


def _run(*cmd, check=False):
    try:
        proc = subprocess.run(cmd, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=False)
    except FileNotFoundError as exc:
        raise DockerError(f"Cannot execute {cmd[0]!r}: {exc}") from exc
    if check and proc.returncode:
        raise DockerError(f"{' '.join(cmd)}: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc


def container(role):
    if role not in ROLES:
        raise ValueError(f"Unexpected role: {role}")
    return f"{LAB}.{role}.student"


def dexec(role, *args, root=False, check=False):
    cmd = ["docker", "exec"]
    if root:
        cmd.extend(("-u", "0"))
    cmd.extend((container(role), *args))
    return _run(*cmd, check=check)


def running(role):
    result = _run("docker", "inspect", "-f", "{{.State.Running}}", container(role))
    return result.returncode == 0 and result.stdout.strip() == "true"


def policy():
    result = dexec("switch", "cat", "/etc/ndp-guard/policy.json", check=True)
    result_json = json.loads(result.stdout)
    bindings = result_json.get("bindings", [])
    if not isinstance(bindings, list) or not bindings:
        raise ValueError("No protected identities in switch policy")
    return result_json


def iface_addresses(role):
    result = dexec(role, "ip", "-j", "-6", "addr", "show", "dev", "eth0", check=True)
    obj = json.loads(result.stdout)
    return {ipaddress.IPv6Address(item["local"])
            for iface in obj for item in iface.get("addr_info", [])
            if item.get("family") == "inet6"}


def check():
    print("NDP LAB READINESS (host-side check, not grading)")
    failed = False
    for role in ROLES:
        is_running = running(role)
        print(f"{'PASS' if is_running else 'FAIL'} {role}: "
              f"{'running' if is_running else 'not running'}")
        if not is_running:
            failed = True
    if failed:
        print(f"Start with: labtainer {LAB}")
        return 1

    for role, paths in EXE.items():
        for path in paths:
            if path.endswith('.py'):
                result = dexec(role, "sh", "-c", f"test -r '{path}'")
            else:
                result = dexec(role, "sh", "-c", f"test -x '{path}'")
            if result.returncode:
                print(f"FAIL {role}: missing or unusable {path}")
                failed = True
    try:
        current_policy = policy()
        bindings = current_policy["bindings"]
        targets = {ipaddress.IPv6Address(b["target_ipv6"]) for b in bindings}
        server_addrs = iface_addresses("server")
        print(f"Protected IPv6 identities: {', '.join(sorted(map(str, targets)))}")
        if not targets.intersection(server_addrs):
            print("FAIL: server does not have an active protected IPv6 identity")
            failed = True
        else:
            print("PASS server: protected IPv6 present on eth0")
        for role in ("client1", "client2", "attacker"):
            addrs = iface_addresses(role)
            if not any(a.is_global or a.exploded.startswith("fd42:") for a in addrs):
                print(f"FAIL {role}: expected lab IPv6 missing from eth0")
                failed = True
            else:
                print(f"PASS {role}: IPv6 address configured")
        target = next((target for target in targets if target in server_addrs), None)
        if target is not None:
            for role in ("client1", "client2"):
                probe = dexec(role, "curl", "-6", "--noproxy", "*", "-sS",
                              "--max-time", "5", "-o", "/dev/null", "-w", "%{http_code}",
                              f"http://[{target}]:8080/")
                ok = probe.returncode == 0 and probe.stdout.strip() == "200"
                print(f"{'PASS' if ok else 'FAIL'} {role}: HTTP "
                      f"{probe.stdout.strip() or 'unavailable'} to {target}")
                failed |= not ok
    except (DockerError, ValueError, KeyError, TypeError) as exc:
        print(f"FAIL configuration: {exc}")
        failed = True
    print("RESULT:", "READY" if not failed else "NOT READY")
    return int(failed)


def progress():
    print("NDP LAB PROGRESS (file completeness only; NOT a grade)")
    if not all(running(role) for role in ROLES):
        print("Containers are not running. Run this before stoplab, after starting the lab.")
        return 1
    done = 0
    for scenario, roles in EVIDENCE.items():
        missing = []
        for role, filenames in roles.items():
            for filename in filenames:
                fullpath = f"/home/ubuntu/ndp-evidence/{scenario}/{filename}"
                # Avoid reporting evidence retained from an earlier session.
                # Labtainers normally marks the start with /var/labtainer/did_param.
                freshness_test = (
                    "test -e /var/labtainer/did_param && "
                    f"test -s '{fullpath}' && "
                    f"test '{fullpath}' -nt /var/labtainer/did_param"
                )
                result = dexec(role, "sh", "-c", freshness_test)
                if result.returncode:
                    missing.append(f"{role}:{filename} (missing/stale)")
        if missing:
            print(f"INCOMPLETE {scenario}: missing {', '.join(missing)}")
        else:
            print(f"RECORDED {scenario}: required files present")
            done += 1
    print(f"Recording completeness: {done}/{len(EVIDENCE)} scenarios")
    print("Only native instructor gradelab determines whether objectives pass.")
    return 0 if done == len(EVIDENCE) else 1


def active_capture():
    """Return active scenario, None, or raise if a PID belongs to an unknown process."""
    script = ("p=/run/ndp-scenario-tcpdump.pid; "
              "[ -f \"$p\" ] || exit 0; "
              "pid=$(cat \"$p\"); "
              "case \"$pid\" in *[!0-9]*|'') exit 3;; esac; "
              "[ -r \"/proc/$pid/cmdline\" ] || exit 0; "
              "tr '\\000' ' ' < \"/proc/$pid/cmdline\"")
    proc = dexec("switch", "sh", "-c", script, root=True)
    if proc.returncode:
        raise DockerError(f"Could not inspect switch capture: {proc.stderr.strip()}")
    commandline = proc.stdout.strip()
    if not commandline:
        return None
    if "tcpdump" not in commandline:
        raise DockerError("Capture PID belongs to an unexpected process; reset refused")
    match = re.search(r"/ndp-evidence/(targeted|detect|defended)/ingress\.pcap\b", commandline)
    if not match:
        raise DockerError("Cannot identify capture scenario; reset refused")
    return match.group(1)


def reset(yes=False):
    if not yes:
        print("Reset can interrupt an experiment. It preserves policy and evidence.")
        print("Run: ndp-lab reset --yes (only when client monitors/attacks are finished)")
        return 2
    if not all(running(role) for role in ("switch", "server")):
        print("FAIL: switch and server must be running")
        return 1
    try:
        scenario = active_capture()
        if scenario:
            print(f"Stopping active switch capture: {scenario}")
            result = dexec("switch", "ndp-scenario", scenario, "stop", root=True)
            if result.returncode:
                print(f"WARNING capture stop: {result.stderr.strip() or result.stdout.strip()}")
        mac_state = dexec("server", "sh", "-c", "test -f /run/ndp-mac-original", root=True)
        if mac_state.returncode == 0:
            print("Restoring Server MAC")
            dexec("server", "ndp-mac", "restore", root=True, check=True)
        print("Reapplying current switch policy in enforcement mode")
        result = dexec("switch", "python3", "/usr/local/sbin/ndp_guard.py",
                       "enforce", root=True, check=True)
        print(result.stdout.strip())
        print("RESET COMPLETE: no evidence deleted; no address policy changed.")
        return 0
    except DockerError as exc:
        print(f"RESET FAILED: {exc}")
        return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("check", help="check live networking and required tools")
    sub.add_parser("progress", help="show which experiment evidence files exist")
    reset_parser = sub.add_parser("reset", help="restore MAC and active capture; preserve data/policy")
    reset_parser.add_argument("--yes", action="store_true", help="confirm potentially disruptive reset")
    args = parser.parse_args()
    if args.action == "check":
        return check()
    if args.action == "progress":
        return progress()
    return reset(args.yes)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        sys.exit(130)
