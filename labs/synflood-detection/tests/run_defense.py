#!/usr/bin/env python3
"""Test a student rule live: legitimate burst, SYN flood with an outage, block, recovery.

SYN cookies are switched off on the lab web server for this trial only, so the
flood exhausts its connection queue. The original setting is always restored.
"""
import argparse
import fcntl
import hashlib
import json
from pathlib import Path
import subprocess
import time
import uuid

from experiment import LAB, NAMES, config, dump, execute, run, wait_file

BIN = "/home/ubuntu/.local/bin/"
COOKIES = "net.ipv4.tcp_syncookies"
DURATION, ATTACK_AT, ATTACK_FOR, SYN_RATE = 40, 14, 20, 200


def run_defense(output, rule=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    model = json.loads((LAB / "instr_config/assessment-model.json").read_text())
    instance = config()
    seed = instance["workload_seed"] + 9000
    url = "http://10.77.2.10:%d/health" % instance["port"]
    remote = "/home/ubuntu/.local/result/defense-" + uuid.uuid4().hex[:8]
    for role in ("monitor", "client"):
        execute(role, "mkdir", "-p", remote)
    remote_rule = "/home/ubuntu/student_rule.py"
    if rule:
        remote_rule = remote + "/rule.py"
        run("docker", "cp", str(Path(rule).resolve()), NAMES["monitor"] + ":" + remote_rule)
    interface = json.loads(execute("monitor", "ip", "-j", "route", "get", "10.77.2.10").stdout)[0]["dev"]
    original = execute("webserver", "sysctl", "-n", COOKIES).stdout.strip()
    manifest = {"case": "defense", "pattern": "burst", "duration": DURATION, "syn_rate": SYN_RATE,
                "seed": seed, "instance": instance, "model": model, "capture_interface": interface}
    processes, files = [], []

    def spawn(role, name, *argv):
        streams = [(output / (name + suffix)).open("w") for suffix in (".stdout", ".stderr")]
        files.extend(streams)
        process = subprocess.Popen(["docker", "exec", NAMES[role], *argv],
                                   stdout=streams[0], stderr=streams[1])
        processes.append((name, process))
        return process

    try:
        execute("monitor", "python3", BIN + "mitigate_syn.py", "remove")
        execute("webserver", "sysctl", "-qw", COOKIES + "=0")
        manifest["kernel_settings"] = {COOKIES: execute("webserver", "sysctl", "-n", COOKIES).stdout.strip()}
        execute("webserver", "systemctl", "restart", "synflood-web")
        for _ in range(40):
            if execute("client", "curl", "--noproxy", "*", "-fsS", "--max-time", "1",
                       url, check=False).returncode == 0:
                break
            time.sleep(.1)
        else:
            raise RuntimeError("HTTP readiness failed")
        observer = spawn("monitor", "observer", "python3", BIN + "live_monitor.py",
            "--interface", interface, "--duration", str(DURATION + 8), "--output", remote + "/observer",
            "--rate-threshold", str(model["rate"]), "--unresolved-threshold", str(model["unresolved"]),
            "--baseline-rate-threshold", str(model["baseline_rate"]))
        wait_file(remote + "/observer/ready", observer)
        defender = spawn("monitor", "defender", "python3", BIN + "defend.py", "--interface", interface,
            "--duration", str(DURATION + 2), "--rule", remote_rule, "--output", remote + "/defense-log.jsonl")
        wait_file(remote + "/defense-log.jsonl", defender)
        benign = spawn("client", "benign", "python3", BIN + "benign_workload.py",
            "--duration", str(DURATION), "--pattern", "burst", "--rate", "4", "--burst-rate", "100",
            "--burst-start", "3", "--burst-duration", "5", "--output", remote + "/requests.jsonl")
        time.sleep(ATTACK_AT)
        attack = spawn("attacker", "attack", "timeout", "--signal=TERM", "--kill-after=5",
            str(ATTACK_FOR + 10), "python3", BIN + "generate_syn.py", "--rate", str(SYN_RATE),
            "--duration", str(ATTACK_FOR), "--seed", str(seed), "--settle", "2")
        for process in (attack, benign, defender, observer):
            if process.wait(timeout=DURATION + 20):
                raise RuntimeError("A trial process failed; inspect the .stderr files")
        rules = execute("monitor", "iptables", "-L", "SYNFLOOD-MITIGATION", "-n", "-v", "-x", check=False).stdout
        (output / "mitigation-counters.txt").write_text(rules)
        run("docker", "cp", NAMES["monitor"] + ":" + remote + "/observer/.", str(output))
        run("docker", "cp", NAMES["monitor"] + ":" + remote + "/defense-log.jsonl", str(output))
        run("docker", "cp", NAMES["client"] + ":" + remote + "/requests.jsonl", str(output))
        dump(output / "benign-summary.json", json.loads((output / "benign.stdout").read_text()))
        summary = json.loads((output / "attack.stdout").read_text())
        dump(output / "attack-summary.json", summary)
        manifest.update({
            "attack_started": summary["first_syn_sent"], "attack_ended": summary["traffic_ended"],
            "blocked_syn_packets": sum(int(line.split()[0]) for line in rules.splitlines()
                                       if len(line.split()) > 2 and line.split()[2] == "DROP"),
            "pcap_sha256": hashlib.sha256((output / "traffic.pcap").read_bytes()).hexdigest(),
            "status": "valid"})
    except Exception as error:
        manifest.update({"status": "invalid", "error": str(error)})
        raise
    finally:
        for name, process in processes:
            if process.poll() is None:
                role, script = {"observer": ("monitor", "live_monitor.py"), "defender": ("monitor", "defend.py"),
                                "benign": ("client", "benign_workload.py"),
                                "attack": ("attacker", "generate_syn.py")}[name]
                execute(role, "pkill", "-TERM", "-f", "^python3 " + BIN + script, check=False)
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.terminate()
        for stream in files:
            stream.close()
        execute("monitor", "python3", BIN + "mitigate_syn.py", "remove", "--source", "10.77.1.10", check=False)
        execute("monitor", "python3", BIN + "mitigate_syn.py", "remove", "--source", "10.77.1.20", check=False)
        execute("webserver", "sysctl", "-qw", COOKIES + "=" + original, check=False)
        manifest["syncookies_restored"] = execute("webserver", "sysctl", "-n", COOKIES).stdout.strip() == original
        dump(output / "manifest.json", manifest)
    return manifest


def describe(output):
    """Show what happened without stating how to fix the rule."""
    log = [json.loads(line) for line in (output / "defense-log.jsonl").read_text().splitlines()]
    requests = [json.loads(line) for line in (output / "requests.jsonl").read_text().splitlines()]
    manifest = json.loads((output / "manifest.json").read_text())
    errors = sorted({row["error"] for row in log if row["event"] == "rule_error"})
    block = next((row for row in log if row["event"] == "blocked"), None)

    def served(begin, end):
        rows = [r["success"] for r in requests if begin <= r["started"] < end]
        return "%d of %d" % (sum(rows), len(rows))
    onset, stop = manifest["attack_started"], manifest["attack_ended"]
    print("Requests served before the attack: " + served(0, onset))
    if block:
        print("Your rule blocked %s, %.1f s after the attack began." % (block["source"], block["time"] - onset))
        if block["time"] > onset:
            print("Requests served during the attack, before the block: " + served(onset, block["time"]))
            print("Requests served during the attack, after the block: " + served(block["time"], stop))
    else:
        print("Your rule blocked nothing.")
        print("Requests served during the attack: " + served(onset, stop))
    for error in errors:
        print("Rule error: " + error)


def main():
    lock = open("/tmp/synflood-full-evaluation.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Another lab experiment/evaluation is active; wait for it to finish.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rule", type=Path, help="Test this host file instead of the monitor's ~/student_rule.py")
    args = parser.parse_args()
    run_defense(args.output, args.rule)
    describe(args.output.resolve())


if __name__ == "__main__":
    main()
