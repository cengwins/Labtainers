#!/usr/bin/env python3
"""Record a bounded detect/select-source/block/restore demonstration in the lab."""
import argparse
from contextlib import ExitStack
import fcntl
import json
from pathlib import Path
import subprocess
import time
import uuid

from experiment import NAMES, config, dump, execute, run, wait_file


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    lock = open("/tmp/synflood-full-evaluation.lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    model = json.loads((Path(__file__).resolve().parents[1] /
                        "instr_config/assessment-model.json").read_text())
    instance = config()
    remote = "/home/ubuntu/.local/result/demo-" + uuid.uuid4().hex[:10]
    for role in ("monitor", "client"):
        execute(role, "mkdir", "-p", remote)
    interface = json.loads(execute("monitor", "ip", "-j", "route", "get",
                                  "10.77.2.10").stdout)[0]["dev"]
    execute("webserver", "systemctl", "restart", "synflood-web")
    # systemd reports the unit started before the socket listens; wait for HTTP.
    for _ in range(40):
        if execute("client", "curl", "--noproxy", "*", "-fsS", "--max-time", "1",
                   "http://10.77.2.10:%d/health" % instance["port"],
                   check=False).returncode == 0:
            break
        time.sleep(.1)
    else:
        raise RuntimeError("HTTP readiness failed")
    execute("monitor", "python3", "/home/ubuntu/.local/bin/mitigate_syn.py", "remove")
    timeline, processes = [], []
    first_alert = None
    def event(action, **kwargs):
        row = {"time": time.time(), "action": action, **kwargs}
        timeline.append(row)
        print(json.dumps(row), flush=True)
    try:
        with ExitStack() as stack:
            def spawn(role, name, argv):
                out = stack.enter_context((root / (name + ".stdout")).open("w"))
                err = stack.enter_context((root / (name + ".stderr")).open("w"))
                proc = subprocess.Popen(["docker", "exec", NAMES[role], *argv], stdout=out, stderr=err)
                processes.append(proc)
                return proc
            observer = spawn("monitor", "observer", ["python3", "/home/ubuntu/.local/bin/live_monitor.py",
                "--interface", interface, "--duration", "38", "--output", remote + "/observer",
                "--rate-threshold", str(model["rate"]), "--unresolved-threshold", str(model["unresolved"]),
                "--baseline-rate-threshold", str(model["baseline_rate"])])
            wait_file(remote + "/observer/ready", observer)
            benign = spawn("client", "benign", ["python3", "/home/ubuntu/.local/bin/benign_workload.py",
                "--duration", "30", "--pattern", "steady", "--rate", "2",
                "--output", remote + "/requests.jsonl"])
            event("benign_workload_started")
            time.sleep(3)
            attack = spawn("attacker", "attack", ["timeout", "--signal=TERM", "--kill-after=5", "30",
                "python3", "/home/ubuntu/.local/bin/generate_syn.py", "--rate", "200", "--duration", "18",
                "--seed", str(instance["workload_seed"] + 12000), "--settle", "5"])
            event("attack_process_started", rate=200)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                lines = execute("monitor", "cat", remote + "/observer/live-events.jsonl").stdout.splitlines()
                alerts = [json.loads(line) for line in lines if line.strip()]
                first_alert = next((r for r in alerts if r["rule"] == "handshake" and r["alert"]), None)
                if first_alert:
                    break
                if attack.poll() is not None:
                    raise RuntimeError("Generator exited before an alert")
                time.sleep(.2)
            if not first_alert:
                raise RuntimeError("No live handshake alert within ten seconds")
            event("handshake_alert_observed", evidence=first_alert)
            # This is an explicit scripted operator choice, not an automatic source classifier.
            applied = json.loads(execute("monitor", "python3",
                "/home/ubuntu/.local/bin/mitigate_syn.py", "apply", "--source", "10.77.1.10").stdout)
            event("operator_selected_source_block_applied", evidence=applied)
            time.sleep(4)
            rules = execute("monitor", "iptables", "-L", "SYNFLOOD-MITIGATION", "-n", "-v", "-x").stdout
            (root / "mitigation-counters.txt").write_text(rules)
            blocked = sum(int(line.split()[0]) for line in rules.splitlines()
                          if len(line.split()) > 2 and line.split()[2] == "DROP")
            event("block_counter_sampled", blocked_syn_packets=blocked)
            for proc in (attack, benign, observer):
                if proc.wait(timeout=45):
                    raise RuntimeError("A demonstration process failed; inspect stderr")
        run("docker", "cp", NAMES["monitor"] + ":" + remote + "/observer/.", str(root))
        run("docker", "cp", NAMES["client"] + ":" + remote + "/requests.jsonl", str(root / "requests.jsonl"))
        benign_result = json.loads((root / "benign.stdout").read_text())
        attack_result = json.loads((root / "attack.stdout").read_text())
        quality = json.loads((root / "capture-stats.json").read_text())
        if blocked <= 0 or benign_result["successful"] < 55 or quality["kernel_drops"]:
            raise RuntimeError("Demonstration quality/counter/reachability check failed")
        dump(root / "summary.json", {"instance": instance, "model": model,
            "operator_selected_source": "10.77.1.10", "blocked_syn_packets": blocked,
            "benign": benign_result, "attack": attack_result, "quality": quality,
            "first_live_handshake_alert": first_alert,
            "actual_detection_delay_s": first_alert["emitted_at"] - attack_result["first_syn_sent"],
            "scope": "Normal kernel forwarding only; this is not an impaired-relay mitigation test."})
    finally:
        removed = execute("monitor", "python3", "/home/ubuntu/.local/bin/mitigate_syn.py", "remove", check=False)
        event("mitigation_removed", returncode=removed.returncode, evidence=removed.stdout)
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
        for role, script in (("monitor", "live_monitor.py"), ("client", "benign_workload.py"),
                             ("attacker", "generate_syn.py")):
            execute(role, "pkill", "-TERM", "-f", "^python3 /home/ubuntu/.local/bin/" + script, check=False)
        cleanup_ok = removed.returncode == 0 and not json.loads(removed.stdout).get("chain_exists", True)
        restored = execute("client", "curl", "--noproxy", "*", "-fsS", "--max-time", "3",
            "http://10.77.2.10:%d/health" % instance["port"], check=False)
        event("cleanup_verified", mitigation_chain_absent=cleanup_ok, http_reachable=restored.returncode == 0)
        if (root / "summary.json").exists():
            summary = json.loads((root / "summary.json").read_text())
            summary.update({"cleanup_verified": cleanup_ok, "post_cleanup_http_reachable": restored.returncode == 0})
            dump(root / "summary.json", summary)
        dump(root / "timeline.json", timeline)
        if not cleanup_ok or restored.returncode:
            raise RuntimeError("Demonstration cleanup/reachability was not verified")


if __name__ == "__main__":
    main()
