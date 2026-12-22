#!/usr/bin/env python3
"""Reproducible host-controlled trials; live detector never receives labels."""
import argparse
import fcntl
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import subprocess
import time
import uuid

LAB = Path(__file__).resolve().parents[1]
NAMES = {role: "synflood-detection." + role + ".student"
         for role in ("attacker", "client", "monitor", "webserver")}


def run(*args, check=True, timeout=40):
    return subprocess.run(args, text=True, capture_output=True, check=check, timeout=timeout)


def execute(role, *args, **kwargs):
    return run("docker", "exec", NAMES[role], *args, **kwargs)


def dump(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def config():
    values = [json.loads(execute(role, "cat", "/etc/synflood-lab.json").stdout) for role in NAMES]
    if any(value != values[0] for value in values):
        raise RuntimeError("Role configurations disagree")
    return {key: int(value) for key, value in values[0].items()}


def wait_file(remote, process, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if execute("monitor", "test", "-f", remote, check=False).returncode == 0:
            return
        if process.poll() is not None:
            raise RuntimeError("Monitor process exited before readiness")
        time.sleep(.1)
    raise RuntimeError("Monitor process readiness timed out")


def run_trial(output, *, duration=120, pattern="steady", syn_rate=0, impaired=False,
              seed=519, attack_start=30, attack_duration=60, live=True, model=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    if not 8 <= duration <= 120:
        raise ValueError("Trial duration must be 8..120 s")
    model = model or {"rate": 20, "unresolved": .8, "baseline_rate": 20}
    instance = config()
    port = instance["port"]
    remote = "/home/ubuntu/.local/result/full/" + output.parent.name + "/" + output.name + "-" + uuid.uuid4().hex[:8]
    execute("monitor", "mkdir", "-p", remote)
    execute("client", "mkdir", "-p", remote)
    execute("webserver", "systemctl", "restart", "synflood-web")
    url = "http://10.77.2.10:%d/health" % port
    for _ in range(40):
        if execute("client", "curl", "--noproxy", "*", "-fsS", "--max-time", "1",
                   url, check=False).returncode == 0:
            break
        time.sleep(.1)
    else:
        raise RuntimeError("HTTP readiness failed")
    interface = json.loads(execute("monitor", "ip", "-j", "route", "get", "10.77.2.10").stdout)[0]["dev"]
    manifest = {"duration": duration, "pattern": pattern, "syn_rate": syn_rate,
                "impaired": impaired, "seed": seed, "instance": instance,
                "attack_start_offset": attack_start, "attack_duration": attack_duration,
                "live": live, "model": model, "server": "10.77.2.10",
                "capture_interface": interface, "remote_run": remote}
    settings = ("net.ipv4.tcp_syncookies", "net.ipv4.tcp_max_syn_backlog", "net.core.somaxconn")
    manifest["kernel_settings"] = dict(zip(settings, execute("webserver", "sysctl", "-n", *settings).stdout.splitlines()))
    manifest["source_sha256"] = {}
    for role, name in (("monitor", "live_monitor.py"), ("monitor", "syn_detector.py"),
                       ("client", "benign_workload.py"), ("attacker", "generate_syn.py")):
        manifest["source_sha256"][name] = execute(role, "sha256sum",
            "/home/ubuntu/.local/bin/" + name).stdout.split()[0]
    processes = {}
    samples = []
    try:
        with ExitStack() as stack:
            def spawn(role, key, argv):
                stdout = stack.enter_context((output / (key + ".stdout")).open("w"))
                stderr = stack.enter_context((output / (key + ".stderr")).open("w"))
                proc = subprocess.Popen(["docker", "exec", NAMES[role], *argv],
                                        stdout=stdout, stderr=stderr)
                processes[key] = proc
                return proc
            if impaired:
                impairment = spawn("monitor", "impairment", ["python3",
                    "/home/ubuntu/.local/bin/impair_network.py", "--duration", str(duration + 25),
                    "--seed", str(seed), "--output", remote + "/impairment"])
                wait_file(remote + "/impairment/ready", impairment)
                probe = execute("client", "curl", "--noproxy", "*", "-fsS", "--max-time", "4", url)
                if json.loads(probe.stdout).get("service") != "synflood-lab":
                    raise RuntimeError("Impairment transport health check failed")
            observer_args = ["python3", "/home/ubuntu/.local/bin/live_monitor.py",
                "--interface", interface, "--duration", str(duration + 8),
                "--output", remote + "/observer", "--rate-threshold", str(model["rate"]),
                "--unresolved-threshold", str(model["unresolved"]),
                "--baseline-rate-threshold", str(model["baseline_rate"])]
            if not live:
                observer_args.append("--no-live")
            observer = spawn("monitor", "observer", observer_args)
            wait_file(remote + "/observer/ready", observer)
            manifest["workload_launch"] = time.time()
            benign = spawn("client", "benign", ["python3",
                "/home/ubuntu/.local/bin/benign_workload.py", "--duration", str(duration),
                "--pattern", pattern, "--rate", "2", "--burst-rate", "100",
                "--burst-start", "5", "--burst-duration", "5", "--burst-period", "20",
                "--output", remote + "/requests.jsonl"])
            if syn_rate:
                time.sleep(attack_start)
                attack = spawn("attacker", "attack", ["timeout", "--signal=TERM",
                    "--kill-after=5", str(attack_duration + 10), "python3",
                    "/home/ubuntu/.local/bin/generate_syn.py", "--rate", str(syn_rate),
                    "--duration", str(attack_duration), "--seed", str(seed), "--settle", "5"])
                for _ in range(3):
                    time.sleep(1)
                    sockets = execute("webserver", "ss", "-Hnt", "state", "syn-recv",
                                      "sport", "=", ":" + str(port)).stdout
                    samples.append({"time": time.time(), "syn_recv_count": len(sockets.splitlines()),
                                    "sockets": sockets})
                if attack.wait(timeout=attack_duration + 12):
                    raise RuntimeError("Attack generator failed")
            if benign.wait(timeout=duration + 10):
                raise RuntimeError("Benign generator failed")
            if observer.wait(timeout=duration + 20):
                raise RuntimeError("Live observer failed; see observer.stderr")
            if impaired:
                execute("monitor", "pkill", "-TERM", "-f",
                        "^python3 /home/ubuntu/.local/bin/impair_network.py", check=False)
                if impairment.wait(timeout=10):
                    raise RuntimeError("Impairment relay failed")
        run("docker", "cp", NAMES["monitor"] + ":" + remote + "/observer/.", str(output))
        run("docker", "cp", NAMES["client"] + ":" + remote + "/requests.jsonl", str(output / "requests.jsonl"))
        if impaired:
            run("docker", "cp", NAMES["monitor"] + ":" + remote + "/impairment/impairment.json",
                str(output / "impairment.json"))
        benign_summary = json.loads((output / "benign.stdout").read_text())
        dump(output / "benign-summary.json", benign_summary)
        if syn_rate:
            attack_summary = json.loads((output / "attack.stdout").read_text())
            dump(output / "attack-summary.json", attack_summary)
            manifest["attack_started"] = attack_summary["first_syn_sent"]
            manifest["attack_ended"] = attack_summary["traffic_ended"]
            dump(output / "server-state-samples.json", samples)
        else:
            manifest["attack_started"] = manifest["attack_ended"] = None
        quality = json.loads((output / "capture-stats.json").read_text())
        if not quality["capture_complete"] or quality["kernel_drops"]:
            raise RuntimeError("Capture quality invalid")
        expected = 2 * duration
        if pattern == "burst":
            expected += 100 * sum(max(0, min(duration, start + 5) - start) for start in range(5, duration, 20))
        manifest["expected_scheduled_requests"] = expected
        if abs(benign_summary["scheduled_requests"] - expected) > max(2, .05 * expected):
            raise RuntimeError("Workload schedule differs from the declared pattern by more than 5%")
        manifest["trial_started"] = benign_summary["started"]
        manifest["trial_ended"] = benign_summary["started"] + duration
        manifest["pcap_sha256"] = hashlib.sha256((output / "traffic.pcap").read_bytes()).hexdigest()
        # Independently replay saved wire evidence using the reference code.
        args = ["python3", str(LAB / "monitor/_bin/syn_detector.py"),
                str(output / "traffic.pcap"), "--capture-stats", str(output / "capture-stats.json"),
                "--port", str(port), "--end-time", str(quality["ended"]),
                "--rate-threshold", str(model["rate"]), "--unresolved-threshold", str(model["unresolved"]),
                "--baseline-rate-threshold", str(model["baseline_rate"])]
        replay = json.loads(run(*args).stdout)
        dump(output / "detector.json", replay)
        if live:
            live_result = json.loads((output / "live-detector.json").read_text())
            if live_result["cohorts"] != replay["cohorts"]:
                raise RuntimeError("Live and replay cohort features/decisions disagree")
        manifest["status"] = "valid"
        dump(output / "manifest.json", manifest)
        return manifest
    except Exception as error:
        manifest.update({"status": "invalid", "error": str(error)})
        dump(output / "manifest.json", manifest)
        raise
    finally:
        for key, role, pattern in (
                ("attack", "attacker", "^python3 /home/ubuntu/.local/bin/generate_syn.py"),
                ("benign", "client", "^python3 /home/ubuntu/.local/bin/benign_workload.py"),
                ("observer", "monitor", "^python3 /home/ubuntu/.local/bin/live_monitor.py"),
                ("impairment", "monitor", "^python3 /home/ubuntu/.local/bin/impair_network.py")):
            proc = processes.get(key)
            if proc is not None and proc.poll() is None:
                execute(role, "pkill", "-TERM", "-f", pattern, check=False)
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.terminate()


def main():
    experiment_lock = open("/tmp/synflood-full-evaluation.lock", "w")
    try:
        fcntl.flock(experiment_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Another lab experiment/evaluation is active; wait for it to finish.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--duration", type=int, default=12)
    parser.add_argument("--pattern", choices=("steady", "burst"), default="steady")
    parser.add_argument("--syn-rate", type=int, default=0)
    parser.add_argument("--impaired", action="store_true")
    parser.add_argument("--no-live", action="store_true")
    parser.add_argument("--rate-threshold", type=float, default=20)
    parser.add_argument("--unresolved-threshold", type=float, default=.8)
    parser.add_argument("--baseline-rate-threshold", type=float, default=20)
    args = parser.parse_args()
    instance = config()
    manifest = run_trial(args.output, duration=args.duration, pattern=args.pattern,
        syn_rate=args.syn_rate, impaired=args.impaired, live=not args.no_live,
        model={"rate": args.rate_threshold, "unresolved": args.unresolved_threshold,
               "baseline_rate": args.baseline_rate_threshold},
        seed=instance["workload_seed"], attack_start=3 if args.duration < 60 else 30,
        attack_duration=6 if args.duration < 60 else 60)
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()

