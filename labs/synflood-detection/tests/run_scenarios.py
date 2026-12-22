#!/usr/bin/env python3
"""Run bounded prototype scenarios on the existing lab and retain replay evidence.

This is a host-side integration experiment, not Labtainers automated grading.
It restarts the lab HTTP service between scenarios; run it without other lab work.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import fcntl
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time
import uuid

LAB = Path(__file__).resolve().parents[1]
NAMES = {role: f"synflood-detection.{role}.student"
         for role in ("attacker", "client", "monitor", "webserver")}
SCENARIOS = ("steady", "burst", "mixed")
DURATION, ATTACK_START, ATTACK_DURATION = 12, 3, 6
PORT = 8080


def run(*args, check=True, timeout=30):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=timeout)


def execute(role, *args, **kwargs):
    return run("docker", "exec", NAMES[role], *args, **kwargs)


def wait_http():
    for _ in range(30):
        result = execute("client", "curl", "--noproxy", "*", "-fsS",
                         "--max-time", "1", f"http://10.77.2.10:{PORT}/health", check=False)
        if result.returncode == 0:
            return
        time.sleep(.2)
    raise RuntimeError("HTTP service did not become reachable")


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def one_scenario(name, folder, seed):
    folder.mkdir()
    remote = "/home/ubuntu/.local/result/prototype/" + folder.parent.name + "/" + name
    for role in ("monitor", "client"):
        execute(role, "mkdir", "-p", remote)
    # Clear the HTTP listener's outstanding requests between independent cases.
    execute("webserver", "systemctl", "restart", "synflood-web")
    wait_http()
    route = json.loads(execute("monitor", "ip", "-j", "route", "get", "10.77.2.10").stdout)
    interface = route[0]["dev"]
    if interface == "lo":
        raise RuntimeError("Expected the monitor's server-facing Ethernet interface")
    remote_pcap = remote + "/traffic.pcap"
    capture_duration = DURATION + 7
    manifest = {
        "scenario": name, "seed": seed, "interface": interface,
        "server": "10.77.2.10", "port": PORT, "duration_seconds": DURATION,
        "attack_start_offset": ATTACK_START if name == "mixed" else None,
        "attack_duration": ATTACK_DURATION if name == "mixed" else 0,
        "configured_syn_rate": 200 if name == "mixed" else 0,
        "detector": {"horizon": 2, "rate_threshold": 20, "unresolved_threshold": .8},
        "capture_duration_seconds": capture_duration,
        "time_utc": datetime.now(timezone.utc).isoformat(),
    }
    manifest["source_sha256"] = {
        "runner": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "detector": execute("monitor", "sha256sum",
            "/home/ubuntu/.local/bin/syn_detector.py").stdout.split()[0],
        "benign_generator": execute("client", "sha256sum",
            "/home/ubuntu/.local/bin/benign_workload.py").stdout.split()[0],
        "syn_generator": execute("attacker", "sha256sum",
            "/home/ubuntu/.local/bin/generate_syn.py").stdout.split()[0],
    }
    settings = ("net.ipv4.tcp_syncookies", "net.ipv4.tcp_max_syn_backlog",
                "net.core.somaxconn")
    manifest["server_kernel_settings"] = dict(zip(settings,
        execute("webserver", "sysctl", "-n", *settings).stdout.splitlines()))
    dump(folder / "manifest.json", manifest)
    capture = benign = attack = None
    try:
        with ExitStack() as stack:
            capture_log = stack.enter_context((folder / "capture.log").open("w"))
            benign_out = stack.enter_context((folder / "benign-summary.json").open("w"))
            benign_err = stack.enter_context((folder / "benign-errors.log").open("w"))
            capture = subprocess.Popen([
                "docker", "exec", NAMES["monitor"], "timeout", "--signal=INT",
                "--kill-after=5", str(capture_duration), "tcpdump", "-n", "-U",
                "-s", "0", "-i", interface, "-w", remote_pcap,
                "tcp", "and", "host", "10.77.2.10", "and", "port", str(PORT)],
                stdout=subprocess.DEVNULL, stderr=capture_log)
            for _ in range(100):
                if "listening on" in (folder / "capture.log").read_text():
                    break
                if capture.poll() is not None:
                    raise RuntimeError("Capture exited before becoming ready")
                time.sleep(.05)
            else:
                raise RuntimeError("Capture did not become ready")
            manifest["workload_launched"] = time.time()
            benign = subprocess.Popen([
                "docker", "exec", NAMES["client"], "python3",
                "/home/ubuntu/.local/bin/benign_workload.py",
                "--pattern", "burst" if name == "burst" else "steady",
                "--burst-rate", "78",  # Current additive scheduler: 2+78 = original 80/s.
                "--duration", str(DURATION), "--output", remote + "/requests.jsonl"],
                stdout=benign_out, stderr=benign_err)
            if name == "mixed":
                time.sleep(ATTACK_START)
                attack_out = stack.enter_context((folder / "attack-summary.json").open("w"))
                attack_err = stack.enter_context((folder / "attack-errors.log").open("w"))
                attack = subprocess.Popen([
                    "docker", "exec", NAMES["attacker"], "timeout",
                    "--signal=TERM", "--kill-after=5", "25", "python3",
                    "/home/ubuntu/.local/bin/generate_syn.py", "--rate", "200",
                    "--duration", str(ATTACK_DURATION), "--seed", str(seed)],
                    stdout=attack_out, stderr=attack_err)
                samples = []
                for _ in range(3):
                    time.sleep(1)
                    sockets = execute("webserver", "ss", "-Hnt", "state", "syn-recv",
                                      "sport", "=", ":" + str(PORT)).stdout
                    samples.append({"time": time.time(), "syn_recv_count":
                                    len(sockets.splitlines()), "ss_output": sockets})
                dump(folder / "server-state-samples.json", samples)
            if benign.wait(timeout=DURATION + 10):
                raise RuntimeError("Benign generator failed; see benign-errors.log")
            if attack is not None and attack.wait(timeout=15):
                raise RuntimeError("SYN generator failed; see attack-errors.log")
            capture_code = capture.wait(timeout=capture_duration + 10)
            manifest["capture_ended"] = time.time()
            if capture_code not in (0, 124):
                raise RuntimeError("Capture did not terminate cleanly")
        log = (folder / "capture.log").read_text()
        dropped = re.search(r"(\d+) packets dropped by kernel", log)
        captured = re.search(r"(\d+) packets captured", log)
        quality = {"capture_complete": capture_code in (0, 124) and dropped is not None,
                   "kernel_drops": int(dropped[1]) if dropped else None,
                   "captured_packets": int(captured[1]) if captured else None}
        dump(folder / "capture-stats.json", quality)
        run("docker", "cp", NAMES["monitor"] + ":" + remote_pcap,
            str(folder / "traffic.pcap"))
        run("docker", "cp", NAMES["client"] + ":" + remote + "/requests.jsonl",
            str(folder / "requests.jsonl"))
        run("docker", "cp", str(folder / "capture-stats.json"),
            NAMES["monitor"] + ":" + remote + "/capture-stats.json")
        result = execute("monitor", "python3", "/home/ubuntu/.local/bin/syn_detector.py",
            remote_pcap, "--capture-stats", remote + "/capture-stats.json",
            "--end-time", str(manifest["capture_ended"]))
        detector = json.loads(result.stdout)
        dump(folder / "detector.json", detector)
        benign_summary = json.loads((folder / "benign-summary.json").read_text())
        rows = [r for r in detector["cohorts"] if r["mature"]]
        n, c, x = (sum(r[key] for r in rows) for key in ("N", "C", "X"))
        rate_alerts = sum(r["rate_alert"] is True for r in rows)
        aware_alerts = sum(r["handshake_alert"] is True for r in rows)
        summary = {"scenario": name, "attempts": n, "completed": c, "reset": x,
                   "unresolved": n - c - x,
                   "synack_attempts": sum(r["synack"] for r in rows),
                   "rate_alert_cohorts": rate_alerts,
                   "handshake_alert_cohorts": aware_alerts,
                   "benign_requests": benign_summary["requests"],
                   "benign_successful": benign_summary["successful"],
                   "benign_skipped": benign_summary["skipped_due_to_backpressure"],
                   "benign_median_success_ms": benign_summary["median_success_ms"],
                   "benign_p95_success_ms": benign_summary["p95_success_ms"],
                   "kernel_drops": quality["kernel_drops"]}
        checks = {"capture_valid": detector["status"] == "valid",
                  "benign_success_at_least_95_percent": benign_summary["success_fraction"] >= .95,
                  "no_benign_backpressure_skips": benign_summary["skipped_due_to_backpressure"] == 0,
                  "observed_attempts": n > 0}
        if name in ("steady", "burst"):
            checks["handshake_rule_no_alerts"] = aware_alerts == 0
            checks["at_least_95_percent_handshakes_complete"] = c / n >= .95 if n else False
            if name == "steady":
                checks["rate_rule_no_alerts"] = rate_alerts == 0
            else:
                checks["rate_rule_alerts_on_benign_burst"] = rate_alerts > 0
        else:
            attack_summary = json.loads((folder / "attack-summary.json").read_text())
            checks.update({
                "at_least_100_attempts": n >= 100,
                "synack_responses_observed": summary["synack_attempts"] > 0,
                "at_least_80_percent_unresolved": (n - c - x) / n >= .8 if n else False,
                "handshake_rule_alerts": aware_alerts > 0,
                "generator_capture_count_consistent": n >= .9 * attack_summary["sent"],
                "reset_suppression_removed": execute("attacker", "iptables", "-S",
                    "SYNFLOOD-EXPERIMENT-RST", check=False).returncode != 0,
            })
            summary["syn_sent"] = attack_summary["sent"]
            summary["peak_sampled_syn_recv"] = max(s["syn_recv_count"] for s in samples)
            summary["achieved_syn_rate"] = attack_summary["achieved_rate"]
            decisions = [r["handshake_decision_time"] for r in rows
                         if r["handshake_alert"] is True]
            summary["event_time_delay_seconds"] = (
                min(decisions) - attack_summary["started"] if decisions else None)
            summary["delay_interpretation"] = "Replay event-time availability, not measured live delay"
        summary["checks"] = checks
        summary["status"] = "passed" if all(checks.values()) else "failed"
        manifest["pcap_sha256"] = hashlib.sha256((folder / "traffic.pcap").read_bytes()).hexdigest()
        dump(folder / "manifest.json", manifest)
        dump(folder / "summary.json", summary)
        return summary
    finally:
        # Remote generator receives TERM and removes only its own temporary rule.
        if attack is not None and attack.poll() is None:
            execute("attacker", "pkill", "-TERM", "-f",
                    "^python3 /home/ubuntu/.local/bin/generate_syn.py", check=False)
            try:
                attack.wait(timeout=10)
            except subprocess.TimeoutExpired:
                attack.terminate()
        if benign is not None and benign.poll() is None:
            execute("client", "pkill", "-TERM", "-f",
                    "^python3 /home/ubuntu/.local/bin/benign_workload.py", check=False)
            benign.terminate()
        if capture is not None and capture.poll() is None:
            execute("monitor", "pkill", "-INT", "-x", "tcpdump", check=False)
            capture.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=("all", *SCENARIOS), default="all")
    parser.add_argument("--seed", type=int, default=519)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    global PORT
    PORT = int(json.loads(execute("monitor", "cat", "/etc/synflood-lab.json").stdout)["port"])
    default = Path.home() / "labtainer_xfer/synflood-detection/traffic-prototype"
    output = (args.output or default / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                                        + "-" + uuid.uuid4().hex[:6])).resolve()
    output.mkdir(parents=True, exist_ok=False)
    selected = SCENARIOS if args.scenario == "all" else (args.scenario,)
    with open("/tmp/synflood-full-evaluation.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rows = []
        for index, name in enumerate(selected):
            print(f"Running {name}; evidence: {output / name}", flush=True)
            try:
                summary = one_scenario(name, output / name, args.seed + index)
            except Exception as error:
                dump(output / "failure.json", {"scenario": name, "error": str(error)})
                raise
            rows.append(summary)
            print(json.dumps(summary), flush=True)
        report = {"status": "passed" if all(r["status"] == "passed" for r in rows) else "failed",
                  "scope": "prototype feasibility checks; not final evaluation or grading",
                  "evidence_directory": str(output), "scenarios": rows}
        dump(output / "summary.json", report)
    print("Evidence saved to " + str(output), flush=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

