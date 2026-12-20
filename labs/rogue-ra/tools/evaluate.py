#!/usr/bin/env python3
"""
Evaluate the rogue-ra lab on a running instance.

The harness drives the lab from the host with `docker exec`, repeats each
scenario, parses the artifacts the containers already produce, and writes a
per-run CSV plus an aggregate JSON/Markdown summary.

Scenarios
---------
baseline : benign traffic + detector, no attack (false-positive check)
spoof    : benign traffic + detector + spoof-legit attack (default)
own      : benign traffic + detector + rogue router with its own link-local
redirect : benign traffic + detector + rogue router + fake prefix/DNS
defense  : spoof attack, then harden_host.sh while the attack continues

Usage
-----
    cd ~/Desktop/Labtainers/scripts/labtainer-student
    export LABTAINER_DIR=$HOME/Desktop/Labtainers
    ./bin/labtainer -q -r rogue-ra
    # in another shell:
    python3 ~/Desktop/Labtainers/labs/rogue-ra/tools/evaluate.py --reps 3

The lab must already be running.  The harness resets the victim's RA,
route and ip6tables state between runs, so do not use the lab interactively
while it runs.
"""

import argparse
import csv
import datetime as dt
import json
import os
import re
import statistics
import subprocess
import sys
import time

LAB = "rogue-ra"
CONTAINERS = ["router", "victim", "attacker", "monitor", "server"]
FULL = {name: "%s.%s.student" % (LAB, name) for name in CONTAINERS}
RESULT_DIR = "/home/ubuntu/.local/result"
ARTIFACTS = [
    "benign.log", "alerts.jsonl", "attack.log", "detector.log",
    "defense_status.txt", "defense.log", "defense_probe.txt",
    "defense_rules.txt", "dns_queries.log",
]


def sh(cmd, check=True, timeout=None, retries=2):
    """Run a host command, retrying transient timeouts.

    A loaded host (for example during a system package update) can make an
    otherwise fast `docker exec` take many seconds.  Retrying avoids losing a
    whole scenario to one slow call.  `subprocess.run` already kills the child
    when it times out, so a retry cannot leave two foreground commands.
    """
    last_error = None
    for attempt in range(retries + 1):
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True,
                                  timeout=timeout)
            break
        except subprocess.TimeoutExpired as exc:
            last_error = exc
            if attempt < retries:
                print("    warning: command timed out, retrying: %s"
                      % " ".join(cmd[:4]), flush=True)
                time.sleep(1)
                continue
            raise
    else:  # pragma: no cover - the loop always breaks or raises
        raise last_error
    if check and proc.returncode != 0:
        raise RuntimeError("command failed: %s\n%s\n%s"
                           % (" ".join(cmd), proc.stdout, proc.stderr))
    return proc


def dexec(container, command, user="root", check=True, timeout=30):
    """Run a shell command in a lab container."""
    cmd = ["docker", "exec", "-u", user, "-e", "TERM=dumb"]
    if user != "root":
        cmd += ["-e", "HOME=/home/ubuntu"]
    cmd += [FULL[container], "bash", "-c", command]
    return sh(cmd, check=check, timeout=timeout)


def dexec_bg(container, command, user="root", start_check=None):
    """Start a detached shell command in a lab container."""
    cmd = ["docker", "exec", "-d", "-u", user, "-e", "TERM=dumb"]
    if user != "root":
        cmd += ["-e", "HOME=/home/ubuntu"]
    cmd += [FULL[container], "bash", "-c", command]
    # Do not retry a detached exec: if the first call did start, a retry would
    # start a second copy of the tool.
    try:
        sh(cmd, timeout=45, retries=0)
    except subprocess.TimeoutExpired as exc:
        if start_check is None or not start_check():
            raise RuntimeError(
                "timed out starting a background process in %s; "
                "could not confirm it started. Check the container and "
                "Docker before retrying." % FULL[container]) from exc
        print("    warning: docker exec response timed out, but the background "
              "process was confirmed started in %s" % FULL[container],
              flush=True)


def artifact_contains(container, name, marker, timeout=20):
    """Confirm a detached tool started by checking its first output artifact."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        try:
            proc = dexec(container,
                         "cat %s/%s 2>/dev/null || true" % (RESULT_DIR, name),
                         check=False, timeout=min(5, remaining))
        except subprocess.TimeoutExpired:
            continue
        if marker in proc.stdout:
            return True
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))
    return False


def read_artifact(container, name):
    try:
        proc = dexec(container, "cat %s/%s 2>/dev/null || true" % (RESULT_DIR, name),
                     check=False, timeout=45)
    except subprocess.TimeoutExpired:
        return ""
    return proc.stdout


def truncate_artifacts():
    # The harness runs as root, but the student scripts run as ubuntu.  Create
    # and truncate the artifacts as root, then hand the directory back to
    # ubuntu so the benign/defense scripts can append to their own logs.
    command = (
        "mkdir -p %s; " % RESULT_DIR
        + "; ".join(": > %s/%s 2>/dev/null || true" % (RESULT_DIR, name)
                    for name in ARTIFACTS)
        + "; chown -R ubuntu:ubuntu %s 2>/dev/null || true" % RESULT_DIR
    )
    for container in CONTAINERS:
        try:
            dexec(container, command, check=False, timeout=30)
        except subprocess.TimeoutExpired:
            print("    warning: artifact reset timed out in %s" % container,
                  flush=True)


def stop_tools():
    # Bracket the first character so pkill -f does not match the shell that is
    # running this very command (which would kill the docker exec).
    patterns = {
        "victim": "[b]enign_traffic.sh",
        "monitor": "[r]a_detector.py",
        "attacker": "[r]ogue_ra.py",
    }
    for container, pattern in patterns.items():
        try:
            dexec(container, "sudo -n pkill -f %s 2>/dev/null || true" % pattern,
                  user="ubuntu", check=False, timeout=30)
        except subprocess.TimeoutExpired:
            print("    warning: pkill timed out in %s" % container, flush=True)


def reset_lab(timeout=45):
    """Return the victim to a clean SLAAC state without restarting containers."""
    print("  resetting victim state ...", flush=True)
    command = (
        ". /home/ubuntu/lab_env.sh; "
        "IFACE=$(ip -4 -o addr show | awk '/172\\.25\\.10\\.10\\// {print $2}' "
        "| head -n1 | cut -d@ -f1); "
        "sudo -n ip6tables -F INPUT 2>/dev/null || true; "
        "sudo -n ip6tables-nft -F INPUT 2>/dev/null || true; "
        "sudo -n sysctl -w net.ipv6.conf.${IFACE}.accept_ra=1 >/dev/null; "
        "sudo -n sysctl -w net.ipv6.conf.${IFACE}.accept_ra_defrtr=1 >/dev/null; "
        "sudo -n sysctl -w net.ipv6.conf.${IFACE}.accept_ra_pinfo=1 >/dev/null; "
        "sudo -n ip -6 addr flush dev ${IFACE} scope global 2>/dev/null; "
        "sudo -n ip -6 route flush dev ${IFACE} 2>/dev/null; "
        "sudo -n ip -6 neigh del \"$ROUTER_LL\" dev ${IFACE} 2>/dev/null || true; "
        "sudo -n ip -6 addr add ${VICTIM6}/64 dev ${IFACE} 2>/dev/null"
    )
    dexec("victim", command, user="ubuntu", check=False, timeout=90)
    deadline = time.monotonic() + timeout
    last_probe = None
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        try:
            proc = dexec("victim",
                         ". /home/ubuntu/lab_env.sh && "
                         "ping -6 -c 1 -W 1 \"$SERVER6\" >/dev/null 2>&1 && "
                         "wget -q -T 2 -O - \"http://[$SERVER6]:$HTTP_PORT/token.txt\" >/dev/null 2>&1",
                         user="ubuntu", check=False, timeout=min(8, remaining))
        except subprocess.TimeoutExpired:
            last_probe = "readiness check timed out"
            continue
        if proc.returncode == 0:
            return
        last_probe = "readiness check exited with status %d: %s" % (
            proc.returncode, proc.stderr.strip())
        time.sleep(min(2, max(0, deadline - time.monotonic())))
    diagnostics = dexec(
        "victim",
        ". /home/ubuntu/lab_env.sh; "
        "IFACE=$(ip -4 -o addr show | awk '/172\\.25\\.10\\.10\\// {print $2}' "
        "| head -n1 | cut -d@ -f1); "
        "echo '--- IPv6 addresses ---'; ip -6 addr show dev \"$IFACE\" 2>&1; "
        "echo '--- IPv6 routes ---'; ip -6 route 2>&1; "
        "echo '--- IPv6 neighbors ---'; ip -6 neigh show dev \"$IFACE\" 2>&1; "
        "echo '--- RA settings ---'; "
        "sysctl \"net.ipv6.conf.${IFACE}.accept_ra\" "
        "\"net.ipv6.conf.${IFACE}.accept_ra_defrtr\" 2>&1; "
        "echo '--- server ping ---'; ping -6 -c 1 -W 1 \"$SERVER6\" 2>&1; "
        "echo '--- server HTTP ---'; "
        "wget -S -T 2 -O /dev/null \"http://[$SERVER6]:$HTTP_PORT/token.txt\" 2>&1",
        user="ubuntu", check=False, timeout=30)
    raise RuntimeError(
        "victim did not recover IPv6 connectivity after reset (%s); "
        "last state:\n%s%s"
        % (last_probe or "readiness check did not run",
           diagnostics.stdout, diagnostics.stderr))


def lab_value(container, expression):
    return dexec(container, ". /home/ubuntu/lab_env.sh && printf '%%s' \"$%s\""
                 % expression, user="ubuntu", check=True, timeout=30).stdout.strip()


def start_benign():
    dexec("victim", "/home/ubuntu/start_benign.sh", user="ubuntu",
          check=False, timeout=30)


def start_detector():
    dexec_bg("monitor",
             "sudo -n python3 /home/ubuntu/ra_detector.py "
             "> %s/detector.log 2>&1" % RESULT_DIR, user="ubuntu",
             start_check=lambda: artifact_contains(
                 "monitor", "detector.log", "listening for Router Advertisements"))


def start_attack(mode):
    dexec_bg("attacker",
             "sudo -n python3 /home/ubuntu/rogue_ra.py --mode %s "
             "--count 120 --interval 0.4 > %s/attack_stdout.log 2>&1"
             % (mode, RESULT_DIR), user="ubuntu",
             start_check=lambda: artifact_contains(
                 "attacker", "attack.log", "mode=%s" % mode))


def wait_for_text(container, name, text, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if text in read_artifact(container, name):
            return True
        time.sleep(0.5)
    return False


def parse_alerts(text):
    alerts = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if record.get("level") == "ALERT":
            alerts.append(record)
    return alerts


TS_RE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+\-]\d\d:\d\d)")


def parse_benign(text):
    rows = []
    for line in text.splitlines():
        match = TS_RE.match(line)
        if not match:
            continue
        try:
            stamp = dt.datetime.fromisoformat(match.group(1)).timestamp()
        except ValueError:
            continue
        rows.append((stamp, line))
    return rows


def latency(rows, proto, start=None, end=None):
    values = []
    for stamp, line in rows:
        if start is not None and stamp < start:
            continue
        if end is not None and stamp > end:
            continue
        if (" %s OK " % proto) in line:
            match = re.search(r"latency_ms=(\d+)", line)
            if match:
                values.append(int(match.group(1)))
    return statistics.mean(values) if values else None


def count_results(rows, start, end):
    ok = fail = 0
    for stamp, line in rows:
        if start <= stamp <= end:
            if line.rstrip().endswith("RESULT OK"):
                ok += 1
            elif line.rstrip().endswith("RESULT FAIL"):
                fail += 1
    return ok, fail


def monitor_cpu():
    proc = sh(["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}",
               FULL["monitor"]], check=False, timeout=20)
    match = re.search(r"([0-9.]+)%", proc.stdout)
    return float(match.group(1)) if match else None


def run_scenario(scenario, rep, baseline_seconds, attack_seconds, post_seconds):
    print("  run %s #%d ..." % (scenario, rep), flush=True)
    stop_tools()
    reset_lab()
    truncate_artifacts()

    server6 = lab_value("victim", "SERVER6")
    start_benign()
    time.sleep(2)
    start_detector()
    learned = wait_for_text("monitor", "detector.log", "learned legitimate router", timeout=40)
    if not learned:
        raise RuntimeError("detector did not learn the legitimate router")

    baseline_start = time.time()
    time.sleep(baseline_seconds)
    baseline_end = time.time()
    cpu = monitor_cpu()

    attack_start = None
    attack_end = None
    defense_start = None
    if scenario in ("spoof", "own", "redirect", "defense"):
        mode = {"spoof": "spoof-legit", "defense": "spoof-legit"}.get(scenario, scenario)
        attack_start = time.time()
        start_attack(mode)
        if scenario == "defense":
            # give the attack time to take effect and the detector time to alert
            time.sleep(6)
            defense_start = time.time()
            dexec("victim", "/home/ubuntu/harden_host.sh", user="ubuntu",
                  check=False, timeout=40)
            wait_for_text("victim", "defense_status.txt", "RECOVERY_OK", timeout=20)
            time.sleep(post_seconds)
        else:
            time.sleep(attack_seconds)
        attack_end = time.time()
        stop_tools()          # stop attack and benign traffic together
    else:
        time.sleep(post_seconds)
        stop_tools()

    time.sleep(1)
    alerts = parse_alerts(read_artifact("monitor", "alerts.jsonl"))
    benign = parse_benign(read_artifact("victim", "benign.log"))
    defense_status = read_artifact("victim", "defense_status.txt")
    attack_log = read_artifact("attacker", "attack.log")

    attack_sent = attack_log.count("sent RA")
    if attack_start is None:
        baseline_alerts = len(alerts)
        attack_alerts = []
        tn = 1 if baseline_alerts == 0 else 0
        fp = 0 if baseline_alerts == 0 else 1
        tp = fn = 0
    else:
        baseline_alerts_list = [a for a in alerts if a.get("epoch", 0) < attack_start]
        attack_alerts = [a for a in alerts if a.get("epoch", 0) >= attack_start]
        baseline_alerts = len(baseline_alerts_list)
        tp = 1 if attack_alerts else 0
        fn = 0 if attack_alerts else 1
        fp = 1 if baseline_alerts else 0
        tn = 0 if baseline_alerts else 1

    detection_delay = None
    if attack_alerts and attack_start is not None:
        detection_delay = min(a.get("epoch", attack_start) for a in attack_alerts) - attack_start

    b_ok, b_fail = count_results(benign, baseline_start, baseline_end)
    if attack_start is None:
        a_ok = a_fail = 0
    else:
        a_ok, a_fail = count_results(benign, attack_start, attack_end)

    recovery_time = None
    recovered = 0
    if defense_start is not None and "RECOVERY_OK" in defense_status:
        for stamp, line in benign:
            if stamp >= defense_start and line.rstrip().endswith("RESULT OK"):
                recovery_time = stamp - defense_start
                recovered = 1
                break

    row = {
        "scenario": scenario,
        "rep": rep,
        "baseline_seconds": round(baseline_end - baseline_start, 2),
        "attack_sent": attack_sent,
        "baseline_alerts": baseline_alerts,
        "attack_alerts": len(attack_alerts),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "detection_delay_s": None if detection_delay is None else round(detection_delay, 3),
        "benign_ok_baseline": b_ok,
        "benign_fail_baseline": b_fail,
        "benign_ok_attack": a_ok,
        "benign_fail_attack": a_fail,
        "defense_ok": 1 if "DEFENSE_OK" in defense_status else 0,
        "recovery_ok": 1 if "RECOVERY_OK" in defense_status else 0,
        "recovered": recovered,
        "recovery_time_s": None if recovery_time is None else round(recovery_time, 3),
        "monitor_cpu_pct": cpu,
        "http_latency_baseline_ms": latency(benign, "HTTP", baseline_start, baseline_end),
        "dns_latency_baseline_ms": latency(benign, "DNS", baseline_start, baseline_end),
        "icmp_latency_baseline_ms": latency(benign, "ICMP", baseline_start, baseline_end),
        "http_latency_attack_ms": None if attack_start is None else
        latency(benign, "HTTP", attack_start, attack_end),
        "dns_latency_attack_ms": None if attack_start is None else
        latency(benign, "DNS", attack_start, attack_end),
        "icmp_latency_attack_ms": None if attack_start is None else
        latency(benign, "ICMP", attack_start, attack_end),
        "server6": server6,
    }
    print("    alerts baseline=%d attack=%d delay=%s benign_ok=%d fail=%d"
          % (baseline_alerts, len(attack_alerts), row["detection_delay_s"], a_ok, a_fail),
          flush=True)
    return row


def aggregate(rows):
    attack_rows = [r for r in rows if r["tp"] or r["fn"]]
    tp = sum(r["tp"] for r in rows)
    fn = sum(r["fn"] for r in rows)
    fp = sum(r["fp"] for r in rows)
    tn = sum(r["tn"] for r in rows)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None and (precision + recall) else None)
    delays = [r["detection_delay_s"] for r in attack_rows if r["detection_delay_s"] is not None]
    recoveries = [r["recovery_time_s"] for r in rows if r["recovery_time_s"] is not None]
    cpu = [r["monitor_cpu_pct"] for r in rows if r["monitor_cpu_pct"] is not None]

    def benign_rate(field):
        total = sum(r[field] for r in rows)
        return total

    baseline_ok = benign_rate("benign_ok_baseline")
    baseline_fail = benign_rate("benign_fail_baseline")
    attack_ok = benign_rate("benign_ok_attack")
    attack_fail = benign_rate("benign_fail_attack")
    return {
        "runs": len(rows),
        "phases": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "detection_delay_s": {
            "count": len(delays),
            "mean": statistics.mean(delays) if delays else None,
            "median": statistics.median(delays) if delays else None,
            "min": min(delays) if delays else None,
            "max": max(delays) if delays else None,
        },
        "benign_baseline": {
            "ok": baseline_ok, "fail": baseline_fail,
            "success_rate": baseline_ok / (baseline_ok + baseline_fail)
            if (baseline_ok + baseline_fail) else None,
        },
        "benign_attack": {
            "ok": attack_ok, "fail": attack_fail,
            "success_rate": attack_ok / (attack_ok + attack_fail)
            if (attack_ok + attack_fail) else None,
        },
        "recovery_time_s": {
            "count": len(recoveries),
            "mean": statistics.mean(recoveries) if recoveries else None,
            "median": statistics.median(recoveries) if recoveries else None,
        },
        "monitor_cpu_pct_mean": statistics.mean(cpu) if cpu else None,
    }


def generate_chart(rows, summary, outdir):
    """Write a PNG comparing detection delay and benign traffic by scenario."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError as exc:
        raise RuntimeError(
            "Pillow is required to generate evaluation/results_chart.png "
            "(install python3-pil)") from exc

    width, height = 1700, 760
    image = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(image)
    navy = (27, 44, 78)
    blue = (49, 88, 153)
    light_blue = (75, 125, 184)
    green = (31, 126, 67)
    gray = (124, 137, 158)
    border = (190, 204, 226)

    font_paths = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    ]
    bold_paths = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
    ]

    def load_font(paths, size):
        for path in paths:
            if os.path.isfile(path):
                return ImageFont.truetype(path, size)
        return ImageFont.load_default()

    title_font = load_font(bold_paths, 29)
    value_font = load_font(bold_paths, 24)
    label_font = load_font(font_paths, 22)
    note_font = load_font(font_paths, 19)
    small_font = load_font(font_paths, 16)

    scenarios = [
        ("spoof", "Spoofed"),
        ("own", "Rogue"),
        ("redirect", "Redirect"),
        ("defense", "Defense"),
    ]
    panels = [(40, 40, 820, 700), (880, 40, 1660, 700)]
    for box in panels:
        draw.rounded_rectangle(box, radius=18, outline=border, width=2)

    draw.text((64, 54), "Detection delay (seconds)", fill=navy, font=title_font)
    draw.text((904, 54), "Successful benign cycles during attack (%)",
              fill=navy, font=title_font)

    delays = {}
    success = {}
    for key, _ in scenarios:
        selected = [row for row in rows if row["scenario"] == key]
        values = [row["detection_delay_s"] for row in selected
                  if row["detection_delay_s"] is not None]
        delays[key] = statistics.mean(values) if values else None
        ok = sum(row["benign_ok_attack"] for row in selected)
        fail = sum(row["benign_fail_attack"] for row in selected)
        success[key] = 100 * ok / (ok + fail) if ok + fail else None

    def draw_bars(panel, data, color, max_value, suffix, formatter):
        left, top, right, bottom = panel
        chart_left, chart_right = left + 70, right - 60
        chart_top, chart_bottom = top + 150, bottom - 100
        baseline_y = chart_bottom
        draw.line((chart_left, baseline_y, chart_right, baseline_y),
                  fill=gray, width=3)
        group_width = (chart_right - chart_left) / len(scenarios)
        bar_width = min(82, group_width * 0.48)
        for index, (key, label) in enumerate(scenarios):
            center = chart_left + group_width * (index + 0.5)
            value = data[key]
            if value is not None:
                bar_height = (chart_bottom - chart_top) * min(value, max_value) / max_value
                bar_top = baseline_y - bar_height
                draw.rectangle((center - bar_width / 2, bar_top,
                                center + bar_width / 2, baseline_y),
                               fill=color)
                value_text = formatter(value) + suffix
            else:
                value_text = "n/a"
                bar_top = baseline_y
            bounds = draw.textbbox((0, 0), value_text, font=value_font)
            draw.text((center - (bounds[2] - bounds[0]) / 2,
                       max(chart_top - 35, bar_top - 42)),
                      value_text, fill=navy, font=value_font)
            label_bounds = draw.textbbox((0, 0), label, font=label_font)
            draw.text((center - (label_bounds[2] - label_bounds[0]) / 2,
                       baseline_y + 12), label, fill=navy, font=label_font)

    delay_max = max([value for value in delays.values() if value is not None] or [0.5])
    delay_max = max(0.5, delay_max * 1.2)
    draw_bars(panels[0], delays, blue, delay_max, "",
              lambda value: "%.2f" % value)
    draw_bars(panels[1], success, light_blue, 100, "%",
              lambda value: "%.0f" % value)

    # Show the measured no-attack success rate as a reference on the traffic plot.
    baseline_rate = summary["benign_baseline"]["success_rate"]
    if baseline_rate is not None:
        left, top, right, bottom = panels[1]
        chart_left, chart_right = left + 70, right - 60
        chart_top, chart_bottom = top + 150, bottom - 100
        y = chart_bottom - (chart_bottom - chart_top) * baseline_rate
        for x in range(chart_left, chart_right, 22):
            draw.line((x, y, min(x + 12, chart_right), y), fill=green, width=3)
        draw.text((chart_left + 12, y - 28),
                  "baseline %.0f%%" % (baseline_rate * 100),
                  fill=green, font=note_font)

    draw.text((120, 650), "mean of available runs per scenario",
              fill=gray, font=note_font)
    draw.text((970, 650), "all checks OK per cycle; dashed line = no-attack baseline",
              fill=gray, font=note_font)
    chart_path = os.path.join(outdir, "results_chart.png")
    image.save(chart_path, format="PNG")
    return chart_path


def write_summary(rows, summary, outdir):
    os.makedirs(outdir, exist_ok=True)
    csv_path = os.path.join(outdir, "results.csv")
    fields = list(rows[0].keys()) if rows else []
    with open(csv_path, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    json_path = os.path.join(outdir, "results.json")
    with open(json_path, "w") as fh:
        json.dump({"summary": summary, "runs": rows}, fh, indent=2)

    md_path = os.path.join(outdir, "summary.md")
    lines = [
        "# rogue-ra evaluation summary",
        "",
        "Generated: %s" % dt.datetime.now().isoformat(timespec="seconds"),
        "",
        "## Detection quality",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        "| Runs | %d |" % summary["runs"],
        "| TP / FP / TN / FN | %d / %d / %d / %d |"
        % (summary["phases"]["tp"], summary["phases"]["fp"],
           summary["phases"]["tn"], summary["phases"]["fn"]),
        "| Precision | %s |" % fmt(summary["precision"]),
        "| Recall | %s |" % fmt(summary["recall"]),
        "| F1 | %s |" % fmt(summary["f1"]),
        "",
        "## Timing and traffic",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        "| Detection delay (mean / median, s) | %s / %s |"
        % (fmt(summary["detection_delay_s"]["mean"]), fmt(summary["detection_delay_s"]["median"])),
        "| Benign success, baseline | %s |"
        % fmt(summary["benign_baseline"]["success_rate"]),
        "| Benign success, during attack | %s |"
        % fmt(summary["benign_attack"]["success_rate"]),
        "| Benign failures during attack | %d |" % summary["benign_attack"]["fail"],
        "| Recovery time (mean / median, s) | %s / %s |"
        % (fmt(summary["recovery_time_s"]["mean"]), fmt(summary["recovery_time_s"]["median"])),
        "| Monitor CPU, mean | %s |"
        % (fmt(summary["monitor_cpu_pct_mean"]) + " %" if summary["monitor_cpu_pct_mean"] is not None else "n/a"),
        "",
        "Per-run data: `results.csv`; machine-readable summary: `results.json`.",
        "",
    ]
    with open(md_path, "w") as fh:
        fh.write("\n".join(lines))
    chart_path = generate_chart(rows, summary, outdir)
    return csv_path, json_path, md_path, chart_path


def fmt(value):
    if value is None:
        return "n/a"
    return "%.3f" % value


def main():
    parser = argparse.ArgumentParser(description="Evaluate the rogue-ra lab")
    parser.add_argument("--reps", type=int, default=3,
                        help="repetitions per scenario (default 3)")
    parser.add_argument("--scenarios", default="baseline,spoof,own,defense",
                        help="comma-separated scenarios (default baseline,spoof,own,defense)")
    parser.add_argument("--baseline", type=float, default=8,
                        help="baseline seconds before an attack (default 8)")
    parser.add_argument("--attack", type=float, default=10,
                        help="attack seconds (default 10)")
    parser.add_argument("--post", type=float, default=4,
                        help="extra seconds after the action (default 4)")
    parser.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "evaluation"),
                        help="output directory (default labs/rogue-ra/evaluation)")
    args = parser.parse_args()

    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    valid = {"baseline", "spoof", "own", "redirect", "defense"}
    unknown = set(scenarios) - valid
    if unknown:
        raise SystemExit("unknown scenario(s): %s" % ", ".join(sorted(unknown)))

    print("rogue-ra evaluation: %d rep(s) of %s" % (args.reps, ", ".join(scenarios)))
    rows = []
    outdir = os.path.abspath(args.out)
    for rep in range(1, args.reps + 1):
        for scenario in scenarios:
            rows.append(run_scenario(scenario, rep, args.baseline, args.attack, args.post))
            paths = write_summary(rows, aggregate(rows), outdir)
            print("    saved progress outputs to %s (including chart)" % outdir,
                  flush=True)

    stop_tools()
    summary = aggregate(rows)
    paths = write_summary(rows, summary, outdir)
    print("\nSummary:")
    print(json.dumps(summary, indent=2))
    print("\nwrote:\n  " + "\n  ".join(paths))


if __name__ == "__main__":
    main()
