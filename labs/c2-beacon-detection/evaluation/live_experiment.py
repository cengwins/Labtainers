#!/usr/bin/env python3
"""Live end-to-end experiment for c2-beacon-detection (run on the HOST while
the lab is running). For each beacon mode it:

  1. resets the gateway, starts benign traffic and the beacon;
  2. after --observe seconds extracts flows from the tap and runs detect.py
     (allowlist on) -> alert correctness and detection delay;
  3. probes the C2 endpoint and the legitimate services (--probes requests
     each) before and after applying defend.sh for the alerted flow
     -> share of C2 attempts blocked, legitimate success rate, and the
     latency overhead of the rule;
  4. records the largest gap in the beacon's own connection series, so runs
     disturbed by host stalls (VM pauses) are visible;
  5. writes one CSV row per run.
"""
import argparse
import csv
import datetime as dt
import json
import os
import subprocess
import time

LAB = "c2-beacon-detection"


def cname(c):
    return f"{LAB}.{c}.student"


def dexec(container, cmd, user="ubuntu", check=True, detach=False):
    args = ["docker", "exec", "-u", user, "-w", "/home/ubuntu"]
    if detach:
        args.append("-d")
    args += [cname(container), "bash", "-c", cmd]
    r = subprocess.run(args, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{container}: {cmd}\n{r.stdout}\n{r.stderr}")
    return r.stdout


PROBE = r"""
import sys, time, urllib.request
url, n = sys.argv[1], int(sys.argv[2])
ok, lat = 0, []
for _ in range(n):
    t = time.time()
    try:
        urllib.request.urlopen(url, timeout=2)
        ok += 1
        lat.append(time.time() - t)
    except Exception:
        pass
print(ok, n, (sum(lat) / len(lat) * 1000) if lat else -1)
"""


def probe(container, url, n):
    ok, total, ms = dexec(container, f"python3 -c '{PROBE}' {url} {n}").split()
    return int(ok), int(total), float(ms)


def max_gap_ratio(csv_text, src, port):
    ts = [dt.datetime.strptime(l.split(",")[0], "%Y-%m-%d %H:%M:%S.%f").timestamp()
          for l in csv_text.splitlines()[1:] if f",{src}," in l and l.endswith(f",{port}")]
    gaps = sorted(b - a for a, b in zip(ts, ts[1:]))
    return round(gaps[-1] / gaps[len(gaps) // 2], 2) if len(gaps) >= 2 else ""


def run_mode(mode, jitter, args):
    print(f"== mode {mode} (jitter {jitter})", flush=True)
    dexec("gateway", "/home/ubuntu/reset_defense.sh >/dev/null", user="root")
    for c, p in (("infected", "beacon.py"), ("benign", "benign.py")):
        dexec(c, f"pkill -f {p} || true", check=False)
    dexec("infected", "rm -f beacon.log; :")
    dexec("benign", "rm -f benign.log; :")
    time.sleep(5)   # separate this mode from the previous mode's probes
    start = time.time()
    dexec("benign", "nohup python3 benign.py > /dev/null 2>&1 &", detach=True)
    dexec("infected", f"nohup python3 beacon.py --jitter {jitter} > /dev/null 2>&1 &", detach=True)
    time.sleep(args.observe)

    minutes = int((time.time() - start) / 60 * 100) / 100   # only this mode's traffic
    dexec("monitor", f"python3 extract_flows.py --last {minutes} --out live_{mode}.csv")
    out = dexec("monitor", f"python3 detect.py --input live_{mode}.csv --allowlist approved_services.txt "
                           f"--cv-threshold {args.cv} --out live_{mode}.json")
    print(out, flush=True)
    report = json.loads(dexec("monitor", f"cat live_{mode}.json"))
    alerts = [e for e in report if e["decision"] == "suspicious"]
    infected_ip = dexec("infected", "hostname -I").split()[0]
    correct = [e for e in alerts if e["src_ip"] == infected_ip]
    false_alerts = len(alerts) - len(correct)
    row = {"mode": mode.rstrip("0123456789."), "jitter": jitter, "observe_s": args.observe,
           "alerts": len(alerts), "correct_alert": int(bool(correct)), "false_alerts": false_alerts,
           "detection_delay_s": correct[0].get("detection_delay_s", "") if correct else "",
           "c2_cv": correct[0]["coefficient_of_variation"] if correct else ""}

    flows_csv = dexec("monitor", f"cat live_{mode}.csv")
    c2_port = dexec("infected", "grep -oP 'DEFAULT_PORT = \\K[0-9]+' beacon.py").strip()
    server = dexec("infected", "grep -oP 'DEFAULT_TARGET = \"\\K[0-9.]+' beacon.py").strip()
    update_port = dexec("benign", "grep -oP 'CHECK_PORT_DEFAULT = \\K[0-9]+' benign.py").strip()
    row["beacon_max_gap_ratio"] = max_gap_ratio(flows_csv, infected_ip, c2_port)

    if correct:
        e = correct[0]
        urls = {"c2": ("infected", f"http://{server}:{c2_port}/poll"),
                "web": ("benign", f"http://{server}:80/index.html"),
                "update": ("benign", f"http://{server}:{update_port}/update")}
        before = {k: probe(c, u, args.probes) for k, (c, u) in urls.items()}
        dexec("gateway", f"/home/ubuntu/defend.sh {e['src_ip']} {e['dst_ip']} {e['dst_port']} >/dev/null",
              user="root")
        after = {k: probe(c, u, args.probes) for k, (c, u) in urls.items()}
        legit_ok = after["web"][0] + after["update"][0]
        legit_n = after["web"][1] + after["update"][1]
        row.update(
            c2_reachable_before=f"{before['c2'][0]}/{before['c2'][1]}",
            c2_blocked_after=f"{after['c2'][1] - after['c2'][0]}/{after['c2'][1]}",
            mitigation_effectiveness=round((after["c2"][1] - after["c2"][0]) / after["c2"][1], 3),
            legit_success_before=round((before["web"][0] + before["update"][0]) / legit_n, 3),
            legit_success_after=round(legit_ok / legit_n, 3),
            legit_latency_ms_before=round((before["web"][2] + before["update"][2]) / 2, 2),
            legit_latency_ms_after=round((after["web"][2] + after["update"][2]) / 2, 2))
    for c, p in (("infected", "beacon.py"), ("benign", "benign.py")):
        dexec(c, f"pkill -f {p} || true", check=False)
    dexec("gateway", "/home/ubuntu/reset_defense.sh >/dev/null", user="root")
    print(row, flush=True)
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--observe", type=int, default=300)
    ap.add_argument("--probes", type=int, default=30)
    ap.add_argument("--runs", type=int, default=1, help="repetitions per beacon mode")
    ap.add_argument("--jitters", type=float, nargs="*", default=None,
                    help="only these beacon jitters (default: 0.0 0.3 0.5)")
    ap.add_argument("--cv", type=float, default=0.35)
    ap.add_argument("--out", default="live_results.csv")
    args = ap.parse_args()
    fields = ["run", "mode", "jitter", "observe_s", "alerts", "correct_alert", "false_alerts",
              "detection_delay_s", "c2_cv", "beacon_max_gap_ratio", "c2_reachable_before",
              "c2_blocked_after", "mitigation_effectiveness", "legit_success_before",
              "legit_success_after", "legit_latency_ms_before", "legit_latency_ms_after"]
    modes = [m for m in (("fixed", 0.0), ("jittered", 0.3), ("jittered", 0.5))
             if not args.jitters or m[1] in args.jitters]
    new_file = not os.path.exists(args.out) or os.path.getsize(args.out) == 0
    with open(args.out, "a", newline="") as f:   # one row per run, written immediately
        w = csv.DictWriter(f, fieldnames=fields, restval="")
        if new_file:
            w.writeheader()
        for i in range(args.runs):
            for mode, jitter in modes:
                row = run_mode(f"{mode}{jitter}", jitter, args)
                row["run"] = i + 1
                w.writerow(row)
                f.flush()
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
