#!/usr/bin/env python3
"""Evaluate the lab detector on the live dns-tunnel lab (no synthetic traffic).

Two steps:

  live_evaluate.py run OUT     drive the RUNNING lab from the host with
                               `docker exec` and save raw logs to OUT/raw/
  live_evaluate.py score OUT   compute the CSVs in OUT from OUT/raw/ only

`run` uses the lab's own programs: the tunnel client on victim
(tunnel_client.py, at several --interval pacings), the tunnel server on evil-ns
(tunnel-server.service, which logs one CHUNK line per received chunk), the
benign generator on benign-client (always running), BIND's query log on the
resolver, the live alert-only detector.service, and apply_block.sh. Each run
saves the slice of /var/log/named/queries.log written during the run and the
matching slices of the other logs. Phases:

  benign   one long window with no tunnel (benign-only false alarms)
  detect   tunnel runs without blocking, every pacing, --repeats times
  manual   the tunnel runs; as soon as the live service writes an alert for the
           victim, the script runs `apply_block.sh <domain>` (as a student
           would with sudo, but with a scripted reaction of about 0.5 s)
  auto     a second detector instance WITHOUT --no-block blocks by itself
           after its --sustain time (5 s); the service stays alert-only

`score` labels every query by client address: 192.168.50.10 (victim) =
tunnel, everything else = benign. During a run the victim sends nothing but
the tunnel, so the label is exact for these windows. It re-runs the repository
detector (resolver/detector.py --batch) on every saved window, so the numbers
can be reproduced from the raw logs alone.

The run phases write BLOCK/CLEAR lines to the resolver's blocks.log. Run the
evaluation on a lab instance that will not be graded, and rebuild afterwards.
"""

import argparse
import csv
import json
import os
import re
import secrets
import statistics
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "resolver"))
import detector  # noqa: E402

VICTIM_IP = "192.168.50.10"
SPEEDS = {"fast": 0.25, "medium": 1.0, "slow": 10.0}   # tunnel_client.py --interval
# Default plan = the short (~5 minute) pass saved in eval/live-results/.
# Every count is a parameter, e.g. a longer study:
#   --benign-minutes 10 --detect fast=5,medium=5,slow=3 --manual fast=3,medium=3,slow=2
#   --auto fast=3,medium=3,slow=2 --slow-bytes 0
DEFAULT_PLAN = {"detect": "fast=1,medium=1,slow=1", "manual": "fast=1,medium=1",
                "auto": "medium=1"}
# By default the slow condition sends only the first 100 bytes of ~/secret.txt
# (5 data chunks + manifest = 6 queries, ~50 s) instead of 315 bytes (17 queries,
# ~160 s). Every query has the same shape as in the full transfer, and at 10 s
# pacing a 60 s window never holds more than 7 queries either way.
SLOW_BYTES = 100            # --slow-bytes; 0 = whole file
PRE, POST = 5, 5            # --pre/--post: seconds of background around each tunnel run
QUERY_LOG = "/var/log/named/queries.log"
LIVE_ALERTS = "/var/log/dns-tunnel/alerts.log"
BLOCKS = "/var/log/dns-tunnel/blocks.log"
AUTO_DIR = "/tmp/eval-auto"


# ---------------------------------------------------------------- run (lab side)

def name(container):
    return "dns-tunnel.%s.student" % container


def sh(container, command, user="root", check=True):
    result = subprocess.run(["docker", "exec", "-u", user, name(container), "sh", "-c", command],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if check and result.returncode:
        sys.exit("%s: %s failed: %s" % (container, command, result.stdout.decode(errors="replace")))
    return result.stdout.decode(errors="replace")


def size(container, path):
    out = sh(container, "stat -c %%s %s 2>/dev/null || echo 0" % path)
    return int(out.strip() or 0)


def save_slice(container, path, offset, dest):
    data = subprocess.run(["docker", "exec", name(container), "sh", "-c",
                           "test -f %s && tail -c +%d %s || true" % (path, offset + 1, path)],
                          stdout=subprocess.PIPE, check=True).stdout
    dest.write_bytes(data)


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Lab:
    def __init__(self, out):
        self.raw = out / "raw"
        self.raw.mkdir(parents=True, exist_ok=True)
        self.domain = sh("victim", "cat /home/ubuntu/case-domain.txt").strip().lower()
        self.exfil = ("/var/log/dns-tunnel/exfil.log"
                      if sh("evil-ns", "test -f /var/log/dns-tunnel/exfil.log && echo y || true").strip()
                      else "/home/ubuntu/exfil.log")
        if sh("resolver", "/home/ubuntu/apply_block.sh --list").strip():
            sys.exit("the resolver already blocks a domain: run apply_block.sh --clear first")
        if "--verbose" not in sh("evil-ns", "systemctl cat tunnel-server.service"):
            sys.exit("tunnel-server.service must run with --verbose (rebuild the lab)")
        sh("victim", "mkdir -p /tmp/eval", user="ubuntu")

    def offsets(self, auto=False):
        logs = {"queries": ("resolver", QUERY_LOG), "live-alerts": ("resolver", LIVE_ALERTS),
                "blocks": ("resolver", BLOCKS), "exfil": ("evil-ns", self.exfil)}
        if auto:
            logs["auto-detector"] = ("resolver", AUTO_DIR + "/detector.log")
            logs["auto-alerts"] = ("resolver", AUTO_DIR + "/alerts.log")
        return {key: (c, p, size(c, p)) for key, (c, p) in logs.items()}

    def save(self, run_dir, offsets):
        for key, (container, path, offset) in offsets.items():
            save_slice(container, path, offset, run_dir / (key + ".log"))

    def client(self, run_id, speed, session):
        extra = []
        if speed == "slow" and SLOW_BYTES:
            sh("victim", "head -c %d /home/ubuntu/secret.txt > /tmp/eval/secret-slow.txt"
               % SLOW_BYTES, user="ubuntu")
            extra = ["--secret-file", "/tmp/eval/secret-slow.txt"]
        return ["docker", "exec", "-u", "ubuntu", name("victim"), "python3",
                "/home/ubuntu/tunnel_client.py", "--interval", str(SPEEDS[speed]),
                "--session", session, "--log", "/tmp/eval/%s.client.log" % run_id] + extra

    def run(self, run_id, phase, speed=None, rep=None, minutes=None):
        run_dir = self.raw / run_id
        if run_dir.exists():
            print("skip %s (already saved)" % run_id)
            return
        run_dir.mkdir()
        meta = {"id": run_id, "phase": phase, "speed": speed, "rep": rep, "domain": self.domain,
                "victim": VICTIM_IP}
        if phase == "manual":
            # fresh alert-only service: no sliding-window state left from the previous run
            sh("resolver", "systemctl restart detector.service")
            time.sleep(2)
        if phase == "auto":
            # a fresh blocking instance per run: it remembers what it has blocked
            sh("resolver", "mkdir -p %s" % AUTO_DIR)
            subprocess.run(["docker", "exec", "-d", name("resolver"), "python3",
                            "/home/ubuntu/detector.py", "--log-dir", AUTO_DIR], check=True)
            time.sleep(3)
        offsets = self.offsets(auto=phase == "auto")
        meta["start"] = now()
        print("%s %s ..." % (meta["start"], run_id), flush=True)
        if phase == "benign":
            meta["minutes"] = minutes
            time.sleep(minutes * 60)
        else:
            interval = SPEEDS[speed]
            session = secrets.token_hex(4)
            meta.update(interval=interval, session=session,
                        secret_bytes=SLOW_BYTES if speed == "slow" and SLOW_BYTES else "full")
            time.sleep(PRE)
            sh("victim", "rm -f /tmp/eval/%s.client.log" % run_id, user="ubuntu")
            proc = subprocess.Popen(self.client(run_id, speed, session),
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if phase == "manual":
                alert_re = re.compile(r"^\S+ %s %s " % (re.escape(VICTIM_IP), re.escape(self.domain)),
                                      re.M)
                seen = None
                while proc.poll() is None and seen is None:
                    time.sleep(0.5)
                    data = subprocess.run(
                        ["docker", "exec", name("resolver"), "tail", "-c",
                         "+%d" % (offsets["live-alerts"][2] + 1), LIVE_ALERTS],
                        stdout=subprocess.PIPE).stdout.decode(errors="replace")
                    if alert_re.search(data):
                        seen = now()
                if seen:
                    meta["alert_seen_by_script"] = seen
                    meta["block_command"] = sh("resolver", "/home/ubuntu/apply_block.sh %s"
                                               % self.domain).strip()
                    meta["block_command_done"] = now()
            out, _ = proc.communicate(timeout=900)
            meta["client_exit"] = proc.returncode
            meta["client_stdout"] = out.decode(errors="replace")
            meta["client_done"] = now()
            time.sleep(POST)
            (run_dir / "client.log").write_text(sh("victim", "cat /tmp/eval/%s.client.log" % run_id))
        meta["end"] = now()
        if phase == "auto":
            sh("resolver", "pkill -f 'detector.py --log-dir [/]tmp/eval-auto' || true")
        self.save(run_dir, offsets)
        if phase in ("manual", "auto"):
            meta["clear"] = sh("resolver", "/home/ubuntu/apply_block.sh --clear").strip()
        (run_dir / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")


def plan(text):
    """'fast=1,slow=2' -> {'fast': 1, 'slow': 2}"""
    counts = {}
    for item in filter(None, text.split(",")):
        speed, _, n = item.partition("=")
        if speed not in SPEEDS or not n.isdigit():
            raise argparse.ArgumentTypeError("use pacing=count with pacing in %s" % ", ".join(SPEEDS))
        counts[speed] = int(n)
    return counts


def run(args):
    global SLOW_BYTES, PRE, POST
    SLOW_BYTES, PRE, POST = args.slow_bytes, args.pre, args.post
    lab = Lab(args.out)
    (args.out / "plan.json").write_text(json.dumps(
        {k: getattr(args, k) for k in ("phases", "benign_minutes", "detect", "manual", "auto",
                                       "slow_bytes", "pre", "post")}, indent=1) + "\n")
    phases = args.phases.split(",")
    if "benign" in phases:
        lab.run("benign-1", "benign", minutes=args.benign_minutes)
    for phase in ("detect", "manual", "auto"):
        if phase not in phases:
            continue
        counts = getattr(args, phase)
        for rep in range(1, max(counts.values(), default=0) + 1):
            for speed in SPEEDS:
                if rep <= counts.get(speed, 0):
                    lab.run("%s-%s-%d" % (phase, speed, rep), phase, speed, rep)
    print("raw logs in %s" % lab.raw)


# ---------------------------------------------------------------- score (offline)

def parse_utc(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


def divide(a, b):
    return a / b if b else None


def rates(tp, fp, tn, fn):
    return dict(precision=divide(tp, tp + fp), recall=divide(tp, tp + fn),
                f1=divide(2 * tp, 2 * tp + fp + fn), fpr=divide(fp, fp + tn))


def detect_run(run_dir, scored_dir, meta):
    """Per-query (Method A) and per-episode (A and B) results for one window."""
    scored_dir.mkdir(parents=True, exist_ok=True)
    for old in scored_dir.glob("*.log"):
        old.unlink()
    out = subprocess.run([sys.executable, str(LAB / "resolver/detector.py"), "--batch",
                          "--file", str(run_dir / "queries.log"), "--log-dir", str(scored_dir)],
                         check=True, stdout=subprocess.PIPE, text=True).stdout
    queries = [p for p in map(detector.parse, (run_dir / "queries.log").read_text().splitlines()) if p]
    if not out.startswith("queries=%d " % len(queries)):
        raise ValueError("detector did not parse every line of %s" % run_dir)
    flags = Counter(tuple(line.split()[:4])
                    for line in (scored_dir / "query-flags.log").read_text().splitlines())
    alerts = [line.split()[:3] for line in (scored_dir / "alerts.log").read_text().splitlines()]
    q = Counter()
    episodes, flagged_eps, first_pos = {}, set(), None
    tunnel_times = []
    for t, client, qname, qtype in queries:
        positive = client == meta["victim"]
        key = (detector.utc(t), client, qname, qtype)
        hit = flags[key] > 0
        if hit:
            flags[key] -= 1
        q["tp" if positive and hit else "fn" if positive else "fp" if hit else "tn"] += 1
        episode = (client, detector.split_name(qname)[1])
        episodes[episode] = positive
        if hit:
            flagged_eps.add(episode)
        if positive:
            tunnel_times.append(t)
            first_pos = t if first_pos is None else first_pos
    alert_eps = {(client, domain) for _, client, domain in alerts}

    def episode_counts(predicted):
        c = Counter()
        for episode, positive in episodes.items():
            hit = episode in predicted
            c["tp" if positive and hit else "fn" if positive else "fp" if hit else "tn"] += 1
        return c

    row = {"run": meta["id"], "phase": meta["phase"], "speed": meta.get("speed") or "",
           "interval_s": meta.get("interval", ""), "rep": meta.get("rep") or "",
           "window_s": round(queries[-1][0] - queries[0][0], 1) if queries else 0,
           "queries": len(queries), "tunnel_queries": sum(1 for x in queries if x[1] == meta["victim"]),
           "benign_queries": sum(1 for x in queries if x[1] != meta["victim"]),
           "b_alert_lines": len(alerts)}
    row.update({"a_q_" + k: q[k] for k in ("tp", "fp", "tn", "fn")})
    for prefix, counts in (("a_ep_", episode_counts(flagged_eps)), ("b_ep_", episode_counts(alert_eps))):
        row.update({prefix + k: counts[k] for k in ("tp", "fp", "tn", "fn")})
    tunnel_alerts = [parse_utc(t) for t, client, _ in alerts if client == meta["victim"]]
    if tunnel_alerts and first_pos is not None:
        first = min(tunnel_alerts)
        row["first_alert_s"] = round(first - first_pos, 3)
        row["tunnel_queries_to_alert"] = sum(1 for t in tunnel_times if t <= first)
    else:
        row["first_alert_s"] = row["tunnel_queries_to_alert"] = ""
    return row


def leak_run(run_dir, meta):
    """What reached evil-ns before the resolver blocked the case domain."""
    session = meta["session"]
    exfil = (run_dir / "exfil.log").read_text().splitlines()
    chunks = {}
    manifest = complete = False
    total = ""
    for line in exfil:
        if "session=%s" % session not in line:
            continue
        m = re.search(r"CHUNK session=\S+ seq=(\d+)/(\d+) bytes=(\d+)", line)
        if m:
            chunks[int(m[1])] = int(m[3])
            total = int(m[2])
        manifest |= " MANIFEST " in line
        complete |= " COMPLETE " in line
    queries = [p for p in map(detector.parse, (run_dir / "queries.log").read_text().splitlines()) if p]
    tunnel = [t for t, client, qname, _ in queries
              if client == meta["victim"] and detector.split_name(qname)[1] == meta["domain"]]
    first = min(tunnel) if tunnel else None
    # manual: the alert-only service's alerts.log; auto: the blocking instance's own alerts.log
    alert_file = run_dir / ("auto-alerts.log" if meta["phase"] == "auto" else "live-alerts.log")
    victim_alerts = [parse_utc(line.split()[0]) for line in alert_file.read_text().splitlines()
                     if line.split()[1:3] == [meta["victim"], meta["domain"]]]
    blocks = [parse_utc(line.split()[0]) for line in (run_dir / "blocks.log").read_text().splitlines()
              if line.split()[1:] == ["BLOCK", meta["domain"]]]
    client = (run_dir / "client.log").read_text()
    # only this run's session (the client appends to its log)
    start = client.rfind("# start ")
    start = next((m.start() for m in re.finditer(r"(?m)^# start .* session=%s " % session, client)), start)
    client = client[max(start, 0):]
    sent = len(re.findall(r" SENT seq=", client))
    blocked = re.search(r" BLOCKED seq=(\d+)", client)
    live_alert = min(victim_alerts) if victim_alerts else None
    block = min(blocks) if blocks else None

    def since_first(t):
        return round(t - first, 3) if t is not None and first is not None else ""

    return {"run": meta["id"], "mode": meta["phase"], "speed": meta["speed"],
            "interval_s": meta["interval"], "rep": meta["rep"],
            "tunnel_queries": len(tunnel),
            "alert_s": since_first(live_alert),
            "block_s": since_first(block), "blocked": int(block is not None),
            "alert_to_block_s": round(block - live_alert, 3) if block and live_alert else "",
            "client_answered": sent, "client_stopped_at_seq": blocked[1] if blocked else "",
            "manifest_received": int(manifest), "chunks_received": len(chunks), "chunks_total": total,
            "bytes_received": sum(chunks.values()), "complete": int(complete)}


def mean_sd(values):
    values = [v for v in values if v != ""]
    if not values:
        return "", "", 0
    return (round(statistics.mean(values), 3),
            round(statistics.stdev(values), 3) if len(values) > 1 else "", len(values))


def save(path, rows):
    rows = list(rows)
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: (round(v, 4) if isinstance(v, float) else v) for k, v in row.items()})


def score(args):
    raw = args.out / "raw"
    metas = [json.loads(p.read_text()) for p in sorted(raw.glob("*/meta.json"))]
    if not metas:
        sys.exit("no runs in %s" % raw)
    detect_rows = [detect_run(raw / m["id"], args.out / "scored" / m["id"], m)
                   for m in metas if m["phase"] in ("detect", "benign")]
    leak_rows = [leak_run(raw / m["id"], m) for m in metas if m["phase"] in ("manual", "auto")]
    save(args.out / "detect-runs.csv", detect_rows)
    if leak_rows:
        save(args.out / "leak-runs.csv", leak_rows)

    summary = []
    for condition in [*SPEEDS, "benign-only"]:
        if condition == "benign-only":
            group = [r for r in detect_rows if r["phase"] == "benign"]
        else:
            group = [r for r in detect_rows if r["speed"] == condition]
        if not group:
            continue
        hours = sum(r["window_s"] for r in group) / 3600
        delay, delay_sd, delay_n = mean_sd([r["first_alert_s"] for r in group])
        qta = mean_sd([r["tunnel_queries_to_alert"] for r in group])[0]
        for method, unit, prefix in (("A", "query", "a_q_"), ("A", "episode", "a_ep_"),
                                     ("B", "episode", "b_ep_")):
            tp, fp, tn, fn = (sum(r[prefix + k] for r in group) for k in ("tp", "fp", "tn", "fn"))
            row = {"condition": condition, "interval_s": SPEEDS.get(condition, ""),
                   "runs": len(group), "hours": round(hours, 3), "method": method, "unit": unit,
                   "tp": tp, "fp": fp, "tn": tn, "fn": fn, **rates(tp, fp, tn, fn),
                   "first_alert_s": delay if method == "B" else "",
                   "first_alert_sd_s": delay_sd if method == "B" else "",
                   "delay_n": delay_n if method == "B" else "",
                   "tunnel_queries_to_alert": qta if method == "B" else "",
                   "b_fp_episodes_per_hour": round(fp / hours, 2) if hours and method == "B" else ""}
            summary.append(row)
    save(args.out / "summary.csv", summary)

    if leak_rows:
        leak_summary = []
        for mode in ("manual", "auto"):
            for speed in SPEEDS:
                group = [r for r in leak_rows if (r["mode"], r["speed"]) == (mode, speed)]
                if not group:
                    continue
                chunks = [r["chunks_received"] for r in group]
                leak_summary.append({
                    "mode": mode, "speed": speed, "interval_s": SPEEDS[speed], "runs": len(group),
                    "alerted_runs": sum(1 for r in group if r["alert_s"] != ""),
                    "alert_s_mean": mean_sd([r["alert_s"] for r in group])[0],
                    "blocked_runs": sum(r["blocked"] for r in group),
                    "complete_runs": sum(r["complete"] for r in group),
                    "chunks_mean": round(statistics.mean(chunks), 2), "chunks_min": min(chunks),
                    "chunks_max": max(chunks), "chunks_total": group[0]["chunks_total"],
                    "bytes_mean": round(statistics.mean(r["bytes_received"] for r in group), 1),
                    "block_s_mean": mean_sd([r["block_s"] for r in group])[0],
                    "alert_to_block_s_mean": mean_sd([r["alert_to_block_s"] for r in group])[0]})
        save(args.out / "leak-summary.csv", leak_summary)
    print("scored %d windows and %d blocking runs in %s"
          % (len(detect_rows), len(leak_rows), args.out))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="drive the running lab and save raw logs")
    r.add_argument("out", type=Path)
    r.add_argument("--phases", default="benign,detect,manual,auto")
    r.add_argument("--benign-minutes", type=float, default=1)
    for phase, default in DEFAULT_PLAN.items():
        r.add_argument("--" + phase, type=plan, default=plan(default),
                       help="runs per pacing, e.g. %s (default)" % default)
    r.add_argument("--slow-bytes", type=int, default=SLOW_BYTES,
                   help="bytes of secret.txt sent by slow runs (0 = whole file)")
    r.add_argument("--pre", type=float, default=PRE)
    r.add_argument("--post", type=float, default=POST)
    s = sub.add_parser("score", help="compute CSVs from OUT/raw")
    s.add_argument("out", type=Path)
    args = parser.parse_args()
    run(args) if args.command == "run" else score(args)


if __name__ == "__main__":
    main()
