#!/usr/bin/env python3
"""
detector.py - DNS tunneling detector for the dns-tunnel lab (step 8).

Runs on the resolver container. It reads the BIND query log
(/var/log/named/queries.log), one line per client query, e.g.

  08-Dec-2026 18:39:14.587 client @0x7ffa.. 192.168.50.10#46369 (a.b.sync-cdn.test): query: a.b.sync-cdn.test IN A + (192.168.50.2)

and compares two detection methods:

  Method A, per-query rules. Each query is checked alone: a long, random
  looking subdomain is "suspicious". Hits go to query-flags.log only. This
  method is shown for comparison: it also flags benign names with long random
  labels (CDN hex labels, GUIDs), which is why it does not block anything.

  Method B, windowed scoring. Queries are grouped by (client, parent domain),
  e.g. (192.168.50.10, sync-cdn.test), over a sliding window (default 60 s).
  A tunnel has to put new data into every query name, so in one window it
  produces MANY DIFFERENT, LONG, RANDOM subdomains under ONE parent domain.
  Each of the rules below that holds adds one point to the score:
     1. unique subdomains          >= --min-unique   (default 15)
     2. mean subdomain length      >= --min-len      (default 30 chars)
     3. mean subdomain entropy     >= --min-entropy  (default 3.5 bits/char)
     4. unique subdomain volume    >= --min-volume   (default 600 chars)
     5. TXT/NULL share             >= --min-txt      (default 0.5, at least 5 queries)
  score >= --threshold (default 3)       -> ALERT line in alerts.log
  alert holds for --sustain s (default 5) -> apply_block.sh <parent domain>

  All thresholds are command-line options. The lab evaluates the defaults
  on windows of the live query log (eval/live_evaluate.py), labelled by
  client address, and checks RPZ with separate, fixed DNS probes.

Output files (written to --log-dir; it defaults to /var/log/dns-tunnel/
in live mode and to ./detector-output in --batch mode):
  alerts.log      <UTC time> <client> <domain> <score> uniq=.. len=.. ent=.. vol=.. txt=.. n=..
  query-flags.log <UTC time> <client> <qname> <qtype> <reasons>     (method A)
  detector.log    start/stop messages, blocks requested

Parent domain = the last two labels of the name (sync-cdn.test, example.com).
That is enough for the lab zones; a real deployment would use the Public
Suffix List (e.g. for names under co.uk).

The query log has no response codes (see report notes, step 5), so the
NXDOMAIN ratio of the plan is NOT used here.

Usage:
  detector.py                                   live: follow the query log, alert and block
  detector.py --file q.log --batch              offline: score a saved log, then exit
"""
import argparse
import math
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone

QUERY_LOG = "/var/log/named/queries.log"
LOG_DIR = "/var/log/dns-tunnel"
BLOCK_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "apply_block.sh")

# one BIND query-log line -> time, client ip, qname, qtype
LINE_RE = re.compile(
    r"^(?P<date>\d{2}-\w{3}-\d{4}) (?P<time>\d{2}:\d{2}:\d{2}\.\d{3}) "
    r"client (?:@\S+ )?(?P<ip>[\d.]+)#\d+ .*?query: (?P<qname>\S+) IN (?P<qtype>\S+) ")


# ---------- features ----------

def split_name(qname):
    """'a.b.sync-cdn.test.' -> ('a.b', 'sync-cdn.test')"""
    labels = qname.rstrip(".").lower().split(".")
    return ".".join(labels[:-2]), ".".join(labels[-2:])


def entropy(s):
    """Shannon entropy in bits per character (0 for an empty string)."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def query_features(sub):
    chars = sub.replace(".", "")
    labels = sub.split(".") if sub else []
    return {
        "len": len(sub),
        "labels": len(labels),
        "longest": max((len(x) for x in labels), default=0),
        "entropy": entropy(chars),
        "digits": sum(ch.isdigit() for ch in chars) / len(chars) if chars else 0.0,
    }


# ---------- method A: per-query rules ----------

def method_a(sub, qtype):
    """Reasons why a single query looks like tunneling (empty list = clean)."""
    f = query_features(sub)
    why = []
    if f["longest"] >= 30:
        why.append("longest_label=%d" % f["longest"])
    if f["len"] >= 50:
        why.append("sub_len=%d" % f["len"])
    if f["len"] >= 16 and f["entropy"] >= 3.5:
        why.append("entropy=%.2f" % f["entropy"])
    if f["len"] >= 16 and f["digits"] >= 0.3:
        why.append("digits=%.2f" % f["digits"])
    if qtype in ("TXT", "NULL"):
        why.append("qtype=" + qtype)
    # a TXT query alone is normal (SPF, DKIM): it only counts together with another reason
    return why if len(why) > 1 or (why and not why[0].startswith("qtype")) else []


# ---------- method B: windowed (client, parent domain) scoring ----------

class Window:
    """Queries of one (client, parent domain) in the last `size` seconds."""

    def __init__(self, size):
        self.size = size
        self.q = deque()            # (t, sub, qtype)
        self.alert_since = None     # time the score first reached the threshold
        self.last_alert = None      # time of the last ALERT line
        self.blocked = False

    def add(self, t, sub, qtype):
        self.q.append((t, sub, qtype))
        while self.q and self.q[0][0] < t - self.size:
            self.q.popleft()

    def stats(self):
        n = len(self.q)
        uniq = {s for _, s, _ in self.q if s}
        if not uniq:
            return {"n": n, "uniq": 0, "len": 0.0, "ent": 0.0, "vol": 0, "txt": 0.0}
        return {
            "n": n,
            "uniq": len(uniq),
            "len": sum(len(s) for s in uniq) / len(uniq),
            "ent": sum(entropy(s.replace(".", "")) for s in uniq) / len(uniq),
            "vol": sum(len(s) for s in uniq),
            "txt": sum(1 for _, _, qt in self.q if qt in ("TXT", "NULL")) / n,
        }


def score(st, a):
    pts = 0
    pts += st["uniq"] >= a.min_unique
    pts += st["len"] >= a.min_len
    pts += st["ent"] >= a.min_entropy
    pts += st["vol"] >= a.min_volume
    pts += st["n"] >= 5 and st["txt"] >= a.min_txt
    return pts


# ---------- input ----------

def parse(line):
    m = LINE_RE.match(line)
    if not m:
        return None
    t = datetime.strptime(m["date"] + " " + m["time"], "%d-%b-%Y %H:%M:%S.%f")
    t = t.replace(tzinfo=timezone.utc).timestamp()   # the resolver runs in UTC
    return t, m["ip"], m["qname"], m["qtype"].upper()


def follow(path, from_start):
    """Yield lines of `path` as they are written (like tail -F). Handles the
    log rotation of BIND (the file is renamed and a new one is created)."""
    f, ino = None, None
    while True:
        if f is None:
            try:
                f = open(path)
                ino = os.fstat(f.fileno()).st_ino
                if not from_start:
                    f.seek(0, os.SEEK_END)
                from_start = True       # after a rotation, read the new file from its start
            except FileNotFoundError:
                time.sleep(1)
                continue
        line = f.readline()
        if line:
            yield line
            continue
        time.sleep(0.2)
        try:
            if os.stat(path).st_ino != ino:      # rotated
                f.close()
                f = None
        except FileNotFoundError:
            pass


def read_file(path):
    with open(path) as f:
        yield from f


# ---------- main ----------

def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def main():
    ap = argparse.ArgumentParser(description="DNS tunneling detector (dns-tunnel lab)")
    ap.add_argument("--file", default=QUERY_LOG, help="BIND query log to read")
    ap.add_argument("--batch", action="store_true", help="read the file once and exit (offline)")
    ap.add_argument("--from-start", action="store_true", help="live mode: also read old lines")
    ap.add_argument("--log-dir", help="directory for detector output")
    ap.add_argument("--no-block", action="store_true", help="alert only, never call apply_block.sh")
    ap.add_argument("--window", type=float, default=60, help="window length, seconds")
    ap.add_argument("--min-unique", type=int, default=15)
    ap.add_argument("--min-len", type=float, default=30)
    ap.add_argument("--min-entropy", type=float, default=3.5)
    ap.add_argument("--min-volume", type=int, default=600)
    ap.add_argument("--min-txt", type=float, default=0.5)
    ap.add_argument("--threshold", type=int, default=3, help="score needed for an alert (max 5)")
    ap.add_argument("--sustain", type=float, default=5, help="seconds an alert must hold before blocking")
    ap.add_argument("--realert", type=float, default=10, help="min seconds between ALERT lines per key")
    a = ap.parse_args()
    if a.batch:
        a.no_block = True
    if a.log_dir is None:
        a.log_dir = "detector-output" if a.batch else LOG_DIR

    os.makedirs(a.log_dir, exist_ok=True)
    alerts = open(os.path.join(a.log_dir, "alerts.log"), "a", buffering=1)
    flags = open(os.path.join(a.log_dir, "query-flags.log"), "a", buffering=1)
    dlog = open(os.path.join(a.log_dir, "detector.log"), "a", buffering=1)
    params = ("window=%g min_unique=%d min_len=%g min_entropy=%g min_volume=%d min_txt=%g "
              "threshold=%d sustain=%g" % (a.window, a.min_unique, a.min_len, a.min_entropy,
                                           a.min_volume, a.min_txt, a.threshold, a.sustain))
    dlog.write("%s start file=%s batch=%s block=%s %s\n" % (
        utc(time.time()), a.file, a.batch, not a.no_block, params))

    windows = defaultdict(lambda: Window(a.window))
    blocked = set()
    lines = read_file(a.file) if a.batch else follow(a.file, a.from_start)
    n_q = n_flag = n_alert = 0

    for line in lines:
        p = parse(line)
        if p is None:
            continue
        t, ip, qname, qtype = p
        sub, parent = split_name(qname)
        n_q += 1

        why = method_a(sub, qtype)
        if why:
            n_flag += 1
            flags.write("%s %s %s %s %s\n" % (utc(t), ip, qname, qtype, ",".join(why)))

        w = windows[(ip, parent)]
        w.add(t, sub, qtype)
        st = w.stats()
        s = score(st, a)
        if s < a.threshold:
            w.alert_since = None
            continue
        if w.alert_since is None:
            w.alert_since = t
        if w.last_alert is None or t - w.last_alert >= a.realert:
            w.last_alert = t
            n_alert += 1
            alerts.write("%s %s %s %d uniq=%d len=%.1f ent=%.2f vol=%d txt=%.2f n=%d\n" % (
                utc(t), ip, parent, s, st["uniq"], st["len"], st["ent"], st["vol"],
                st["txt"], st["n"]))
        if (not a.no_block and parent not in blocked
                and t - w.alert_since >= a.sustain):
            blocked.add(parent)
            dlog.write("%s block %s (client %s, alert held %.1f s)\n" % (
                utc(time.time()), parent, ip, t - w.alert_since))
            r = subprocess.run([BLOCK_SCRIPT, parent], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, universal_newlines=True)
            dlog.write("%s apply_block.sh exit=%d %s\n" % (
                utc(time.time()), r.returncode, r.stdout.strip().replace("\n", " | ")))

        # forget windows that have been quiet for a while (memory)
        if n_q % 1000 == 0:
            for k in [k for k, v in windows.items() if v.q and v.q[-1][0] < t - 2 * a.window]:
                del windows[k]

    if a.batch:
        msg = "queries=%d method_a_flags=%d method_b_alerts=%d" % (n_q, n_flag, n_alert)
        dlog.write("%s done %s\n" % (utc(time.time()), msg))
        print(msg)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
