#!/usr/bin/env python3
"""East-west anomaly detector.

Reconstructs east-west connection attempts from the tap (via flowbuilder),
learns a baseline of normal behaviour during an initial learning period, and
then raises three named alerts on the traffic that follows:

  SCAN            one host opens connections to many distinct dst:port pairs.
  SSH_BRUTEFORCE  one host makes many SSH (TCP/22) attempts to a single host
                  in a short window -- the signature of password guessing.
  NEW_ADMIN_SSH   an SSH connection on an edge that never carried SSH during
                  the learning period (only the IT admin administers hosts over
                  SSH normally).

Each alert carries a threat and a certainty weight; per host these are summed
into a Low / Medium / High score.  Hosts named in the allowlist are suppressed,
which the student uses to silence the admin workstation's monitoring sweep.

Only connection metadata is inspected, never payload.
"""
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import flowbuilder

CONF = os.path.expanduser("~/detector.conf")
ALLOWLIST = os.path.expanduser("~/allowlist.txt")
ALERT_LOG = os.path.expanduser("~/alerts.log")

BRUTE_WINDOW = 30.0        # seconds; window for the brute-force burst count

# Per-alert (threat, certainty) weights; the product contributes to the score.
WEIGHTS = {"SCAN": (2, 3), "SSH_BRUTEFORCE": (3, 2), "NEW_ADMIN_SSH": (3, 3)}
HIGH, MEDIUM = 12, 6       # score thresholds


def load_conf():
    conf = {"SCAN_FANOUT": 6, "BRUTE_MIN": 5, "LEARN_SECS": 180}
    try:
        with open(CONF) as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if "=" in line:
                    key, val = (p.strip() for p in line.split("=", 1))
                    if key in conf:
                        conf[key] = int(val)
    except OSError:
        pass
    return conf


def load_allowlist():
    hosts = set()
    try:
        with open(ALLOWLIST) as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line:
                    hosts.add(line)
    except OSError:
        pass
    return hosts


def learn_baseline(flows, learn_end):
    """Normal SSH edges and the per-host fan-out seen during the learning period."""
    ssh_edges = set()
    for f in flows:
        if f.ts <= learn_end and f.dport == 22:
            ssh_edges.add((f.src, f.dst))
    return ssh_edges


def max_burst(times):
    """Largest number of events falling within any BRUTE_WINDOW-second window."""
    times = sorted(times)
    best = i = 0
    for j in range(len(times)):
        while times[j] - times[i] > BRUTE_WINDOW:
            i += 1
        best = max(best, j - i + 1)
    return best


def detect(flows, conf):
    """Return {src: {alert_type: detail}} for the post-learning traffic."""
    if not flows:
        return {}, 0
    learn_end = flows[0].ts + conf["LEARN_SECS"]
    ssh_edges = learn_baseline(flows, learn_end)
    test = [f for f in flows if f.ts > learn_end]

    fanout = defaultdict(set)                       # src -> {(dst, dport)}
    ssh_attempts = defaultdict(list)                # (src, dst) -> [ts] on port 22
    new_ssh = defaultdict(set)                      # src -> {dst} new SSH edges
    for f in test:
        fanout[f.src].add((f.dst, f.dport))
        if f.dport == 22:
            ssh_attempts[(f.src, f.dst)].append(f.ts)
            if (f.src, f.dst) not in ssh_edges:
                new_ssh[f.src].add(f.dst)

    alerts = defaultdict(dict)
    for src, pairs in fanout.items():
        if len(pairs) >= conf["SCAN_FANOUT"]:
            alerts[src]["SCAN"] = "%d distinct dst:port pairs" % len(pairs)
    for (src, dst), times in ssh_attempts.items():
        burst = max_burst(times)
        if burst >= conf["BRUTE_MIN"]:
            alerts[src]["SSH_BRUTEFORCE"] = "%d SSH attempts to %s within %ds" % (
                burst, dst, int(BRUTE_WINDOW))
    for src, dsts in new_ssh.items():
        alerts[src]["NEW_ADMIN_SSH"] = "new SSH edge(s) to " + ", ".join(sorted(dsts))
    return alerts, len(test)


def score(kinds):
    total = sum(t * c for k, (t, c) in WEIGHTS.items() if k in kinds)
    return "HIGH" if total >= HIGH else "MEDIUM" if total >= MEDIUM else "LOW"


def main():
    conf = load_conf()
    allowed = load_allowlist()
    flows = flowbuilder.build_flows()
    alerts, n_test = detect(flows, conf)

    print("east-west detector: %d connection attempts (%d after the learning period)" %
          (len(flows), n_test))
    print("thresholds: SCAN_FANOUT=%(SCAN_FANOUT)d BRUTE_MIN=%(BRUTE_MIN)d "
          "LEARN_SECS=%(LEARN_SECS)d" % conf)
    if allowed:
        print("allowlisted sources (suppressed): %s" % ", ".join(sorted(allowed)))

    raised = 0
    with open(ALERT_LOG, "a") as log:
        for src in sorted(alerts):
            if src in allowed:
                continue
            kinds = alerts[src]
            level = score(kinds)
            print("\n[HOST %s] score=%s" % (src, level))
            for kind in ("SCAN", "SSH_BRUTEFORCE", "NEW_ADMIN_SSH"):
                if kind in kinds:
                    raised += 1
                    print("    ALERT %s src=%s score=%s  (%s)" %
                          (kind, src, level, kinds[kind]))
                    log.write("ALERT %s src=%s score=%s\n" % (kind, src, level))

    print("\n%d alert(s) raised" % raised if raised else "\nno anomalies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
