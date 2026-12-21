#!/usr/bin/env python3
"""
analyze.py  --  experimental evaluation for the mqtt-attack-detect lab.

Correlates the IDS alert log with the attacker's ground-truth log and the known
benign device addresses to produce the confusion matrix and derived metrics the
project asks for: precision, recall, F1, per-attack detection, false positives
on benign traffic, and detection delay.

Usage:
    analyze.py [ids_alerts.log] [attack_truth.log]

Defaults read /var/labresult/ids_alerts.log (written by mqtt_ids.py) and
/home/ubuntu/attack_truth.log. The ground-truth log is written on the attacker,
so copy it onto the IDS host first (see the student manual, Task G). Writes
/home/ubuntu/ids_report.txt and prints a summary.

Student-written for CENG519 term project.
"""
import os
import sys
import re

ALERTS = sys.argv[1] if len(sys.argv) > 1 else "/var/labresult/ids_alerts.log"
TRUTH = sys.argv[2] if len(sys.argv) > 2 else "/home/ubuntu/attack_truth.log"
EVENTS = "/home/ubuntu/ids_events.log"
REPORT = "/home/ubuntu/ids_report.txt"

# Fixed benign device addresses (sensors/actuator never change octet).
BENIGN_IPS = {"172.30.0.21", "172.30.0.22"}

# attacker action -> rule the IDS is expected to raise
EXPECT = {"A1_RECON": "R1", "A2_INJECT": "R2",
          "A3_TAKEOVER": "R3", "A4_FLOOD": "R4"}


def parse_alerts(path):
    rows = []
    if not os.path.exists(path):
        return rows
    for line in open(path):
        m = re.search(r"^(\S+)\s+([\d.]+)\s+RULE=(\S+)\s+SRC=(\S+)\s+CID=(\S+)",
                      line)
        if m:
            rows.append({"ts": float(m.group(2)), "rule": m.group(3),
                         "src": m.group(4), "cid": m.group(5)})
    return rows


def parse_truth(path):
    attacker_ip = None
    events = {}
    if not os.path.exists(path):
        return attacker_ip, events
    for line in open(path):
        m = re.search(r"([\d.]+)\s+SRC=(\S+)\s+(\S+)", line)
        if not m:
            continue
        ts, src, tag = float(m.group(1)), m.group(2), m.group(3)
        if src and src != "?":
            attacker_ip = src
        if tag in EXPECT and tag not in events:
            events[tag] = ts
    return attacker_ip, events


def operator_ip():
    """Learn the (randomized) operator address from parsed CONNECTs."""
    if not os.path.exists(EVENTS):
        return None
    for line in open(EVENTS):
        m = re.search(r"CONNECT clientid=(op-dashboard\S*)\s+src=([\d.]+)", line)
        if m:
            return m.group(2)
    return None


def main():
    for path, what in ((ALERTS, "IDS alert log"), (TRUTH, "ground-truth log")):
        if not os.path.exists(path):
            sys.stderr.write("analyze.py: %s not found: %s\n" % (what, path))
    if not os.path.exists(TRUTH):
        sys.stderr.write("  copy the attacker's ~/attack_truth.log to this host "
                         "first (student manual, Task G)\n")
    alerts = parse_alerts(ALERTS)
    attacker_ip, events = parse_truth(TRUTH)
    benign = set(BENIGN_IPS)
    op = operator_ip()
    if op:
        benign.add(op)
    if not attacker_ip:
        # fall back: the most common SRC among R1/R2/R3 alerts
        cand = [a["src"] for a in alerts if a["rule"] in ("R1", "R2", "R3")]
        attacker_ip = max(set(cand), key=cand.count) if cand else None

    lines = []
    lines.append("MQTT IDS -- experimental evaluation")
    lines.append("=" * 48)
    lines.append("attacker IP (ground truth): %s" % attacker_ip)
    lines.append("benign IPs: %s" % ", ".join(sorted(benign)))
    lines.append("")

    tp = fn = 0
    lines.append("Per-attack detection and delay:")
    for tag, rule in EXPECT.items():
        if tag not in events:
            lines.append("  %-12s (%s): not executed" % (tag, rule))
            continue
        t0 = events[tag]
        hit = [a for a in alerts if a["rule"] == rule
               and (attacker_ip is None or a["src"] == attacker_ip)
               and a["ts"] >= t0 - 1]
        if hit:
            # the attacker logs an action right after sending it, so the alert
            # can precede the truth entry by a few ms; clamp to zero
            delay = max(0.0, min(a["ts"] for a in hit) - t0)
            tp += 1
            lines.append("  %-12s (%s): DETECTED  delay=%.2fs  alerts=%d" %
                         (tag, rule, delay, len(hit)))
        else:
            fn += 1
            lines.append("  %-12s (%s): MISSED" % (tag, rule))

    fp = sum(1 for a in alerts if a["src"] in benign)
    fp_detail = {}
    for a in alerts:
        if a["src"] in benign:
            fp_detail[a["src"]] = fp_detail.get(a["src"], 0) + 1

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0

    lines.append("")
    lines.append("Confusion matrix (attack = positive):")
    lines.append("  TP=%d  FN=%d  FP=%d" % (tp, fn, fp))
    if fp_detail:
        lines.append("  false positives by benign source: %s" % fp_detail)
    else:
        lines.append("  false positives on benign traffic: none")
    lines.append("")
    lines.append("  Precision = %.3f" % prec)
    lines.append("  Recall    = %.3f" % rec)
    lines.append("  F1        = %.3f" % f1)
    lines.append("")
    lines.append("Total alerts: %d" % len(alerts))
    by_rule = {}
    for a in alerts:
        by_rule[a["rule"]] = by_rule.get(a["rule"], 0) + 1
    lines.append("Alerts by rule: %s" % by_rule)

    report = "\n".join(lines) + "\n"
    with open(REPORT, "w") as f:
        f.write(report)
    print(report)


if __name__ == "__main__":
    main()
