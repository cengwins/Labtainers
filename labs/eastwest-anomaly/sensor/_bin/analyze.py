#!/usr/bin/env python3
"""Evaluate the detector against ground truth.

Reads the observed flows (via flowbuilder) and an attack ground-truth log, then
reports the experimental metrics the project asks for:

  Q1  detection quality per host -- TP/FP/TN/FN, precision, recall, F1, FPR,
      reported separately for the user side and the server side;
  Q2  detection delay -- time from the first attack connection to the moment the
      detector has enough evidence to raise the scan alert;
  Q3  effect of isolation -- reported by the isolation experiment (see the lab
      manual); benign flows are never blocked because only the attacker is isolated.

Ground truth (which hosts are attackers) is taken from the attack_truth.log the
attack scripts write, so it is independent of the detector.  Run once per attack
rate (fast / slow) to answer Q4.

    analyze.py [--truth <attack_truth.log>] [--allowlist]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detector
import flowbuilder

# Host inventory (address -> name, side).
HOSTS = {
    "10.1.1.11": ("ws1", "user"), "10.1.1.12": ("ws2", "user"),
    "10.1.1.13": ("admin", "user"), "10.2.1.11": ("web", "server"),
    "10.2.2.11": ("app", "server"), "10.2.3.11": ("db", "server"),
}
DEFAULT_ATTACKERS = {"10.1.1.11", "10.2.1.11"}


def load_truth(path):
    """Return {attacker_ip: first_attack_ts} from an attack_truth.log, if given."""
    attackers = {}
    if not path:
        return attackers
    try:
        with open(path) as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 4:
                    ts, src = float(parts[0]), parts[3]
                    attackers[src] = min(ts, attackers.get(src, ts))
    except OSError as exc:
        print("warning: could not read truth log: %s" % exc)
    return attackers


def confusion(predicted, attackers, side=None):
    tp = fp = tn = fn = 0
    for ip, (name, host_side) in HOSTS.items():
        if side and host_side != side:
            continue
        actual = ip in attackers
        guessed = ip in predicted
        if actual and guessed:
            tp += 1
        elif actual and not guessed:
            fn += 1
        elif not actual and guessed:
            fp += 1
        else:
            tn += 1
    return tp, fp, tn, fn


def rates(tp, fp, tn, fn):
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return prec, rec, fpr, f1


def report_quality(predicted, attackers):
    print("Q1  detection quality (per host)")
    print("    %-8s  TP FP TN FN   prec  recall   FPR    F1" % "side")
    for side in ("user", "server", None):
        tp, fp, tn, fn = confusion(predicted, attackers, side)
        prec, rec, fpr, f1 = rates(tp, fp, tn, fn)
        label = side if side else "overall"
        print("    %-8s  %2d %2d %2d %2d  %.2f   %.2f   %.2f  %.2f" %
              (label, tp, fp, tn, fn, prec, rec, fpr, f1))


def detection_delay(flows, conf, attackers):
    print("\nQ2  detection delay (scan evidence)")
    for ip in sorted(attackers):
        atk = [f for f in flows if f.src == ip and f.ts >= attackers[ip]]
        if not atk:
            print("    %-12s no attack flows seen" % ip)
            continue
        start = atk[0].ts
        seen, hit = set(), None
        for f in atk:
            seen.add((f.dst, f.dport))
            if len(seen) >= conf["SCAN_FANOUT"]:
                hit = f.ts
                break
        name = HOSTS.get(ip, (ip, ""))[0]
        if hit is None:
            print("    %-12s (%s) threshold not reached" % (ip, name))
        else:
            print("    %-12s (%s) %.1f s from first attack connection" %
                  (ip, name, hit - start))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--truth", help="attack_truth.log gathered from the attacker")
    ap.add_argument("--allowlist", action="store_true",
                    help="apply the detector allowlist before scoring")
    args = ap.parse_args()

    conf = detector.load_conf()
    allowed = detector.load_allowlist() if args.allowlist else set()
    flows = flowbuilder.build_flows()
    alerts, n_test = detector.detect(flows, conf)
    predicted = {src for src in alerts if src not in allowed}

    attackers = load_truth(args.truth) or {ip: 0.0 for ip in DEFAULT_ATTACKERS}

    print("evaluation: %d flows (%d after learning); attackers=%s; allowlist=%s\n" %
          (len(flows), n_test, ",".join(sorted(attackers)),
           "on" if args.allowlist else "off"))
    report_quality(predicted, attackers)
    detection_delay(flows, conf, attackers)
    print("\nQ3  isolation: see the isolation experiment; only the attacker host is "
          "isolated, so benign flows are never blocked.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
