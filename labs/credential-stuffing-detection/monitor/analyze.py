"""
analyze.py - scores the whole pipeline against ground truth.

Reads:
  attempts.log          - every login attempt, including source_label
                           (ground truth: "benign" or "attacker")
  alerts.log             - detector.py's alerts (policy, entity, ts, features)
  mitigate_actions.log   - mitigate.py's block/extend/unblock actions

Computes, per detection policy (naive_ip, account_aware):
  - precision/recall against ground truth (an IP/account is "truly attacker"
    if ANY attacker-labeled event touched it)
  - time-to-detect: seconds between an entity's first attacker-labeled event
    and the first alert raised against it

Computes, for the mitigation layer:
  - how many benign IPs were ever blocked, and for how long (real disruption
    to legitimate users - the number that actually matters for a writeup)
  - how many benign login attempts were rejected with a 429 while blocked
    (observable straight from attempts.log's blocked:true field)
  - how many attacker IPs were blocked, and how much of the attack's own
    traffic got rejected as a result

analyze.py is the ONLY script allowed to read source_label - it exists
specifically to grade the others against the ground truth they must not see.

Run with: python analyze.py [--dir PATH] [--plot]
"""

import argparse
import json
import os
from collections import defaultdict


def load_jsonl(path):
    records = []
    if not os.path.exists(path):
        return records
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def build_ground_truth(attempts):
    """
    Returns (ip_is_attacker, username_is_attacker, ip_first_attacker_ts,
    username_first_attacker_ts). In this simulation an IP is purely one
    label or the other by construction, but this is computed as "touched by
    ANY attacker-labeled event" to stay correct even if that ever changes.
    """
    ip_is_attacker = defaultdict(bool)
    username_is_attacker = defaultdict(bool)
    ip_first_attacker_ts = {}
    username_first_attacker_ts = {}
    all_ips = set()
    all_usernames = set()

    for rec in attempts:
        ip = rec["ip"]
        uname = rec["username"]
        all_ips.add(ip)
        all_usernames.add(uname)
        if rec.get("source_label") == "attacker":
            ip_is_attacker[ip] = True
            username_is_attacker[uname] = True
            ip_first_attacker_ts.setdefault(ip, rec["ts"])
            username_first_attacker_ts.setdefault(uname, rec["ts"])

    return (ip_is_attacker, username_is_attacker,
            ip_first_attacker_ts, username_first_attacker_ts,
            all_ips, all_usernames)


def first_alert_per_entity(alerts, policy):
    first_ts = {}
    for a in alerts:
        if a["policy"] != policy:
            continue
        entity = a["entity"]
        if entity not in first_ts or a["ts"] < first_ts[entity]:
            first_ts[entity] = a["ts"]
    return first_ts


def score_policy(name, all_entities, is_attacker, first_attacker_ts, first_alert_ts):
    tp = fp = fn = tn = 0
    ttds = []
    for entity in all_entities:
        truly_attacker = is_attacker[entity]
        was_detected = entity in first_alert_ts
        if truly_attacker and was_detected:
            tp += 1
            ttds.append(first_alert_ts[entity] - first_attacker_ts[entity])
        elif truly_attacker and not was_detected:
            fn += 1
        elif not truly_attacker and was_detected:
            fp += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else float("nan")
    recall = tp / (tp + fn) if (tp + fn) else float("nan")
    mean_ttd = sum(ttds) / len(ttds) if ttds else None

    print("\n--- {} ---".format(name))
    print("  TP={}  FP={}  FN={}  TN={}".format(tp, fp, fn, tn))
    print("  precision={:.2f}  recall={:.2f}".format(precision, recall)
          if tp + fp and tp + fn else "  precision/recall undefined (no positives)")
    if mean_ttd is not None:
        print("  mean time-to-detect={:.1f}s (n={})".format(mean_ttd, len(ttds)))
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, precision=precision, recall=recall,
                mean_ttd=mean_ttd, ttds=ttds)


def score_mitigation(attempts, actions, ip_is_attacker):
    blocked_benign_ips = set()
    blocked_attacker_ips = set()
    benign_block_seconds = 0.0
    attacker_block_seconds = 0.0

    for a in actions:
        if a["action"] not in ("block", "extend"):
            continue
        ip = a["ip"]
        dur = a.get("duration_s", 0) or 0
        if ip_is_attacker.get(ip):
            blocked_attacker_ips.add(ip)
            attacker_block_seconds += dur
        else:
            blocked_benign_ips.add(ip)
            benign_block_seconds += dur

    # directly observable disruption: benign attempts that got 429'd
    benign_attempts_rejected = sum(
        1 for rec in attempts
        if rec.get("blocked") and rec.get("source_label") == "benign"
    )
    attacker_attempts_rejected = sum(
        1 for rec in attempts
        if rec.get("blocked") and rec.get("source_label") == "attacker"
    )

    print("\n--- mitigation impact ---")
    print(("  benign IPs ever blocked: {} " "(total {:.0f}s of block time)").format(len(blocked_benign_ips), benign_block_seconds))
    print(("  attacker IPs ever blocked: {} " "(total {:.0f}s of block time)").format(len(blocked_attacker_ips), attacker_block_seconds))
    print("  benign login attempts rejected (429) while blocked: {}".format(benign_attempts_rejected))
    print("  attacker attempts rejected (429) while blocked: {}".format(attacker_attempts_rejected))

    return dict(
        blocked_benign_ips=len(blocked_benign_ips),
        blocked_attacker_ips=len(blocked_attacker_ips),
        benign_block_seconds=benign_block_seconds,
        attacker_block_seconds=attacker_block_seconds,
        benign_attempts_rejected=benign_attempts_rejected,
        attacker_attempts_rejected=attacker_attempts_rejected,
    )


LEGIT_PRESERVED_THRESHOLD = 0.80   # benign success rate under defense must stay
                                    # above this for "legitimate traffic preserved"
DETECTABLE_FANOUT = 3              # an attacked account counts toward recall
                                    # only once the attacker actually concentrated
                                    # at least this many distinct sources on it
                                    # (matches the detector's fan-out gate). An
                                    # account whose sprayers mitigation blocked
                                    # before it reached this is not a detection
                                    # failure -- the attack never concentrated on
                                    # it -- so it is excluded from the denominator.
ACCOUNT_RECALL_THRESHOLD = 0.85    # account_aware must detect at least this
                                    # fraction of targeted accounts. Not 1.0: the
                                    # attack is stochastic (an account may draw
                                    # fewer than the fan-out gate's worth of
                                    # sources), and good mitigation blocks sprayer
                                    # IPs mid-campaign, so a few late-targeted
                                    # accounts may never reach the gate. High
                                    # recall, not perfection, is the honest bar.


def write_assessment_summary(out_dir, n_attacker_attempts, benign_attempts,
                             benign_success, naive, account, mit):
    """
    Emits assessment_summary.txt: machine-readable verdict tokens that the
    Labtainers goals/results mechanism checks with simple CONTAINS matches.
    The computation (which needs ground truth) lives here, where it belongs -
    this is the only script allowed to read source_label.
    """
    def safe(x):
        return x if x == x else 0.0  # NaN -> 0.0

    # recall over detectable accounts (robust to mitigation timing); fall back
    # to the plain recall if the detectable set was empty.
    acc_r = safe(account.get("recall_detectable", account["recall"]))
    if account.get("detectable", 0) == 0:
        acc_r = safe(account["recall"])
    naive_r = safe(naive["recall"])
    acc_p = safe(account["precision"])

    def f1(p, r):
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    benign_rate = (benign_success / benign_attempts) if benign_attempts else 0.0

    attack_reached = n_attacker_attempts > 0
    # legitimate accounts actually authenticate during the benign phase
    benign_baseline_works = benign_success > 0
    # account_aware caught a high fraction of targeted accounts (recall) ...
    account_recall_ok = account["tp"] > 0 and acc_r >= ACCOUNT_RECALL_THRESHOLD
    # ... and raised NO false alarm on a legitimate account (precision)
    account_precision_ok = account["tp"] > 0 and account["fp"] == 0
    # the per-IP baseline did strictly worse than account_aware (the point)
    naive_worse = naive_r < acc_r
    mitigation_acted = mit["blocked_attacker_ips"] > 0
    # legitimate traffic preserved = the DEFENSE harmed no legitimate user:
    # mitigation blocked no benign IP and 429'd no benign login attempt. This is
    # the honest measure of availability under defense -- it isolates
    # defense-caused collateral from the benign model's own natural failures
    # (typos, forgot-password episodes), which are not a mitigation problem. The
    # cross-account rule in mitigate.py is what makes zero collateral achievable.
    # (benign_rate / LEGIT_PRESERVED_THRESHOLD are still reported as a metric.)
    legit_preserved = (mit["blocked_benign_ips"] == 0
                       and mit["benign_attempts_rejected"] == 0
                       and benign_success > 0)

    def yn(b):
        return "yes" if b else "no"

    # GOAL_* lines are the auto-graded pass/fail objectives (read by goals.config).
    # METRIC_* lines are reported for the student's experimental write-up.
    # mitigate.py blocks a source only once it is implicated across >= 2 distinct
    # accounts (the cross-account rule), so a legitimate user -- who only ever
    # touches their own account -- is never swept up. BENIGN_IPS_BLOCKED /
    # _ATTEMPTS_REJECTED quantify any such collateral and are expected to be 0.
    lines = [
        "GOAL_ATTACK_REACHED {}".format(yn(attack_reached)),
        "GOAL_BENIGN_BASELINE_WORKS {}".format(yn(benign_baseline_works)),
        "GOAL_ACCOUNT_AWARE_RECALL {}".format(yn(account_recall_ok)),
        "GOAL_ACCOUNT_AWARE_PRECISION {}".format(yn(account_precision_ok)),
        "GOAL_NAIVE_IP_WORSE {}".format(yn(naive_worse)),
        "GOAL_MITIGATION_ACTED {}".format(yn(mitigation_acted)),
        "GOAL_LEGIT_TRAFFIC_PRESERVED {}".format(yn(legit_preserved)),
        "METRIC_ACCOUNT_AWARE_PRECISION {:.2f}".format(acc_p),
        "METRIC_ACCOUNT_AWARE_RECALL {:.2f}".format(acc_r),
        "METRIC_ACCOUNT_AWARE_F1 {:.2f}".format(f1(acc_p, acc_r)),
        "METRIC_NAIVE_IP_RECALL {:.2f}".format(naive_r),
        "METRIC_BENIGN_SUCCESS_RATE {:.2f}".format(benign_rate),
        "METRIC_ATTACKER_IPS_BLOCKED {}".format(mit['blocked_attacker_ips']),
        "METRIC_BENIGN_IPS_BLOCKED {}".format(mit['blocked_benign_ips']),
        "METRIC_BENIGN_ATTEMPTS_REJECTED {}".format(mit['benign_attempts_rejected']),
    ]
    path = os.path.join(out_dir, "assessment_summary.txt")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n[analyze] wrote {}".format(path))
    print("[analyze] assessment verdicts:")
    for ln in lines:
        if ln.startswith("GOAL_"):
            print("    {}".format(ln))


def make_plots(attempts, alerts, out_dir):
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        print("\n[analyze] matplotlib not installed - skipping plots "
              "(pip install matplotlib to enable --plot)")
        return

    t0 = min(rec["ts"] for rec in attempts) if attempts else 0

    # --- timeline: attempts (by label) and alerts (by policy) over time ---
    fig, ax = plt.subplots(figsize=(10, 4))
    for label, color, marker in [("benign", "tab:blue", "."), ("attacker", "tab:red", ".")]:
        xs = [rec["ts"] - t0 for rec in attempts if rec.get("source_label") == label]
        ys = [0.1 if label == "benign" else 0.2] * len(xs)
        ax.scatter(xs, ys, s=8, c=color, marker=marker, label="{} attempts".format(label), alpha=0.5)

    for policy, color, y in [("naive_ip", "tab:orange", 0.4), ("account_aware", "tab:green", 0.5)]:
        xs = [a["ts"] - t0 for a in alerts if a["policy"] == policy]
        ax.scatter(xs, [y] * len(xs), s=30, c=color, marker="x", label="{} alert".format(policy))

    ax.set_yticks([])
    ax.set_xlabel("seconds since run start")
    ax.set_title("Attempt stream and alerts over time")
    ax.legend(loc="upper right", fontsize=8)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "timeline.png"), dpi=120)
    plt.close(fig)

    print("\n[analyze] wrote {}".format(os.path.join(out_dir, 'timeline.png')))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", default=os.path.dirname(os.path.abspath(__file__)),
                         help="directory containing attempts.log / alerts.log / mitigate_actions.log")
    parser.add_argument("--plot", action="store_true", help="also write timeline.png")
    args = parser.parse_args()

    attempts = load_jsonl(os.path.join(args.dir, "attempts.log"))
    alerts = load_jsonl(os.path.join(args.dir, "alerts.log"))
    actions = load_jsonl(os.path.join(args.dir, "mitigate_actions.log"))

    if not attempts:
        print("[analyze] no attempts.log found/empty in {} - nothing to score".format(args.dir))
        return

    (ip_is_attacker, username_is_attacker,
     ip_first_ts, username_first_ts,
     all_ips, all_usernames) = build_ground_truth(attempts)

    print("[analyze] {} attempts, {} alerts, {} mitigation actions".format(len(attempts), len(alerts), len(actions)))
    print(("[analyze] {} distinct IPs ({} attacker-controlled), " "{} distinct accounts ({} ever targeted)").format(len(all_ips), sum(ip_is_attacker.values()), len(all_usernames), sum(username_is_attacker.values())))

    naive_first_alert = first_alert_per_entity(alerts, "naive_ip")
    account_first_alert = first_alert_per_entity(alerts, "account_aware")

    naive = score_policy("naive_ip (per-IP)", all_ips, ip_is_attacker,
                          ip_first_ts, naive_first_alert)
    account = score_policy("account_aware (per-account)", all_usernames,
                           username_is_attacker, username_first_ts, account_first_alert)

    # Recall over DETECTABLE accounts: those the attacker actually hit from
    # >= DETECTABLE_FANOUT distinct sources. This isolates detector quality from
    # mitigation timing (a starved account the defense choked off early is not a
    # detection miss). The detector, once running, fires on every such account.
    acct_attacker_ips = defaultdict(set)
    for rec in attempts:
        if rec.get("source_label") == "attacker":
            acct_attacker_ips[rec["username"]].add(rec["ip"])
    detectable = {u for u, ips in acct_attacker_ips.items()
                  if len(ips) >= DETECTABLE_FANOUT}
    detected = set(account_first_alert.keys())
    tp_d = len(detectable & detected)
    fn_d = len(detectable - detected)
    account["recall_detectable"] = (tp_d / (tp_d + fn_d)) if (tp_d + fn_d) else float("nan")
    account["detectable"] = len(detectable)
    print("  detectable accounts (fan-out>={}): {}  detected: {}  recall_detectable={:.2f}".format(
        DETECTABLE_FANOUT, len(detectable), tp_d,
        account["recall_detectable"] if detectable else float("nan")))

    mit = score_mitigation(attempts, actions, ip_is_attacker)

    n_attacker_attempts = sum(1 for r in attempts if r.get("source_label") == "attacker")
    benign_attempts = sum(1 for r in attempts if r.get("source_label") == "benign")
    benign_success = sum(1 for r in attempts
                         if r.get("source_label") == "benign" and r.get("success"))
    write_assessment_summary(args.dir, n_attacker_attempts, benign_attempts,
                             benign_success, naive, account, mit)

    if args.plot:
        make_plots(attempts, alerts, args.dir)


if __name__ == "__main__":
    main()