#!/usr/bin/python3
"""Trusted pregrade validator: recompute objectives from collected wire evidence."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
if sys.version_info < (3, 7):
    # The stock course grader uses Python 3.6; newer student images use stdlib.
    sys.path.insert(0, str(HERE / "python36"))
spec = importlib.util.spec_from_file_location("reference_core", HERE / "reference_core.py")
core = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = core
spec.loader.exec_module(core)
OBJECTIVES = ("REACHABILITY", "ATTACK", "DETECTION", "DISCRIMINATION", "DEFENSE")
SETTLE = 6


def load_case(folder, policy, expected_port=None, expected_seed=None):
    manifest = json.loads((folder / "manifest.json").read_text())
    quality = json.loads((folder / "capture-stats.json").read_text())
    port = int(manifest["instance"]["port"])
    if expected_port is not None and port != expected_port:
        raise ValueError("Evidence uses the wrong individualized service port")
    if expected_seed is not None and int(manifest["instance"]["workload_seed"]) != expected_seed:
        raise ValueError("Evidence belongs to a different individualized workload")
    if manifest["seed"] != int(manifest["instance"]["workload_seed"]) + 9000:
        raise ValueError("Assessment requires its independent instance-derived seed")
    if manifest.get("status") != "valid" or quality.get("capture_complete") is not True or quality.get("kernel_drops") != 0:
        raise ValueError("Missing/incomplete/lossy evidence")
    pcap = folder / "traffic.pcap"
    if hashlib.sha256(pcap.read_bytes()).hexdigest() != manifest["pcap_sha256"]:
        raise ValueError("Packet evidence hash mismatch")
    if manifest["model"] != policy:
        raise ValueError("Run did not use the fixed assessment model")
    detector = core.Detector(port=port, rate_threshold=policy["rate"],
        unresolved_threshold=policy["unresolved"], baseline_rate_threshold=policy["baseline_rate"])
    attack = core.Detector(port=port, rate_threshold=policy["rate"],
        unresolved_threshold=policy["unresolved"], baseline_rate_threshold=policy["baseline_rate"])
    for packet in core.read_pcap(pcap):
        detector.feed(packet)
        if packet.src == "10.77.1.10" or packet.dst == "10.77.1.10":
            attack.feed(packet)
    whole = detector.finish(quality["ended"])
    if whole["tcp_packets"] != quality["captured_packets"]:
        raise ValueError("PCAP count differs from capture metadata")
    attacked = attack.finish(quality["ended"])
    requests = [json.loads(line) for line in (folder / "requests.jsonl").read_text().splitlines()]
    events = [json.loads(line) for line in (folder / "live-events.jsonl").read_text().splitlines()]
    return manifest, whole["cohorts"], attacked["cohorts"], requests, events


def defense_checks(manifest, requests, attack_syns, legitimate_burst):
    """Judge outage and recovery around the last attack SYN that reached the server side."""
    onset, end = manifest["attack_started"], manifest["attack_ended"]
    if not attack_syns:
        raise ValueError("No attack SYN reached the server-side network")
    last = max(attack_syns)

    def served(begin, stop):
        rows = [bool(r["success"]) for r in requests if begin <= r["started"] < stop]
        return len(rows), (sum(rows) / len(rows) if rows else 0)
    # The queue fills within half a second. After a block it needs a few seconds to drain.
    normal, outage, recovery = served(0, onset), served(onset + .5, last), served(last + SETTLE, end)
    checks = {
        "legitimate_burst_served": bool(legitimate_burst) and normal[0] >= 100 and normal[1] >= .95,
        "outage_observed": outage[0] >= 4 and outage[1] <= .5,
        "attack_stopped_reaching_server": last <= onset + 10 and end - last >= 10,
        "attack_packets_dropped": manifest["blocked_syn_packets"] >= 100,
        "service_recovered_during_attack": recovery[0] >= 10 and recovery[1] >= .95}
    return checks, {"normal": normal, "outage": outage, "recovery": recovery, "block_delay_s": last - onset}


def assess(root, expected_port=None, expected_seed=None):
    policy = json.loads((HERE / "assessment-model.json").read_text())
    outcomes = {key: False for key in OBJECTIVES}
    details = {}
    try:
        m, rows, _, requests, _ = load_case(root / "baseline", policy, expected_port, expected_seed)
        if m["syn_rate"] != 0 or m["pattern"] != "steady":
            raise ValueError("Reachability case must be a steady benign baseline")
        first = requests[:20]
        completed = sum(row["C"] for row in rows if row["mature"])
        outcomes["REACHABILITY"] = len(first) == 20 and sum(bool(r["success"]) for r in first) >= 19 and completed >= 19
        details["reachability"] = {"first20_successes": sum(bool(r["success"]) for r in first),
                                   "captured_completions": completed}
    except Exception as error:
        details["reachability_error"] = str(error)
    try:
        m, rows, attack_rows, _, events = load_case(root / "mixed", policy, expected_port, expected_seed)
        if m["syn_rate"] != 200 or m["pattern"] != "steady":
            raise ValueError("Detection case must use independent 200 SYN/s mixed traffic")
        mature_attack = [row for row in attack_rows if row["mature"]]
        n, c, x, sa = (sum(row[k] for row in mature_attack) for k in ("N", "C", "X", "synack"))
        unresolved = (n - c - x) / n if n else 0
        outcomes["ATTACK"] = n >= 100 and sa >= 100 and unresolved >= .8
        onset, end = m["attack_started"], m["attack_ended"]
        positives = [r for r in rows if r["mature"] and r["start"] >= onset + 1
                     and r["start"] + 1 <= end - 1]
        recall = sum(r["handshake_alert"] for r in positives) / len(positives) if positives else 0
        live_alerts = [e for e in events if e["rule"] == "handshake" and e["alert"]
                       and onset <= e["emitted_at"] <= onset + 5
                       and e["emitted_at"] >= e["available_at"]
                       and e["emitted_at"] - e["available_at"] <= 1]
        # Wire-based classifier must independently support the claimed alert cohort.
        matching = {r["start"] for r in rows if r["handshake_alert"]}
        live_alerts = [e for e in live_alerts if e["cohort"] in matching]
        outcomes["DETECTION"] = outcomes["ATTACK"] and recall >= .9 and bool(live_alerts)
        details["attack"] = {"N": n, "C": c, "X": x, "synack": sa, "unresolved_fraction": unresolved}
        details["detection"] = {"recall": recall, "positive_cohorts": len(positives),
                                "live_delay": min(e["emitted_at"] for e in live_alerts) - onset if live_alerts else None}
    except Exception as error:
        details["mixed_error"] = str(error)
    try:
        m, rows, _, _, _ = load_case(root / "burst", policy, expected_port, expected_seed)
        if m["syn_rate"] != 0 or m["pattern"] != "burst":
            raise ValueError("Discrimination evidence must be legitimate burst traffic")
        benign = [r for r in rows if r["mature"] and r["start"] >= m["trial_started"]
                  and r["start"] + 1 <= m["trial_ended"]]
        fp = sum(r["handshake_alert"] for r in benign)
        fpr = fp / len(benign) if benign else 1
        high_volume = any(r["N"] >= policy["rate"] and r["C"] >= .9 * r["N"] for r in benign)
        outcomes["DISCRIMINATION"] = len(benign) >= 100 and fpr <= .05 and high_volume
        details["discrimination"] = {"benign_cohorts": len(benign), "false_alerts": fp,
                                     "FPR": fpr, "completed_high_volume_cohort": high_volume}
    except Exception as error:
        details["burst_error"] = str(error)
    try:
        folder = root / "defense"
        m, rows, _, requests, _ = load_case(folder, policy, expected_port, expected_seed)
        if m.get("case") != "defense" or m["kernel_settings"].get("net.ipv4.tcp_syncookies") != "0":
            raise ValueError("Defense case must use the defense trial with SYN cookies off")
        attack_syns, client_acks = [], []
        for packet in core.read_pcap(folder / "traffic.pcap"):
            if packet.src == "10.77.1.10" and packet.flags & (core.SYN | core.ACK) == core.SYN:
                attack_syns.append(packet.time)
            elif packet.src == "10.77.1.20" and packet.payload:
                client_acks.append(packet.time)
        burst = any(r["N"] >= policy["rate"] and r["C"] >= .9 * r["N"]
                    and r["start"] + 1 <= m["attack_started"] for r in rows)
        checks, measured = defense_checks(m, requests, attack_syns, burst)
        # Claimed recovery must also appear as client data on the server-side wire.
        checks["recovery_on_wire"] = sum(
            max(attack_syns) + SETTLE <= t < m["attack_ended"] for t in client_acks) >= 10
        outcomes["DEFENSE"] = all(checks.values())
        details["defense"] = {"checks": checks, **measured}
    except Exception as error:
        details["defense_error"] = str(error)
    return outcomes, details


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: validate_evidence.py collected-monitor-home")
    home = Path(sys.argv[1])
    result = home / ".local/result"
    result.mkdir(parents=True, exist_ok=True)
    expected_port = os.environ.get("LABTAINER_HTTP_PORT")
    expected_seed = os.environ.get("LABTAINER_WORKLOAD_SEED")
    outcomes, details = assess(result / "assessment",
        int(expected_port) if expected_port else None,
        int(expected_seed) if expected_seed else None)
    (result / "assessment.out").write_text("".join(
        key + (" PASS\n" if outcomes[key] else " FAIL\n") for key in OBJECTIVES))
    (result / "assessment-details.json").write_text(json.dumps(details, indent=2) + "\n")
    print((result / "assessment.out").read_text(), end="")


if __name__ == "__main__":
    main()

