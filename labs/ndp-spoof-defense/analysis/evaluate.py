#!/usr/bin/env python3
"""Quantitative evaluation of a native Labtainers NDP experiment archive."""

import argparse
import ipaddress
import csv
import json
import re
import sys
import tempfile
from pathlib import Path

import instructor_report


def analyze_client(path, attacker_mac=None):
    with path.open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    if not rows:
        raise ValueError(f"No HTTP measurements in {path}")
    if not all("result" in row and "http_code" in row and "latency_ms" in row for row in rows):
        raise ValueError(f"Missing required HTTP columns in {path}")

    successes = [row for row in rows if row["result"] == "OK" and row["http_code"] == "200"]
    latencies = [float(row["latency_ms"]) for row in successes if row["latency_ms"].strip()]
    poisoned = sum(row.get("neighbor_mac", "").lower() == attacker_mac.lower() for row in rows) if attacker_mac else None
    return {
        "requests": len(rows),
        "successful": len(successes),
        "failed": len(rows) - len(successes),
        "success_rate_percent": round(100 * len(successes) / len(rows), 2),
        "attacker_mac_observations": poisoned,
        "mean_success_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
    }


def analyze_scenario(root, name, grader):
    folder = root / name
    result = {"scenario": name}
    if name != "mac-change":
        attacker_mac, sent, captured = grader.attack(root, name)
        result["attack"] = {
            "advertised_mac": attacker_mac,
            "sent_log_entries": sent,
            "valid_packets_captured_at_attacker_ingress": captured,
        }
    else:
        attacker_mac = None
        result["mac_change"] = {
            "old_mac": (folder / "old_mac.txt").read_text().strip(),
            "new_mac": (folder / "new_mac.txt").read_text().strip(),
        }

    result["clients"] = {
        client: analyze_client(folder / f"{client}.csv", attacker_mac)
        for client in ("client1", "client2")
    }
    if name == "detect":
        result["firewall"] = {
            "unauthorized_detected_and_accepted": grader.counter(root, name, "unauthorized", "NDP_DETECT ", "accept"),
            "authorized_accepted": grader.counter(root, name, "authorized", verdict="accept"),
        }
    elif name in ("defended", "mac-change"):
        result["firewall"] = {
            "unauthorized_dropped": grader.counter(root, name, "unauthorized", "NDP_DROP ", "drop"),
            "authorized_accepted": grader.counter(root, name, "authorized", verdict="accept"),
        }
    else:
        result["firewall"] = {"mode": "off"}
    return result


def evaluate(root, grader):
    results = {
        name: analyze_scenario(root, name, grader)
        for name in ("targeted", "detect", "defended", "mac-change")
    }
    baseline = results["targeted"]["clients"]["client1"]
    defended = results["defended"]["clients"]["client1"]
    captured = results["defended"]["attack"]["valid_packets_captured_at_attacker_ingress"]
    dropped = results["defended"]["firewall"]["unauthorized_dropped"]
    return {
        "scenarios": results,
        "comparison": {
            "victim_success_rate_improvement_percentage_points": round(defended["success_rate_percent"] - baseline["success_rate_percent"], 2),
            "victim_failures_targeted": baseline["failed"],
            "victim_failures_defended": defended["failed"],
            "defended_unauthorized_dropped_per_captured_packet": round(dropped / captured, 4) if captured else None,
        },
        "interpretation_limits": [
            "These values describe an individual recorded run, not repeated-trial statistics.",
            "The firewall counts packets at its forwarding hook, while PCAP counts frames on the ingress link; counters and captures are distinct observations.",
            "HTTP latency here describes successful requests only; it is not a controlled measurement of firewall overhead.",
            "This evidence alone is not a labeled confusion-matrix study and does not establish precision, recall, or F1.",
        ],
    }


def _firewall_rule_counter(text, *, ingress, verdict, prefix=None):
    matches = []
    for line in text.splitlines():
        if 'icmpv6 type nd-neighbor-advert' not in line:
            continue
        if ingress == 'unauthorized' and 'iifname != ' not in line:
            continue
        if ingress == 'authorized' and not re.search(r'\biifname\s+"[^"]+"', line):
            continue
        if prefix and f'log prefix "{prefix}"' not in line:
            continue
        if not line.strip().endswith(verdict):
            continue
        m = re.search(r'\bcounter packets (\d+)\b', line)
        if m:
            matches.append(int(m.group(1)))
    if len(matches) != 1:
        raise ValueError(f'Expected one {ingress} {verdict} counter, found {len(matches)}')
    return matches[0]


def classification_trial(root, grader):
    manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
    if manifest.get('mode') != 'enforce':
        raise ValueError('Classification run must use enforce mode')
    target = ipaddress.IPv6Address(manifest['target_ipv6'])
    attacker_mac = manifest['attacker_mac'].lower()
    server_mac = manifest['server_mac'].lower()
    if attacker_mac == server_mac:
        raise ValueError('Legitimate and attacker MAC addresses must differ')
    count_expected = manifest['intended_packets_per_class']
    if not isinstance(count_expected, int) or count_expected < 1:
        raise ValueError('Invalid intended packet count')

    capture = {}
    for role in ('attacker', 'server', 'victim'):
        pcap = root / (role + '.pcap')
        if not pcap.is_file():
            raise ValueError('Missing classification capture: ' + str(pcap))
        frames = list(grader.pcap_frames(pcap))
        capture[role] = {
            'malicious': sum(grader.valid_na(f, target, attacker_mac) for f in frames),
            'legitimate': sum(grader.valid_na(f, target, server_mac) for f in frames),
        }

    if capture['attacker']['legitimate'] or capture['server']['malicious']:
        raise ValueError('Cross-class traffic on ingress capture; attribution invalid')
    if capture['attacker']['malicious'] != count_expected or capture['server']['legitimate'] != count_expected:
        raise ValueError(f'Ingress capture does not match intended count {count_expected}: {capture}')
    malware = capture['attacker']['malicious']
    benign = capture['server']['legitimate']
    forwarded_bad = capture['victim']['malicious']
    forwarded_good = capture['victim']['legitimate']
    if forwarded_bad > malware or forwarded_good > benign:
        raise ValueError('More matching forwarded NAs than ingress arrivals')

    tp = malware - forwarded_bad
    fn = forwarded_bad
    fp = benign - forwarded_good
    tn = forwarded_good

    firewall = (root / 'firewall.txt').read_text(encoding='utf-8')
    drop = _firewall_rule_counter(firewall, ingress='unauthorized', verdict='drop', prefix='NDP_DROP ')
    accept = _firewall_rule_counter(firewall, ingress='authorized', verdict='accept')
    if drop != tp or accept != tn:
        raise ValueError(f'Counter/capture mismatch (possible loss or background traffic): '
                         f'drop={drop} expected={tp}, accept={accept} expected={tn}')

    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None
    fpr = fp / (fp + tn) if fp + tn else None
    return {
        'intended_packets_per_class': count_expected,
        'ingress_captures': capture,
        'firewall_counters': {'unauthorized_dropped': drop, 'authorized_accepted': accept},
        'TP': tp, 'FP': fp, 'TN': tn, 'FN': fn,
        'precision': precision, 'recall': recall, 'f1': f1,
        'false_positive_rate': fpr,
    }


def classification_results(folder, grader):
    paths = sorted(p for p in folder.glob('trial-*') if p.is_dir())
    if not paths:
        raise ValueError(f'No trial-* directories found in {folder}')
    trials = []
    for path in paths:
        entry = classification_trial(path, grader)
        entry['trial'] = path.name
        trials.append(entry)
    tp = sum(t['TP'] for t in trials)
    fp = sum(t['FP'] for t in trials)
    tn = sum(t['TN'] for t in trials)
    fn = sum(t['FN'] for t in trials)
    summary = {
        'TP': tp, 'FP': fp, 'TN': tn, 'FN': fn,
        'precision': tp / (tp + fp) if tp + fp else None,
        'recall': tp / (tp + fn) if tp + fn else None,
        'f1': 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
        'false_positive_rate': fp / (fp + tn) if fp + tn else None,
    }
    from statistics import mean, stdev
    variability = {}
    for metric in ('precision', 'recall', 'f1', 'false_positive_rate'):
        values = [t[metric] for t in trials if t[metric] is not None]
        variability[metric] = {
            'mean': mean(values) if values else None,
            'sample_stddev': stdev(values) if len(values) >= 2 else None,
        }
    return {
        'definition': 'Positive = unauthorized forged NA for the protected Server identity; positive decision = dropped at switch. Negative = authorized legitimate Server NA; negative decision = forwarded.',
        'attribution': 'Ingress PCAPs on independent switch ports and egress PCAP on the victim-facing port, cross-checked with nftables counters.',
        'trial_count': len(trials), 'trials': trials, 'aggregate': summary, 'repeatability': variability,
        'limitations': [
            'Counts apply only to two injected NA traffic classes, one protected identity and the tested bridge topology.',
            'This is enforcement classification, not timing-based detection latency or throughput overhead.',
            'The experiment does not test forgery from a compromised authorized port.',
            'Unexplained packet loss or counter mismatches cause evaluation to fail instead of being attributed to the classifier.',
        ],
    }

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--archive", type=Path, help="Specific Labtainers .lab archive (default: newest)")
    source.add_argument("--evidence", type=Path, help="Already assembled evidence directory (legacy option)")
    parser.add_argument("--json", type=Path, help="Save evaluation as JSON in addition to printing it")
    parser.add_argument("--classification-dir", type=Path, help="Optional controlled NA classification trials on the VM host")
    args = parser.parse_args(argv)
    try:
        grader = instructor_report.grader_module()
        if args.evidence is not None:
            output = evaluate(args.evidence, grader)
            output["source"] = str(args.evidence)
        else:
            archive = args.archive or instructor_report.latest_archive()
            with tempfile.TemporaryDirectory(prefix="ndp-evaluation-") as temp:
                inventory = instructor_report.collect_archive(archive, Path(temp))
                if inventory["missing"]:
                    raise ValueError("Archive missing evidence: " + ", ".join(inventory["missing"]))
                output = evaluate(Path(temp), grader)
                output["source"] = str(archive)
                output["archive_inventory"] = inventory
        if args.classification_dir is not None:
            output["classification"] = classification_results(args.classification_dir, grader)
        formatted = json.dumps(output, indent=2)
        print(formatted)
        if args.json is not None:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(formatted + "\n", encoding="utf-8")
        return 0
    except (OSError, ValueError, KeyError, TypeError, IndexError, RuntimeError) as exc:
        print(f"EVALUATION ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
