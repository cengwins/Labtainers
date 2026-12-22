#!/usr/bin/env python3
import argparse
import configparser
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def load_conf(path):
    parser = configparser.ConfigParser()
    conf = {}
    loaded = parser.read(path, encoding='utf-8')
    if loaded and parser.has_section('detector'):
        conf = dict(parser['detector'])
    return conf


def main():
    conf = load_conf(os.path.join(HERE, 'detector.conf'))
    ap = argparse.ArgumentParser()
    ap.add_argument('--stats', default=os.path.join(HERE, 'detector_stats.csv'))
    ap.add_argument('--attacker', default=conf.get('attacker_ip', '172.25.10.20'),
                    help='ground-truth covert source address')
    args = ap.parse_args()

    if not os.path.exists(args.stats):
        print(f'No stats file at {args.stats} -- run the detector first.')
        return

    tp = fp = tn = fn = 0
    delays = []
    rows = []
    with open(args.stats) as f:
        for row in csv.DictReader(f):
            covert = (row['src'] == args.attacker)
            flagged = (row['flagged'] == '1')
            if covert and flagged:
                tp += 1
                if row['detect_delay']:
                    delays.append(float(row['detect_delay']))
            elif covert and not flagged:
                fn += 1
            elif not covert and flagged:
                fp += 1
            else:
                tn += 1
            rows.append(row)

    print(f'=== Per-connection results ({len(rows)} connections) ===')
    print(f'{"src":<16} {"sport":<6} {"dst":<16} {"dport":<6} {"segs":>7} {"anom":>6} {"ratio":>6} {"flag":>5}')
    for r in rows:
        print(f'{r["src"]:<16} {r["sport"]:<6} {r["dst"]:<16} {r["dport"]:<6} {r["total"]:>7} {r["anomalous"]:>6} {r["ratio"]:>6} {r["flagged"]:>5}')

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    print(f'\n=== Confusion matrix (ground truth: covert = src {args.attacker}) ===')
    print(f'TP={tp}  FP={fp}  TN={tn}  FN={fn}')
    print(f'Precision = {precision:.3f}   Recall = {recall:.3f}   F1 = {f1:.3f}')
    if delays:
        print(f'Detection delay: min={min(delays):.2f}s  mean={sum(delays) / len(delays):.2f}s  max={max(delays):.2f}s')
    else:
        print('Detection delay: (no covert connection was flagged)')


if __name__ == '__main__':
    main()
