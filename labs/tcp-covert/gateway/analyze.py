#!/usr/bin/env python3
import argparse
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--stats', default=os.path.join(HERE, 'detector_stats.csv'))
    ap.add_argument('--attacker', default='172.25.10.20',
                    help='ground-truth covert source address')
    args = ap.parse_args()

    if not os.path.exists(args.stats):
        print('No stats file at %s -- run the detector first.' % args.stats)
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

    print(f'=== Per-connection results ({len(rows):d} connections) ===')
    print(f'{"src":<16s} {"sport":<6s} {"dst":<16s} {"dport":<6s} {"segs":7s} {"anom":6s} {"ratio":6s} {"flag":5s}')
    for r in rows:
        print(f'{r["src"]:<16s} {r["sport"]:<6s} {r["dst"]:<16s} {r["dport"]:<6s} {r["total"]:7s} {r["anomalous"]:6s} {r["ratio"]:6s} {r["flagged"]:5s}')

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    print(f'\n=== Confusion matrix (ground truth: covert = src {args.attacker}) ===')
    print(f'TP={tp:d}  FP={fp:d}  TN={tn:d}  FN={fn:d}')
    print(f'Precision = {precision:.3f}   Recall = {recall:.3f}   F1 = {f1:.3f}')
    if delays:
        print(f'Detection delay: min={min(delays):.2f}s  mean={sum(delays) / len(delays):.2f}s  max={max(delays):.2f}s')
    else:
        print(f'Detection delay: (no covert connection was flagged)')


if __name__ == '__main__':
    main()
