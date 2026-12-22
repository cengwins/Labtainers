#!/usr/bin/env python3
"""
analyze.py  --  score a live detector run against ground truth (student code)

Reads the per-connection stats the detector writes (detector_stats.csv) and,
given the known covert source address (ground truth for the experiment),
computes the confusion matrix and the derived security metrics.

Ground truth: a connection is "covert" iff its source is the attacker host.
Every other connection (the benign host's HTTP requests) is legitimate.

  ./analyze.py                       # uses detector_stats.csv, attacker=172.25.10.20
  ./analyze.py --attacker 172.25.10.20 --stats detector_stats.csv
"""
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

    print('=== Per-connection results (%d connections) ===' % len(rows))
    print('%-16s %-6s %-16s %-6s %7s %6s %6s %5s'
          % ('src', 'sport', 'dst', 'dport', 'segs', 'anom', 'ratio', 'flag'))
    for r in rows:
        print('%-16s %-6s %-16s %-6s %7s %6s %6s %5s'
              % (r['src'], r['sport'], r['dst'], r['dport'],
                 r['total'], r['anomalous'], r['ratio'], r['flagged']))

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    print('\n=== Confusion matrix (ground truth: covert = src %s) ===' % args.attacker)
    print('TP=%d  FP=%d  TN=%d  FN=%d' % (tp, fp, tn, fn))
    print('Precision = %.3f   Recall = %.3f   F1 = %.3f' % (precision, recall, f1))
    if delays:
        print('Detection delay: min=%.2fs  mean=%.2fs  max=%.2fs'
              % (min(delays), sum(delays) / len(delays), max(delays)))
    else:
        print('Detection delay: (no covert connection was flagged)')


if __name__ == '__main__':
    main()
