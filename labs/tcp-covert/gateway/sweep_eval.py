#!/usr/bin/env python3
"""
sweep_eval.py  --  quantitative evaluation of the detector across attack rates
                   (student code; deterministic, no network required)

Answers the experiment questions from the proposal:
  * Does the detector separate the covert connection from benign traffic?
  * How quickly is it detected (detection delay)?
  * If the attacker lowers the covert rate (raises stego_period) to look less
    unusual, does accuracy degrade, and at what rate does it slip under the
    threshold?

It drives the SAME decision logic the live detector uses (covert_features) over
traffic the SAME sender logic produces (covert_channel), so the numbers reflect
the student's real code -- it just feeds it synthetic flows instead of a NIC, so
the whole sweep is reproducible with one command and no root.

Output: a CSV (default experiments/sweep_results.csv) and a printed table of
stego_period, anomaly density, precision, recall, F1 and mean detection delay.
"""
import argparse
import collections
import csv
import os
import random

import covert_channel as cc
import covert_features as cf

HERE = os.path.dirname(os.path.abspath(__file__))


def load_conf(path):
    conf = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.split('#', 1)[0].strip()
                if '=' in line:
                    k, v = line.split('=', 1)
                    conf[k.strip()] = v.strip()
    except FileNotFoundError:
        pass
    return conf


def covert_segments(secret, field, redundancy, stego_period, seg_delay):
    """Yield (tcp_header, t_seconds) for one covert connection."""
    values = cc.encode(secret, field, redundancy=redundancy)
    t = 0.0
    for v in values:
        for _ in range(stego_period - 1):
            yield {'flag_urg': 0, 'urg_ptr': 0, 'reserved': 0, 'flag_psh': 1}, t
            t += seg_delay
        h = {'flag_urg': 0, 'urg_ptr': 0, 'reserved': 0, 'flag_psh': 1}
        field.embed(h, v)
        yield h, t
        t += seg_delay


def benign_segments(n, seg_delay):
    """Yield (tcp_header, t) for one benign connection of n conformant segments."""
    t = 0.0
    for _ in range(n):
        yield {'flag_urg': 0, 'urg_ptr': 0, 'reserved': 0, 'flag_psh': 1}, t
        t += seg_delay


def run_connection(segments, decider, threshold, window):
    """Replicate the detector's per-connection sliding-window decision.
    Returns (flagged, detect_delay_or_None)."""
    win = collections.deque()
    first_ts = None
    for tcp, t in segments:
        if first_ts is None:
            first_ts = t
        feats = cf.extract(tcp)
        if decider.is_anomalous(feats):
            win.append(t)
            while win and win[0] < t - window:
                win.popleft()
            if len(win) >= threshold:
                return True, t - first_ts
    return False, None


def main():
    conf = load_conf(os.path.join(HERE, 'detector.conf'))
    ap = argparse.ArgumentParser()
    ap.add_argument('--threshold', type=int,
                    default=int(conf.get('threshold', 15)) if conf.get('threshold', '').isdigit() else 15)
    ap.add_argument('--window', type=float, default=float(conf.get('window', 10)))
    ap.add_argument('--field', type=int, default=0)
    ap.add_argument('--redundancy', type=int, default=5)
    ap.add_argument('--seg-delay', type=float, default=0.02)
    ap.add_argument('--periods', default='1,2,4,8,16,32,48,64,96')
    ap.add_argument('--covert-trials', type=int, default=20)
    ap.add_argument('--benign-trials', type=int, default=40)
    ap.add_argument('--benign-segs', type=int, default=40)
    ap.add_argument('--out', default=os.path.join(HERE, 'experiments', 'sweep_results.csv'))
    args = ap.parse_args()

    random.seed(20251221)
    field = cc.field_by_id(args.field)
    features = [f.strip() for f in conf.get('features', 'urg,reserved').split(',')]
    decider = cf.Decision(features, args.threshold, args.window)
    periods = [int(x) for x in args.periods.split(',')]

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    rows = []
    print('threshold=%d window=%.0fs field=%s' % (args.threshold, args.window, field.name))
    print('%-7s %-9s %4s %4s %4s %4s %9s %7s %6s %10s'
          % ('period', 'density', 'TP', 'FP', 'TN', 'FN', 'precision', 'recall', 'F1', 'delay(s)'))
    for p in periods:
        tp = fp = tn = fn = 0
        delays = []
        density = 1.0 / p
        # covert connections (ground truth: covert)
        for _ in range(args.covert_trials):
            secret = ('%012x' % random.randrange(16 ** 12)).encode()
            flagged, delay = run_connection(
                covert_segments(secret, field, args.redundancy, p, args.seg_delay),
                decider, args.threshold, args.window)
            if flagged:
                tp += 1
                delays.append(delay)
            else:
                fn += 1
        # benign connections (ground truth: legitimate)
        for _ in range(args.benign_trials):
            flagged, _ = run_connection(
                benign_segments(args.benign_segs, args.seg_delay),
                decider, args.threshold, args.window)
            if flagged:
                fp += 1
            else:
                tn += 1
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        mean_delay = sum(delays) / len(delays) if delays else float('nan')
        print('%-7d %-9.3f %4d %4d %4d %4d %9.3f %7.3f %6.3f %10.2f'
              % (p, density, tp, fp, tn, fn, precision, recall, f1, mean_delay))
        rows.append([p, '%.4f' % density, tp, fp, tn, fn,
                     '%.3f' % precision, '%.3f' % recall, '%.3f' % f1,
                     ('%.3f' % mean_delay) if delays else ''])

    with open(args.out, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['stego_period', 'anomaly_density', 'TP', 'FP', 'TN', 'FN',
                    'precision', 'recall', 'f1', 'mean_detect_delay_s'])
        w.writerows(rows)
    print('\nWrote %s' % args.out)


if __name__ == '__main__':
    main()
