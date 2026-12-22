#!/usr/bin/env python3
import argparse
import collections
import csv
import os
import random

import covert_channel as cc
import covert_features as cf

HERE = os.path.dirname(os.path.abspath(__file__))

def load_conf(path):
    parser = configparser.ConfigParser(allow_unnamed_section=True)
    conf = {}
    loaded = parser.read(path, encoding="utf-8")
    if loaded:
        if parser.has_section('detector'):
            conf = dict(parser['detector'])
    return conf

def covert_segments(secret, field, redundancy, stego_period, seg_delay):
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
    t = 0.0
    for _ in range(n):
        yield {'flag_urg': 0, 'urg_ptr': 0, 'reserved': 0, 'flag_psh': 1}, t
        t += seg_delay


def run_connection(segments, decider, threshold, window):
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
    print(f"threshold={args.threshold} window={args.window}s field={field.name}")
    print(f"{'period':>7s} {'density':>9s} {'TP':4s} {'FP':4s} {'TN':4s} {'FN':4s} {'precision':9s} {'recall':7s} {'F1':6s} {'delay(s)':10s}")
    for p in periods:
        tp = fp = tn = fn = 0
        delays = []
        density = 1.0 / p
        # covert connections (ground truth: covert)
        for _ in range(args.covert_trials):
            secret = (f"{random.randrange(16 ** 12):012x}").encode()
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
        print(f"{p:>7d} {density:<9.3f} {tp:4d} {fp:4d} {tn:4d} {fn:4d} {precision:9.3f} {recall:7.3} {f1:6.3f} {mean_delay:10.2f}")
        rows.append([p, f"{density:.4f}", tp, fp, tn, fn,
                     f"{precision:.3f}", f"{recall:.3f}", f"{f1:.3f}",
                     (f"{mean_delay:.3f}") if delays else ''])

    with open(args.out, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['stego_period', 'anomaly_density', 'TP', 'FP', 'TN', 'FN',
                    'precision', 'recall', 'f1', 'mean_detect_delay_s'])
        w.writerows(rows)
    print(f"\nWrote {args.out}")


if __name__ == '__main__':
    main()
