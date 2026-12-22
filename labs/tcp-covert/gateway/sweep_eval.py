#!/usr/bin/env python3
import argparse
import collections
import configparser
import csv
import os
import random

import covert_channel as cc
import covert_features as cf
import rl_env

HERE = os.path.dirname(os.path.abspath(__file__))


def load_conf(path):
    parser = configparser.ConfigParser()
    conf = {}
    loaded = parser.read(path, encoding='utf-8')
    if loaded and parser.has_section('detector'):
        conf = dict(parser['detector'])
    return conf


def run_connection(segments, decider, window, eval_stride=4):
    win = collections.deque()
    first_ts = None
    seen = 0
    for w, t, _ in segments:
        if first_ts is None:
            first_ts = t
        win.append((t, w))
        while win and win[0][0] < t - window:
            win.popleft()
        seen += 1
        if len(win) < decider.min_segs:
            continue
        if seen % eval_stride != 0:
            continue
        feats = cf.extract_window_features([x for _, x in win])
        action, _ = decider.decide(feats, len(win), mitigate=True)
        if action in (1, 2):
            return True, t - first_ts
    return False, None


def main():
    conf = load_conf(os.path.join(HERE, 'detector.conf'))
    ap = argparse.ArgumentParser()
    ap.add_argument('--threshold', type=int,
                    default=int(conf['threshold']) if conf.get('threshold', '').isdigit() else 40)
    ap.add_argument('--min-segs', type=int, default=int(conf.get('min_segs', 12)))
    ap.add_argument('--window', type=float, default=float(conf.get('window', 10)))
    ap.add_argument('--field', type=int, default=0, help='0=win_lsb4 1=win_lsb2 2=win_lsb1')
    ap.add_argument('--redundancy', type=int, default=2)
    ap.add_argument('--seg-delay', type=float, default=0.02)
    ap.add_argument('--periods', default='1,2,4,8,16,32')
    ap.add_argument('--covert-trials', type=int, default=20)
    ap.add_argument('--benign-trials', type=int, default=40)
    ap.add_argument('--benign-segs', type=int, default=64)
    ap.add_argument('--policy', default='')
    ap.add_argument('--out', default=os.path.join(HERE, 'experiments', 'sweep_results.csv'))
    args = ap.parse_args()

    rng = random.Random(20251221)
    field = cc.field_by_id(args.field)
    policy = cf.load_policy(args.policy) if args.policy and os.path.isfile(args.policy) else None
    decider = cf.Decision(args.threshold, args.window, min_segs=args.min_segs, policy=policy)
    periods = [int(x) for x in args.periods.split(',')]

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    rows = []
    mode = f'rl({args.policy})' if policy is not None else f'threshold={args.threshold}'
    print(f'{mode} min_segs={args.min_segs} window={args.window:.0f}s field={field.name}')
    print(f'{"period":<7} {"density":<9} {"TP":>4} {"FP":>4} {"TN":>4} {"FN":>4} {"precision":>9} {"recall":>7} {"F1":>6} {"delay(s)":>10}')
    for p in periods:
        tp = fp = tn = fn = 0
        delays = []
        density = 1.0 / p
        for _ in range(args.covert_trials):
            segs = rl_env.generate_covert_flow(
                rng, field, redundancy=args.redundancy,
                stego_period=p, seg_delay=args.seg_delay)
            flagged, delay = run_connection(segs, decider, args.window)
            if flagged:
                tp += 1
                delays.append(delay)
            else:
                fn += 1
        for _ in range(args.benign_trials):
            segs = rl_env.generate_benign_flow(rng, n_segs=args.benign_segs, seg_delay=args.seg_delay)
            flagged, _ = run_connection(segs, decider, args.window)
            if flagged:
                fp += 1
            else:
                tn += 1
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        mean_delay = sum(delays) / len(delays) if delays else float('nan')
        print(f'{p:<7} {density:<9.3f} {tp:>4} {fp:>4} {tn:>4} {fn:>4} {precision:>9.3f} {recall:>7.3f} {f1:>6.3f} {mean_delay:>10.2f}')
        rows.append([p, f'{density:.4f}', tp, fp, tn, fn,
                     f'{precision:.3f}', f'{recall:.3f}', f'{f1:.3f}',
                     f'{mean_delay:.3f}' if delays else ''])

    with open(args.out, 'w', newline='') as f:
        w = csv.writer(f, lineterminator='\n')
        w.writerow(['stego_period', 'anomaly_density', 'TP', 'FP', 'TN', 'FN',
                    'precision', 'recall', 'f1', 'mean_detect_delay_s'])
        w.writerows(rows)
    print(f'\nWrote {args.out}')


if __name__ == '__main__':
    main()
