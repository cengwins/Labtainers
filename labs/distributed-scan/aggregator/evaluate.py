#!/usr/bin/env python3
"""Evaluate local per-host sensors vs. the central aggregator against ground
truth and report confusion matrices, precision/recall/F1, detection delay,
probes blocked after mitigation, and MGMT_LAN event volume.

Usage:
  ./evaluate.py [--since SECONDS] [--attackers IP,IP,...] [--benign IP,IP,...]
  ./evaluate.py --events events.jsonl --alerts alerts.jsonl --json
"""
import argparse
import calendar
import importlib.util
import json
import os
import re
import sys
import time
from collections import defaultdict, deque

DEFAULT_EVENTS = '/var/log/aggregator/events.jsonl'
DEFAULT_ALERTS = '/var/log/aggregator/alerts.jsonl'
DEFAULT_ATTACKERS = ['203.0.113.11', '203.0.113.12', '203.0.113.13']

# Mirrors sensor.py LocalDetector parameters
LOCAL_WINDOW = 60.0
LOCAL_THRESHOLD = 8

SENSOR_ALERT_RE = re.compile(
    r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ALERT (\S+) scan from (\d+\.\d+\.\d+\.\d+):'
)
BLOCK_LOG_RE = re.compile(
    r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (BLOCK|RESET)(?: (\d+\.\d+\.\d+\.\d+))?'
)


def parse_ts(text, utc=False):
    tm = time.strptime(text, '%Y-%m-%d %H:%M:%S')
    return float(calendar.timegm(tm) if utc else time.mktime(tm))


def load_events(path, start_ts=None, end_ts=None):
    events = []
    raw_bytes = 0
    with open(path) as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            ev = json.loads(stripped)
            ts = float(ev['ts'])
            if start_ts is not None and ts < start_ts:
                continue
            if end_ts is not None and ts > end_ts:
                continue
            events.append(ev)
            raw_bytes += len(stripped.encode('utf-8'))
    events.sort(key=lambda e: float(e['ts']))
    return events, raw_bytes


def load_central_alerts(path, start_ts=None, end_ts=None):
    alerts = []
    if not path or not os.path.exists(path):
        return alerts
    with open(path) as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            al = json.loads(stripped)
            ts = float(al['ts'])
            if start_ts is not None and ts < start_ts:
                continue
            if end_ts is not None and ts > end_ts:
                continue
            alerts.append(al)
    alerts.sort(key=lambda a: float(a['ts']))
    return alerts


def load_local_alert_logs(paths, start_ts=None, end_ts=None, utc=False):
    """Load 1-second-resolution sensor alerts.log files. Keeps any entry whose
    integer second [S, S+1) overlaps [start_ts, end_ts] so sub-second
    refinement can filter accurately afterward."""
    alerts = []
    for path in paths:
        if not os.path.exists(path):
            raise FileNotFoundError('Local alert log not found: %s' % path)
        with open(path) as f:
            for line in f:
                m = SENSOR_ALERT_RE.match(line.strip())
                if not m:
                    continue
                ts = parse_ts(m.group(1), utc=utc)
                if start_ts is not None and ts + 1.0 <= start_ts:
                    continue
                if end_ts is not None and ts > end_ts:
                    continue
                alerts.append({
                    'ts': ts, 'sensor': m.group(2), 'src': m.group(3),
                    'refined': False,
                })
    alerts.sort(key=lambda a: a['ts'])
    return alerts


def load_blocks_log(path, start_ts=None, end_ts=None, utc=False):
    """Replay router blocks.log up to end_ts and return the
    earliest active BLOCK timestamp per IP during [start_ts, end_ts]."""
    if not os.path.exists(path):
        raise FileNotFoundError('Router blocks log not found: %s' % path)
    active = {}
    blocks = {}
    entered_window = (start_ts is None)
    with open(path) as f:
        for line in f:
            m = BLOCK_LOG_RE.match(line.strip())
            if not m:
                continue
            ts = parse_ts(m.group(1), utc=utc)
            if end_ts is not None and ts > end_ts:
                break
            if not entered_window and ts + 1.0 > start_ts:
                entered_window = True
                for ip, bts in active.items():
                    blocks.setdefault(ip, bts)
            action, ip = m.group(2), m.group(3)
            if action == 'RESET':
                active.clear()
            elif action == 'BLOCK' and ip:
                active.setdefault(ip, ts)
                if entered_window:
                    blocks.setdefault(ip, ts)
    if not entered_window:
        for ip, bts in active.items():
            blocks.setdefault(ip, bts)
    return blocks


def simulate_local_alerts(events, window=LOCAL_WINDOW, threshold=LOCAL_THRESHOLD):
    """Reproduce sensor.py's per-host LocalDetector over an event stream."""
    seen = defaultdict(deque)  # (sensor, src) -> deque[(ts, dport)]
    alerted = {}  # (sensor, src) -> last alert ts
    alerts = []
    for ev in events:
        ts = float(ev['ts'])
        key = (ev['sensor'], ev['src'])
        q = seen[key]
        q.append((ts, int(ev['dport'])))
        while q and q[0][0] < ts - window:
            q.popleft()
        distinct = len({p for _, p in q})
        if distinct >= threshold and alerted.get(key, -1e18) < ts - window:
            alerted[key] = ts
            alerts.append({
                'ts': ts,
                'sensor': ev['sensor'],
                'src': ev['src'],
                'reason': '%d ports in %ds on %s' % (distinct, int(window), ev['sensor']),
            })
    return alerts


def refine_local_alert_timestamps(local_alerts, events, start_ts=None, end_ts=None):
    """Snap 1-second-resolution alerts.log entries to the exact triggering
    event timestamp when the corresponding LocalDetector trigger falls in the
    same integer second [S, S+1), then filter accurately by [start_ts, end_ts]."""
    sim_by_key = defaultdict(list)
    for al in simulate_local_alerts(events):
        sim_by_key[(al['sensor'], al['src'])].append(al['ts'])
    refined = []
    for al in local_alerts:
        ts = al['ts']
        cands = [t for t in sim_by_key.get((al['sensor'], al['src']), ())
                 if ts <= t < ts + 1.0]
        entry = {'ts': cands[0] if cands else ts,
                 'sensor': al['sensor'], 'src': al['src']}
        if cands:
            if start_ts is not None and entry['ts'] < start_ts:
                continue
            if end_ts is not None and entry['ts'] > end_ts:
                continue
        else:
            if start_ts is not None and entry['ts'] + 1.0 <= start_ts:
                continue
            if end_ts is not None and entry['ts'] > end_ts:
                continue
        refined.append(entry)
    refined.sort(key=lambda a: a['ts'])
    return refined


def replay_central_alerts(events, aggregator_py=None):
    candidates = [aggregator_py] if aggregator_py else [
        '/usr/local/bin/aggregator.py',
        '/lab/aggregator.py',
        os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     '_system/usr/local/bin/aggregator.py'),
    ]
    mod_path = next((p for p in candidates if p and os.path.isfile(p)), None)
    if not mod_path:
        raise FileNotFoundError('Could not locate aggregator.py for --replay')
    spec = importlib.util.spec_from_file_location('aggregator_mod', mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    det = mod.CentralDetector()
    alerts = []
    for ev in events:
        alerts.extend(det.update(ev))
    return alerts


def score_detector(events, alerts, attackers, benign, blocks=None,
                   block_latency=0.0, expected_probes=None):
    first_probe = {}
    attack_events_by_src = defaultdict(list)
    for ev in events:
        src = ev['src']
        ts = float(ev['ts'])
        if src not in first_probe or ts < first_probe[src]:
            first_probe[src] = ts
        if src in attackers:
            attack_events_by_src[src].append(ts)

    first_alert = {}
    for al in alerts:
        src = al['src']
        ts = float(al['ts'])
        # Ignore stale alerts that predate this source's first probe in the window
        if src in first_probe and ts < first_probe[src] - 1.0:
            continue
        if src not in first_alert or ts < first_alert[src]:
            first_alert[src] = ts

    flagged = set(first_alert.keys())
    tp = len(flagged & attackers)
    fp = len(flagged & benign)
    fn = len(attackers - flagged)
    tn = len(benign - flagged)

    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else None
    if (tp + fp + fn) > 0:
        f1 = (2.0 * tp) / (2.0 * tp + fp + fn)
    else:
        f1 = None
    fpr = fp / (fp + tn) if (fp + tn) > 0 else None

    delays = []
    for src in sorted(flagged & attackers):
        if src in first_probe:
            delays.append(max(0.0, first_alert[src] - first_probe[src]))
    mean_delay = sum(delays) / len(delays) if delays else None
    max_delay = max(delays) if delays else None

    observed_attack_probes = sum(len(v) for v in attack_events_by_src.values())
    leaked_after_block = None
    if blocks is not None:
        mitigation_mode = 'measured'
        leaked_after_block = sum(
            1 for src, ts_list in attack_events_by_src.items()
            if src in blocks
            for ts in ts_list if ts >= blocks[src] + 1.0
        )
        if expected_probes is not None:
            total_probes = expected_probes
            if set(blocks.keys()) & attackers:
                blocked_probes = max(0, expected_probes - observed_attack_probes)
            else:
                blocked_probes = 0
            blocked_pct = (100.0 * blocked_probes / total_probes) if total_probes > 0 else 0.0
        else:
            # Dropped packets never reach sensors/events.jsonl, so total probes
            # dropped cannot be computed without --expected-probes.
            total_probes = observed_attack_probes
            blocked_probes = None
            blocked_pct = None
    else:
        mitigation_mode = 'projected'
        total_probes = expected_probes if expected_probes is not None else observed_attack_probes
        blocked_probes = sum(
            1 for src, ts_list in attack_events_by_src.items()
            if src in first_alert
            for ts in ts_list if ts > first_alert[src] + block_latency
        )
        blocked_pct = (100.0 * blocked_probes / total_probes) if total_probes > 0 else 0.0

    result = {
        'tp': tp,
        'fp': fp,
        'tn': tn,
        'fn': fn,
        'precision': precision,
        'recall': recall,
        'f1': f1,
        'fpr': fpr,
        'mean_delay_s': mean_delay,
        'max_delay_s': max_delay,
        'probes_blocked': blocked_probes,
        'total_attack_probes': total_probes,
        'probes_blocked_pct': blocked_pct,
        'mitigation_mode': mitigation_mode,
        'flagged_sources': sorted(flagged),
        'alert_count': len(alerts),
    }
    if leaked_after_block is not None:
        result['leaked_after_block'] = leaked_after_block
    return result


def evaluate(events, raw_bytes, local_alerts, central_alerts, attackers, benign=None,
             blocks=None, block_latency=0.0, expected_probes=None):
    observed_sources = {ev['src'] for ev in events}
    attackers = set(attackers)
    if benign is None:
        benign = observed_sources - attackers
    else:
        benign = set(benign)

    if events:
        t_min = float(events[0]['ts'])
        t_max = float(events[-1]['ts'])
        duration = max(t_max - t_min, 1e-6)
    else:
        duration = 0.0

    attack_ev_count = sum(1 for ev in events if ev['src'] in attackers)
    benign_ev_count = len(events) - attack_ev_count

    # Do not pass live-drop expected_probes into local's projected calculation
    # when router blocking truncated events.jsonl.
    local_expected = None if blocks is not None else expected_probes

    return {
        'ground_truth': {
            'attackers': sorted(attackers),
            'benign': sorted(benign),
        },
        'mgmt_lan': {
            'total_events': len(events),
            'attack_events': attack_ev_count,
            'benign_events': benign_ev_count,
            'total_bytes': raw_bytes,
            'duration_s': round(duration, 2),
            'events_per_s': round(len(events) / duration, 3) if duration > 0 else 0.0,
            'bytes_per_s': round(raw_bytes / duration, 1) if duration > 0 else 0.0,
        },
        'local': score_detector(events, local_alerts, attackers, benign,
                                block_latency=block_latency,
                                expected_probes=local_expected),
        'central': score_detector(events, central_alerts, attackers, benign,
                                  blocks=blocks, block_latency=block_latency,
                                  expected_probes=expected_probes),
    }


def fmt_opt(val, fmt='%.2f'):
    return 'N/A' if val is None else (fmt % val)


def print_report(res):
    print('Ground truth: attackers=%s  benign=%s' % (
        ','.join(res['ground_truth']['attackers']) or '-',
        ','.join(res['ground_truth']['benign']) or '-',
    ))
    print()
    hdr = '%-8s %3s %3s %3s %3s %6s %6s %6s %9s %27s' % (
        'Detector', 'TP', 'FP', 'TN', 'FN', 'Prec', 'Rec', 'F1',
        'Delay(s)', 'Probes Blocked (mode)',
    )
    print(hdr)
    print('-' * len(hdr))
    for name in ('local', 'central'):
        d = res[name]
        if d['probes_blocked'] is None:
            blk = 'N/A (%s, need --expected)' % d['mitigation_mode']
        else:
            blk = '%d/%d (%.1f%%, %s)' % (
                d['probes_blocked'], d['total_attack_probes'],
                d['probes_blocked_pct'], d['mitigation_mode'],
            )
        print('%-8s %3d %3d %3d %3d %6s %6s %6s %9s %27s' % (
            name, d['tp'], d['fp'], d['tn'], d['fn'],
            fmt_opt(d['precision']), fmt_opt(d['recall']), fmt_opt(d['f1']),
            fmt_opt(d['mean_delay_s'], '%.1f'), blk,
        ))
    m = res['mgmt_lan']
    print()
    print('MGMT_LAN volume: %d events (%d attack, %d benign), %d bytes (%.2f KiB) '
          'over %.1fs (%.2f ev/s, %.1f B/s)' % (
              m['total_events'], m['attack_events'], m['benign_events'],
              m['total_bytes'], m['total_bytes'] / 1024.0,
              m['duration_s'], m['events_per_s'], m['bytes_per_s'],
          ))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--events', default=DEFAULT_EVENTS,
                    help='path to aggregator events.jsonl')
    ap.add_argument('--alerts', default=DEFAULT_ALERTS,
                    help='path to aggregator alerts.jsonl (ignored with --replay)')
    ap.add_argument('--local-alerts', nargs='+', default=None,
                    help='paths to sensor alerts.log files (default: replay LocalDetector)')
    ap.add_argument('--blocks-log', default=None,
                    help='optional router blocks.log path for measured mitigation timing')
    ap.add_argument('--replay', action='store_true',
                    help='replay events through CentralDetector instead of reading alerts.jsonl')
    ap.add_argument('--aggregator-py', default=None,
                    help='explicit path to aggregator.py for --replay')
    ap.add_argument('--attackers', default=','.join(DEFAULT_ATTACKERS),
                    help='comma-separated ground-truth attacker IPs')
    ap.add_argument('--benign', default=None,
                    help='comma-separated benign IPs (default: all other observed sources)')
    ap.add_argument('--since', type=float, default=None,
                    help='only include events from the last SECONDS')
    ap.add_argument('--start', type=float, default=None,
                    help='filter start UNIX timestamp (inclusive)')
    ap.add_argument('--end', type=float, default=None,
                    help='filter end UNIX timestamp (inclusive)')
    ap.add_argument('--block-latency', type=float, default=0.0,
                    help='assumed seconds from alert to router block when projected')
    ap.add_argument('--expected-probes', type=int, default=None,
                    help='expected total attack probes when live blocking dropped probes')
    ap.add_argument('--utc-logs', action='store_true',
                    help='parse sensor/router text log timestamps as UTC')
    ap.add_argument('--json', action='store_true', dest='as_json',
                    help='print metrics as JSON')
    ap.add_argument('--json-out', default=None,
                    help='write metrics JSON to PATH')
    args = ap.parse_args()

    start_ts = args.start
    if args.since is not None:
        start_ts = time.time() - args.since

    events, raw_bytes = load_events(args.events, start_ts=start_ts, end_ts=args.end)
    attackers = [x.strip() for x in args.attackers.split(',') if x.strip()]
    if args.benign is not None:
        benign = [x.strip() for x in args.benign.split(',') if x.strip()]
    else:
        benign = None

    try:
        if args.local_alerts is not None:
            raw_local = load_local_alert_logs(args.local_alerts, start_ts=start_ts,
                                              end_ts=args.end, utc=args.utc_logs)
            local_alerts = refine_local_alert_timestamps(
                raw_local, events, start_ts=start_ts, end_ts=args.end
            )
        else:
            local_alerts = simulate_local_alerts(events)

        if args.replay:
            central_alerts = replay_central_alerts(events, aggregator_py=args.aggregator_py)
        else:
            central_alerts = load_central_alerts(args.alerts, start_ts=start_ts, end_ts=args.end)

        if args.blocks_log is not None:
            blk_end = args.end
            if blk_end is None and events:
                blk_end = float(events[-1]['ts']) + 1.0
            blocks = load_blocks_log(args.blocks_log, start_ts=start_ts,
                                     end_ts=blk_end, utc=args.utc_logs)
        else:
            blocks = None
    except FileNotFoundError as e:
        sys.stderr.write('error: %s\n' % e)
        sys.exit(2)

    res = evaluate(events, raw_bytes, local_alerts, central_alerts, attackers,
                   benign=benign, blocks=blocks, block_latency=args.block_latency,
                   expected_probes=args.expected_probes)

    if args.json_out:
        with open(args.json_out, 'w') as out:
            json.dump(res, out, indent=2)
            out.write('\n')

    if args.as_json:
        print(json.dumps(res, indent=2))
    else:
        print_report(res)


if __name__ == '__main__':
    main()
