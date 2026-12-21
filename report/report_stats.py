#!/usr/bin/env python3
"""
Extra numbers for the technical report, computed from the recorded runs in
labs/slow-scan/tests/evaluation with the lab's own detector.py:

    python3 report/report_stats.py

1. Traffic per run type: attempts, failure share and distinct ports per source.
2. Benign activities: outcome counts per activity, from the client's logs.
3. False alerts of the long-window variant: when, how many ports, failure share.
4. Blocking what-if: a block of the alerted source at the alert time.
5. Threshold sweep over the parameterized range 10-14.
"""
import csv
import os
import statistics
import sys
from collections import Counter, defaultdict

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.join(HERE, '..', 'labs', 'slow-scan')
DATA = os.path.join(LAB, 'tests', 'evaluation')
sys.path.insert(0, os.path.join(LAB, 'victim', '_system', 'usr', 'bin'))
import detector  # type: ignore  # noqa: E402

ATTACKER, CLIENT = '172.20.0.10', '172.20.0.20'
OPEN_SCAN_PORTS = {22}  # the only open port in the scanned range 20-35
BLOCK_SECONDS = 600
DETECTORS = {
    'baseline': dict(mode='baseline'),
    'long-window': dict(mode='proposed', fail_ratio=0),
    'proposed': dict(mode='proposed'),
}


def runs():
    with open(os.path.join(DATA, 'runs.csv'), newline='') as f:
        return list(csv.DictReader(f))


def events(run):
    with open(os.path.join(DATA, run['run'] + '.conn'), encoding='utf-8') as f:
        return [e for e in (detector.parse_line(line) for line in f) if e]


def replay(evs, threshold, options):
    state = detector.new_state(threshold=threshold, **options)
    return [a for a in (detector.update(state, e) for e in evs) if a]


def group_name(run):
    return 'benign' if run['label'] == 'benign' else 'scan %s s' % run['delay']


def traffic():
    print('== 1. Traffic per run type (sum over the runs of each type)')
    stats = defaultdict(lambda: defaultdict(list))
    for run in runs():
        evs = events(run)
        for src, name in ((ATTACKER, 'attacker'), (CLIENT, 'client')):
            mine = [e for e in evs if e.src == src]
            if not mine:
                continue
            # the failure share that the proposed detector evaluates at each of the source's attempts
            peak = max(sum(x.failed for x in inside) / len(inside)
                       for inside in ([x for x in mine if e.t - 600 < x.t <= e.t] for e in mine))
            g = stats[group_name(run)][name]
            g.append((len(mine), sum(e.failed for e in mine), len({e.dport for e in mine}),
                      max(e.t for e in evs) - min(e.t for e in evs), peak))
    for group, by_src in stats.items():
        for src, rows in by_src.items():
            n = sum(r[0] for r in rows)
            failed = sum(r[1] for r in rows)
            print('%-10s %-8s runs=%d attempts=%d (per run %.0f) failed=%.1f%% distinct ports per run=%s '
                  'run length=%.0f-%.0f s peak failed share in a 600 s window=%.1f%%'
                  % (group, src, len(rows), n, n / len(rows), 100 * failed / n, sorted({r[2] for r in rows}),
                     min(r[3] for r in rows), max(r[3] for r in rows), 100 * max(r[4] for r in rows)))


def activities():
    print('\n== 2. Benign activities (all 20 client logs)')
    outcome = defaultdict(Counter)
    for run in runs():
        with open(os.path.join(DATA, run['run'] + '.benign'), encoding='utf-8') as f:
            for line in f:
                fields = dict(p.split('=', 1) for p in line.split()[1:] if '=' in p)
                outcome[fields['activity']][fields['result']] += 1
    for activity, counts in outcome.items():
        total = sum(counts.values())
        print('%-8s actions=%4d OK=%5.1f%% %s' % (activity, total, 100 * counts['OK'] / total, dict(counts)))
    total = sum(sum(c.values()) for c in outcome.values())
    ok = sum(c['OK'] for c in outcome.values())
    print('all      actions=%4d OK=%5.1f%%' % (total, 100 * ok / total))


def false_alerts():
    print('\n== 3. Client alerts of the long-window variant (threshold 12)')
    for run in runs():
        evs = events(run)
        start = min(e.t for e in evs)
        for a in replay(evs, 12, DETECTORS['long-window']):
            if a.src == CLIENT:
                print('%-16s alert after %4.0f s of client traffic: ports=%d attempts=%d fail=%.2f' % (
                    run['run'], a.t - start, a.ports, a.attempts, a.fail))


def what_if():
    print('\n== 4. Blocking what-if: drop the alerted source from the alert on, for %d s' % BLOCK_SECONDS)
    table = defaultdict(lambda: defaultdict(list))
    for run in runs():
        evs = events(run)
        for name, options in DETECTORS.items():
            first = {}
            for a in replay(evs, 12, options):
                first.setdefault(a.src, a.t)
            row = table[group_name(run)][name]
            attacker = [e for e in evs if e.src == ATTACKER]
            if attacker:
                t = first.get(ATTACKER)
                # An attempt in the alert's own second was already answered: blocked means strictly later.
                blocked = [e for e in attacker if t is not None and t < e.t <= t + BLOCK_SECONDS]
                learned = {e.dport for e in attacker if e.result == 'OK' and e.dport in OPEN_SCAN_PORTS
                           and (t is None or e.t <= t)}
                row.append(('attacker', len(attacker), len(blocked), len(learned)))
            t = first.get(CLIENT)
            client = [e for e in evs if e.src == CLIENT]
            lost = [e for e in client if t is not None and t < e.t <= t + BLOCK_SECONDS]
            row.append(('client', len(client), len(lost), None))
    for group, by_det in table.items():
        for name, rows in by_det.items():
            att = [r for r in rows if r[0] == 'attacker']
            cli = [r for r in rows if r[0] == 'client']
            text = '%-10s %-12s' % (group, name)
            if att:
                text += ' attacker probes blocked=%d/%d (%.0f%%) open port found before block in %d/%d runs' % (
                    sum(r[2] for r in att), sum(r[1] for r in att),
                    100 * sum(r[2] for r in att) / sum(r[1] for r in att), sum(r[3] for r in att), len(att))
            text += ' | client connections blocked=%d/%d (%.1f%%)' % (
                sum(r[2] for r in cli), sum(r[1] for r in cli), 100 * sum(r[2] for r in cli) / sum(r[1] for r in cli))
            print(text)


def sweep():
    print('\n== 5. Threshold sweep (detection rate on scan runs / false-positive rate on benign runs)')
    all_runs = [(run, events(run)) for run in runs()]
    for threshold in range(10, 15):
        for name, options in DETECTORS.items():
            det = defaultdict(list)
            fp = []
            delays = defaultdict(list)
            for run, evs in all_runs:
                alerts = replay(evs, threshold, options)
                if run['label'] == 'scan':
                    hit = [a for a in alerts if a.src == ATTACKER]
                    det[run['delay']].append(bool(hit))
                    if hit:
                        first = min(e.t for e in evs if e.src == ATTACKER)
                        delays[run['delay']].append(hit[0].t - first)
                else:
                    fp.append(any(a.src == CLIENT for a in alerts))
            cells = ['%ss %d/5 (%s s)' % (d, sum(det[d]), '%.0f' % statistics.mean(delays[d]) if delays[d] else '-')
                     for d in sorted(det, key=float)]
            print('T=%d %-12s %s | FP %d/5' % (threshold, name, '  '.join(cells), sum(fp)))


def monitor_accuracy():
    """Ground truth: what scan.py and benign_traffic.py report for each of their connections."""
    print('\n== 6. Monitor accuracy against the senders\' own logs')
    expected = {'open': 'OK', 'closed': 'FAIL', 'filtered': 'TIMEOUT'}
    probes = agree = 0
    client_actions = client_lines = client_agree = 0
    for run in runs():
        evs = events(run)
        if run['label'] == 'scan':
            seen = {e.dport: e.result for e in evs if e.src == ATTACKER}
            with open(os.path.join(DATA, run['run'] + '.scan'), encoding='utf-8') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4 and parts[1] == 'port':
                        probes += 1
                        agree += seen.get(int(parts[2])) == expected[parts[3]]
        sent = Counter()
        with open(os.path.join(DATA, run['run'] + '.benign'), encoding='utf-8') as f:
            for line in f:
                fields = dict(p.split('=', 1) for p in line.split()[1:] if '=' in p)
                sent[(int(fields['port']), fields['result'])] += 1
        logged = Counter((e.dport, e.result) for e in evs if e.src == CLIENT)
        client_actions += sum(sent.values())
        client_lines += sum(logged.values())
        client_agree += sum((sent & logged).values())
    print('attacker probes: %d, monitor line with the same outcome: %d' % (probes, agree))
    print('client actions: %d, client lines in conn.log: %d, matching port and outcome: %d'
          % (client_actions, client_lines, client_agree))


def window_series(run, src, value, window):
    """Per-second value of one source's trailing window, reduced to the points where it changes."""
    evs = [e for e in events(dict(run=run)) if e.src == src]
    t0, t1 = min(e.t for e in evs), max(e.t for e in evs)
    points, last = [], None
    for second in range(int(t1 - t0) + 1):
        now = t0 + second
        inside = [e for e in evs if now - window < e.t <= now]
        current = value(inside)
        if current != last:
            points.append((second, current))
            last = current
    points.append((int(t1 - t0), last))
    return ' '.join('(%d,%g)' % point for point in points)


def figure_data():
    """pgfplots coordinates for the window figure of the report (const plot)."""
    print('\n== 7. Figure data: (seconds since the source\'s first attempt, value)')
    ports = lambda inside: len({e.dport for e in inside})  # noqa: E731
    failed = lambda inside: round(100 * sum(e.failed for e in inside) / len(inside)) if inside else 0  # noqa: E731
    for run, src in (('scan_10s_seed1', ATTACKER), ('benign_seed1', CLIENT)):
        for window in (60, 600):
            print('%s %s ports W=%d: %s' % (run, src, window, window_series(run, src, ports, window)))
        print('%s %s failed%% W=600: %s' % (run, src, window_series(run, src, failed, 600)))


if __name__ == '__main__':
    if sys.argv[1:] == ['--figure']:
        figure_data()
        sys.exit()
    monitor_accuracy()
    traffic()
    activities()
    false_alerts()
    what_if()
    sweep()
