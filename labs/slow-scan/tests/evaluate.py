#!/usr/bin/env python3
"""
Metrics for the experimental evaluation (proposal, section 6).

Replays every run recorded by record_runs.sh through the lab's own detector.py
and compares the alerts with the run's label:

    python3 labs/slow-scan/tests/evaluate.py <directory> [--threshold 12]

All detectors see identical input:

  baseline     60 s window
  long-window  600 s window without the failure-rate condition. Not part of the
               lab: it shows what that condition contributes.
  proposed     600 s window, and at least 70 % of the attempts failed

Metrics:

  detection rate       scan runs in which the attacker was flagged / scan runs
  false-positive rate  benign runs in which the client was flagged / benign runs
  detection delay      from the attacker's first probe to the first alert on it
                       (conn.log has whole seconds, so +-1 s)

Prints Markdown tables and writes the result of every run to <directory>/results.csv.
"""
import argparse
import csv
import os
import statistics
import sys
sys.dont_write_bytecode = True  # no __pycache__ next to lab scripts: it would end up in the image

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'victim', '_system', 'usr', 'bin'))
import detector  # type: ignore  # noqa: E402

ATTACKER, CLIENT = '172.20.0.10', '172.20.0.20'
DETECTORS = {
    'baseline': dict(mode='baseline'),
    'long-window': dict(mode='proposed', fail_ratio=0),
    'proposed': dict(mode='proposed'),
}
FIELDS = ['run', 'label', 'delay', 'seed', 'detector', 'attacker_flagged', 'client_flagged', 'detection_delay']


def read_events(path):
    with open(path, encoding='utf-8') as log:
        lines = [line for line in log if line.strip()]
    events = [detector.parse_line(line) for line in lines]
    if None in events:
        raise ValueError('%s: not a conn.log line: %r' % (path, lines[events.index(None)]))
    return events


def check_run(run, events, threshold):
    """A recording that does not match its label would silently distort the metrics."""
    if not any(event.src == CLIENT for event in events):
        raise ValueError('%s: no client traffic' % run['run'])
    ports = len({event.dport for event in events if event.src == ATTACKER})
    if run['label'] == 'benign' and ports:
        raise ValueError('%s: benign run with attacker traffic' % run['run'])
    if run['label'] == 'scan' and ports < threshold:
        raise ValueError('%s: the scan reached %d ports, below the threshold of %d' % (run['run'], ports, threshold))


def evaluate_run(run, events, threshold):
    """One result row per detector."""
    rows = []
    for name, options in DETECTORS.items():
        state = detector.new_state(threshold=threshold, **options)
        alerts = [alert for alert in (detector.update(state, event) for event in events) if alert]
        caught = [alert.t for alert in alerts if alert.src == ATTACKER]
        first_probe = min((event.t for event in events if event.src == ATTACKER), default=None)
        rows.append(dict(run, detector=name, attacker_flagged=bool(caught),
                         client_flagged=any(alert.src == CLIENT for alert in alerts),
                         detection_delay=int(caught[0] - first_probe) if caught else None))
    return rows


def load(directory, threshold):
    with open(os.path.join(directory, 'runs.csv'), newline='') as runs_file:
        runs = list(csv.DictReader(runs_file))
    if not runs:
        raise ValueError('%s/runs.csv lists no runs' % directory)
    rows = []
    for run in runs:
        if run['label'] not in ('scan', 'benign'):
            raise ValueError('%s: unknown label %r' % (run['run'], run['label']))
        events = read_events(os.path.join(directory, run['run'] + '.conn'))
        check_run(run, events, threshold)
        rows += evaluate_run(run, events, threshold)
    return rows


def rate(rows, flag):
    if not rows:
        return 'no runs'
    hits = sum(row[flag] for row in rows)
    return '%d/%d (%.0f%%)' % (hits, len(rows), 100 * hits / len(rows))


def delays(rows):
    values = [row['detection_delay'] for row in rows if row['detection_delay'] is not None]
    return '%.0f s (%d-%d)' % (statistics.mean(values), min(values), max(values)) if values else '-'


def table(header, body):
    return '\n'.join('| %s |' % ' | '.join(cells) for cells in [header, ['---'] * len(header)] + body)


def summary(rows):
    scans = [row for row in rows if row['label'] == 'scan']
    benign = [row for row in rows if row['label'] == 'benign']
    detection = []
    for delay in sorted({row['delay'] for row in scans}, key=float):
        for name in DETECTORS:
            group = [row for row in scans if row['delay'] == delay and row['detector'] == name]
            detection.append([delay + ' s', name, rate(group, 'attacker_flagged'), delays(group)])
    false_alarms = [[name] + [rate([row for row in group if row['detector'] == name], 'client_flagged')
                              for group in (benign, scans)] for name in DETECTORS]
    return '\n\n'.join([
        table(['Scan delay', 'Detector', 'Detection rate', 'Detection delay: mean (min-max)'], detection),
        table(['Detector', 'False-positive rate (benign runs)', 'Client flagged during scan runs'], false_alarms)])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('directory', help='output directory of record_runs.sh')
    parser.add_argument('--threshold', type=int, default=12, help='distinct ports (default: %(default)s)')
    args = parser.parse_args(argv)
    try:
        rows = load(args.directory, args.threshold)
    except (OSError, ValueError) as error:
        sys.exit('evaluate.py: %s' % error)
    with open(os.path.join(args.directory, 'results.csv'), 'w', newline='') as results:
        writer = csv.DictWriter(results, FIELDS, lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    print('Threshold: %d distinct ports\n\n%s' % (args.threshold, summary(rows)))


if __name__ == '__main__':
    main()
