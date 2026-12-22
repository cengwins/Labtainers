#!/usr/bin/env python3
"""
Compares four scan detectors on the recorded runs and on simulated harder cases.

    python3 labs/slow-scan/tests/compare_detectors.py <directory of record_runs.sh> [--threshold 12]

  baseline      threshold distinct ports in 60 s
  proposed      threshold distinct ports in 600 s, and at least 70 % of the attempts failed
  failed-ports  threshold distinct ports with a failed attempt in 600 s
  trw           no window and no threshold: a sequential test on the outcomes (trw_detector.py)

All but failed-ports run in the lab. That one is only evaluated here.

Every run gives one decision per source. A flagged attacker is a true positive,
a flagged client a false positive. The delay runs from the attacker's first
probe to the first alert on it (conn.log has whole seconds, so +-1 s).

The simulated cases are predictions, not measurements. They take the port order
and the timing that scan.py and benign_traffic.py derive from a seed, and fill
in the answers of the victim. test_compare_detectors.py checks that this
reproduces the recorded runs.

Cover connections (scan.py --evade) go to a known-open port before every probe,
to hide the failures. They take one delay each, so the real probes are two delays
apart. With several cover ports, trw needs one more failed port for each of them,
so it catches a rotating scan only if that scan is long enough.

Prints Markdown. evaluation/comparison.md is the output for evaluation/.
"""
import argparse
import csv
from functools import partial
from itertools import takewhile
import os
import random
import statistics
import sys
sys.dont_write_bytecode = True  # no __pycache__ next to lab scripts: it would end up in the image

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import evaluate  # type: ignore  # noqa: E402
import trw_detector  # type: ignore  # noqa: E402
from evaluate import ATTACKER, CLIENT, detector  # type: ignore  # noqa: E402
from scenarios import VICTIM, benign_traffic  # type: ignore  # noqa: E402

DETECTORS = ['baseline', 'proposed', 'failed-ports', 'trw']
SEEDS = range(1, 6)
SCAN_PORTS, JITTER = range(20, 36), 0.3  # as in record_runs.sh
CLUSTER_PORTS = benign_traffic.CLUSTER_PORTS
OPEN_PORTS = {22, 80, *CLUSTER_PORTS}
SIMULATED_SCANS = [  # name, delay, ports of the cover connections, scanned ports
    ('10 s, cover connections to port 80', 10, [80], SCAN_PORTS),  # scan.py --delay 10 --evade 80
    ('70 s', 70, [], SCAN_PORTS),
    ('10 s, cover connections to 16 open ports', 10, CLUSTER_PORTS, SCAN_PORTS),  # --evade 7001-7016
    ('70 s, cover connections to 16 open ports', 70, CLUSTER_PORTS, SCAN_PORTS),
    ('10 s, cover connections to 16 open ports, 32 ports scanned', 10, CLUSTER_PORTS, range(20, 52)),
]


# ---- detectors --------------------------------------------------------------
def start_detectors(threshold):
    """{name: a new detector, as a function that takes an event and returns an Alert or None}"""
    def windowed(mode):
        return partial(detector.update, detector.new_state(mode, threshold=threshold))

    failures = windowed('proposed')  # sees failures only, so its window counts distinct failed ports
    return {
        'baseline': windowed('baseline'),
        'proposed': windowed('proposed'),
        'failed-ports': lambda event: failures(event) if event.failed else None,
        'trw': partial(trw_detector.update, trw_detector.State()),
    }


def alert_delays(runs, source, threshold):
    """{detector: [seconds from the source's first connection to its first alert, for each run with an alert]}"""
    delays = {name: [] for name in DETECTORS}
    for events in runs:
        start = min(event.t for event in events if event.src == source)
        for name, update in start_detectors(threshold).items():
            alerts = [alert.t for alert in map(update, events) if alert and alert.src == source]
            if alerts:
                delays[name].append(alerts[0] - start)
    return delays


# ---- simulated runs ---------------------------------------------------------
def connection(at, source, port, succeeds):
    return detector.Event(int(at), source, 0, VICTIM, port, 'OK' if succeeds else 'FAIL')


def simulated_scan(seed, delay, cover_ports=(), scan_ports=SCAN_PORTS):
    """The connections of scan.py --random-order --jitter 0.3 with this seed, delay and these ports."""
    rng = random.Random(seed)
    ports = list(scan_ports)
    rng.shuffle(ports)
    if cover_ports:
        ports = [port for i, probe in enumerate(ports) for port in (cover_ports[i % len(cover_ports)], probe)]
    events, at = [], 0
    for port in ports:
        events.append(connection(at, ATTACKER, port, port in OPEN_PORTS))
        at += delay * (1 + rng.uniform(-JITTER, JITTER))
    return events


def simulated_client(seed, duration, cluster_down_at=float('inf')):
    """The connections of benign_traffic.py --startup-delay 0 with this seed. The cluster can fail at some point."""
    down_from = {'outage': 0, 'cluster': cluster_down_at}  # 'outage' retries a port that is always closed
    actions = takewhile(lambda action: action.at < duration, benign_traffic.schedule(seed, startup_delay=0))
    return [connection(action.at, CLIENT, action.port, action.at < down_from.get(action.activity, float('inf')))
            for action in actions]


# ---- report -----------------------------------------------------------------
def ratio(part, whole):
    return '%.2f' % (part / whole) if whole else '-'


def metrics(tp, fn, fp, tn):
    """Precision, recall and F1 = 2PR / (P + R)."""
    return [ratio(tp, tp + fp), ratio(tp, tp + fn), ratio(2 * tp, 2 * tp + fp + fn)]


def cells(runs, source, threshold):
    """Per detector: the runs in which the source was flagged, and the mean time until then."""
    return ['%d/%d%s' % (len(delays), len(runs), ', %.0f s' % statistics.mean(delays) if delays else '')
            for delays in alert_delays(runs, source, threshold).values()]


def load(directory, threshold):
    """Return the events of all recorded runs, and {delay: [events of a scan run, ...]}."""
    evaluate.load(directory, threshold)  # refuses mislabeled or broken runs
    runs, scans = [], {}
    with open(os.path.join(directory, 'runs.csv'), newline='') as runs_file:
        for run in csv.DictReader(runs_file):
            runs.append(evaluate.read_events(os.path.join(directory, run['run'] + '.conn')))
            if run['label'] == 'scan':
                scans.setdefault(run['delay'], []).append(runs[-1])
    return runs, scans


def report(directory, threshold):
    runs, scans_by_delay = load(directory, threshold)
    scans = [events for group in scans_by_delay.values() for events in group]

    flagged_attacker = alert_delays(scans, ATTACKER, threshold)
    flagged_client = alert_delays(runs, CLIENT, threshold)
    confusion = []
    for name in DETECTORS:
        tp, fp = len(flagged_attacker[name]), len(flagged_client[name])
        counts = tp, len(scans) - tp, fp, len(runs) - fp
        confusion.append([name, *map(str, counts), *metrics(*counts)])

    scan_cases = [('%s s, recorded' % delay, scans_by_delay[delay]) for delay in sorted(scans_by_delay, key=float)]
    scan_cases += [(name + ', simulated', [simulated_scan(seed, *options) for seed in SEEDS])
                   for name, *options in SIMULATED_SCANS]
    client_cases = [
        ('normal, recorded', runs),
        ('cluster fails after 10 min, simulated', [simulated_client(seed, 1800, 600) for seed in SEEDS]),
        ('cluster down from the start, simulated', [simulated_client(seed, 1800, 0) for seed in SEEDS])]

    return '\n\n'.join([
        'Threshold: %d distinct ports (not used by trw)' % threshold,
        'Recorded runs, one decision per source and run:',
        evaluate.table(['Detector', 'TP', 'FN', 'FP', 'TN', 'Precision', 'Recall', 'F1'], confusion),
        'Scans detected, and mean time from the first probe to the alert:',
        evaluate.table(['Scan delay'] + DETECTORS,
                       [[name] + cells(case, ATTACKER, threshold) for name, case in scan_cases]),
        'False alarms: runs in which the client was flagged, and mean time from its first connection to the alert:',
        evaluate.table(['Client traffic'] + DETECTORS,
                       [[name] + cells(case, CLIENT, threshold) for name, case in client_cases])])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('directory', help='output directory of record_runs.sh')
    parser.add_argument('--threshold', type=int, default=12, help='distinct ports (default: %(default)s)')
    args = parser.parse_args(argv)
    try:
        print(report(args.directory, args.threshold))
    except (OSError, ValueError) as error:
        sys.exit('compare_detectors.py: %s' % error)


if __name__ == '__main__':
    main()
