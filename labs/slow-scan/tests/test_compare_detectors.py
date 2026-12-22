#!/usr/bin/env python3
"""Tests for compare_detectors.py, mostly against the recorded runs. Runs anywhere with Python 3."""
import contextlib
import io
import os
import sys
sys.dont_write_bytecode = True  # no __pycache__ next to lab scripts: it would end up in the image
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import compare_detectors  # type: ignore  # noqa: E402
import evaluate  # type: ignore  # noqa: E402
import test_scan  # type: ignore  # noqa: E402
from compare_detectors import ATTACKER, CLIENT, SEEDS, VICTIM, connection  # type: ignore  # noqa: E402

EVALUATION = os.path.join(HERE, 'evaluation')
# The recorded lab's personal ports, and the ones that benign_traffic.py uses by default
PERSONAL_PORTS = {8395: 8081, 9194: 9090}


def recorded(run, source):
    events = evaluate.read_events(os.path.join(EVALUATION, run + '.conn'))
    return [event for event in events if event.src == source]


def flagged(events, source=ATTACKER, threshold=12):
    """The detectors that report the source."""
    return {name for name, delays in compare_detectors.alert_delays([events], source, threshold).items() if delays}


class SimulationTests(unittest.TestCase):
    """The simulated cases are only worth something if the same code reproduces the real runs."""

    def assert_same(self, simulated, recording):
        self.assertEqual([(event.dport, event.result) for event in simulated],
                         [(PERSONAL_PORTS.get(event.dport, event.dport), event.result) for event in recording])
        for event, real in zip(simulated, recording):
            self.assertLessEqual(abs((real.t - recording[0].t) - (event.t - simulated[0].t)), 2)

    def test_scans_match_the_recordings(self):
        for delay in (1, 10, 30):
            for seed in SEEDS:
                with self.subTest(delay=delay, seed=seed):
                    self.assert_same(compare_detectors.simulated_scan(seed, delay),
                                     recorded('scan_%ds_seed%d' % (delay, seed), ATTACKER))

    def test_client_matches_the_recordings(self):
        for seed in SEEDS:
            with self.subTest(seed=seed):
                self.assert_same(compare_detectors.simulated_client(seed, 660),
                                 recorded('benign_seed%d' % seed, CLIENT))

    def test_cover_connections_match_scan_py(self):
        for evade, cover_ports in (('80', [80]), ('7001-7016', compare_detectors.CLUSTER_PORTS)):
            for seed in SEEDS:
                with self.subTest(evade=evade, seed=seed):
                    _, _, probes = test_scan.run_main(VICTIM, '--ports', '20-35', '--random-order', '--jitter', '0.3',
                                                      '--seed', str(seed), '--delay', '10', '--evade', evade)
                    simulated = compare_detectors.simulated_scan(seed, 10, cover_ports)
                    self.assertEqual([(event.t, event.dport) for event in simulated],
                                     [(int(at), port) for at, port in probes])

    def test_cluster_failure_changes_only_the_cluster(self):
        normal = compare_detectors.simulated_client(1, 1800)
        outage = compare_detectors.simulated_client(1, 1800, cluster_down_at=600)
        changed = [event for event, before in zip(outage, normal) if event.result != before.result]
        self.assertEqual({event.dport for event in changed}, set(compare_detectors.CLUSTER_PORTS))
        self.assertTrue(all(event.failed and event.t >= 600 for event in changed))


class DetectorTests(unittest.TestCase):
    def test_lab_detectors_agree_with_evaluate_py(self):
        rows = evaluate.load(EVALUATION, 12)
        _, scans = compare_detectors.load(EVALUATION, 12)
        for delay, runs in scans.items():
            delays = compare_detectors.alert_delays(runs, ATTACKER, 12)
            for name in ('baseline', 'proposed'):
                with self.subTest(delay=delay, detector=name):
                    self.assertEqual(delays[name], [row['detection_delay'] for row in rows if row['attacker_flagged']
                                                    and (row['delay'], row['detector']) == (delay, name)])

    def test_failed_ports_counts_distinct_failures_in_600_s(self):
        def probes(count, delay):
            return [connection(i * delay, ATTACKER, 100 + i, False) for i in range(count)]

        cover = [connection(i, ATTACKER, 80, True) for i in range(600)]
        retries = [connection(i, ATTACKER, 100, False) for i in range(600)]
        for name, events, expected in (('12 ports in 550 s', probes(12, 50), True),
                                       ('12 ports in 660 s', probes(12, 60), False),
                                       ('11 ports', probes(11, 50), False),
                                       ('11 ports and retries', probes(11, 50) + retries, False),
                                       ('12 ports hidden by successes', probes(12, 50) + cover, True),
                                       ('successes only', [connection(i, ATTACKER, 100 + i, True) for i in range(40)],
                                        False)):
            with self.subTest(name):
                events.sort(key=lambda event: event.t)
                self.assertEqual('failed-ports' in flagged(events), expected)

    def test_threshold_is_used(self):
        events = [connection(i, ATTACKER, 100 + i, False) for i in range(12)]
        self.assertEqual(flagged(events, threshold=12), {'baseline', 'proposed', 'failed-ports', 'trw'})
        self.assertEqual(flagged(events, threshold=13), {'trw'})


class ReportTests(unittest.TestCase):
    def test_metrics(self):
        for counts, expected in (((5, 10, 0, 20), ['1.00', '0.33', '0.50']),
                                 ((8, 2, 4, 6), ['0.67', '0.80', '0.73']),
                                 ((0, 5, 0, 5), ['-', '0.00', '0.00'])):
            with self.subTest(counts):
                self.assertEqual(compare_detectors.metrics(*counts), expected)

    def test_saved_report_is_current(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            compare_detectors.main([EVALUATION])
        with open(os.path.join(EVALUATION, 'comparison.md'), encoding='utf-8') as saved:
            self.assertEqual(saved.read(), output.getvalue(),
                             'evaluation/comparison.md is stale: run compare_detectors.py again')

    def test_missing_recordings_are_reported(self):
        with tempfile.TemporaryDirectory() as empty, self.assertRaises(SystemExit) as stopped:
            compare_detectors.main([empty])
        self.assertIn('runs.csv', str(stopped.exception))


if __name__ == '__main__':
    unittest.main()
