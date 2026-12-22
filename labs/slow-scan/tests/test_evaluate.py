#!/usr/bin/env python3
"""Tests for evaluate.py on synthetic runs. Runs anywhere with Python 3."""
import contextlib
import csv
import io
import os
import sys
sys.dont_write_bytecode = True  # no __pycache__ next to lab scripts: it would end up in the image
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import evaluate  # type: ignore  # noqa: E402
import scenarios  # type: ignore  # noqa: E402

PORTS = range(20, 36)


class EvaluateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = temp.name
        self.runs = []

    def add(self, run, label, delay, events):
        with open(os.path.join(self.dir, run + '.conn'), 'w') as log:
            log.writelines(line + '\n' for _, line in sorted(events, key=lambda event: event[0]))
        self.runs.append([run, label, delay, '1'])
        with open(os.path.join(self.dir, 'runs.csv'), 'w', newline='') as runs_file:
            csv.writer(runs_file).writerows([['run', 'label', 'delay', 'seed']] + self.runs)

    def add_scan(self, delay, start=0):
        self.add('scan_%ds' % delay, 'scan', str(delay),
                 scenarios.web(duration=600) + scenarios.scan(PORTS, delay, start=start))

    def results(self):
        return {(row['run'], row['detector']): row for row in evaluate.load(self.dir, 12)}

    def test_detection_and_delay(self):
        for delay in (1, 10, 30):
            self.add_scan(delay, start=20)
        results = self.results()
        for delay, baseline in ((1, 11), (10, None), (30, None)):
            with self.subTest(delay=delay):
                run = 'scan_%ds' % delay
                self.assertEqual(results[run, 'baseline']['detection_delay'], baseline)
                self.assertEqual(results[run, 'baseline']['attacker_flagged'], baseline is not None)
                # The 12th port is reached after 11 delays, whenever the scan started
                self.assertEqual(results[run, 'proposed']['detection_delay'], 11 * delay)
                self.assertFalse(results[run, 'proposed']['client_flagged'])

    def test_failure_rate_condition_prevents_false_alarm(self):
        self.add('benign', 'benign', '', scenarios.benign_cluster())
        flagged = {name: self.results()['benign', name]['client_flagged'] for name in evaluate.DETECTORS}
        self.assertEqual(flagged, {'baseline': False, 'long-window': True, 'proposed': False})

    def test_mislabeled_or_broken_runs_are_refused(self):
        web, scan = scenarios.web(duration=60), scenarios.scan(PORTS, 1)
        for name, label, events in (('benign run with a scan', 'benign', web + scan),
                                    ('scan run without a scan', 'scan', web),
                                    ('no client traffic', 'scan', scan),
                                    ('unknown label', 'other', web),
                                    ('foreign line', 'benign', web + [(99, 'garbage')])):
            with self.subTest(name):
                self.runs = []
                self.add('run', label, '1', events)
                with self.assertRaises(ValueError):
                    evaluate.load(self.dir, 12)

    def test_report(self):
        self.add_scan(10)
        self.add('benign', 'benign', '', scenarios.benign_cluster())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            evaluate.main([self.dir])
        self.assertIn('| 10 s | baseline | 0/1 (0%) | - |', output.getvalue())
        self.assertIn('| 10 s | proposed | 1/1 (100%) | 110 s (110-110) |', output.getvalue())
        self.assertIn('| long-window | 1/1 (100%) | 0/1 (0%) |', output.getvalue())
        with open(os.path.join(self.dir, 'results.csv')) as results:
            self.assertEqual(len(list(csv.DictReader(results))), 6)


if __name__ == '__main__':
    unittest.main()
