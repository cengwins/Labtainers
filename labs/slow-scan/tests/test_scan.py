#!/usr/bin/env python3
"""Test the attacker's scanner on localhost and with a simulated clock."""

import argparse
import contextlib
import io
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
LAB = Path(__file__).resolve().parents[1]
SCAN = LAB / 'attacker' / 'scan.py'
sys.path[:0] = [str(SCAN.parent), str(LAB / 'victim' / '_system' / 'usr' / 'bin')]
import detector  # noqa: E402
import scan  # noqa: E402

VICTIM = '172.20.0.30'
STAMP = r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d '


class FakeTime:
    """Stands in for the time module: sleeping only moves the clock."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def run_main(*argv, answer=lambda port: 'closed', probe_time=0.0):
    """Run main() with simulated answers. Return (exit code, stdout lines, probes as (time, port))."""
    clock, probes, out = FakeTime(), [], io.StringIO()

    def fake_probe(_address, port, _timeout):
        probes.append((clock.now, port))
        clock.now += probe_time
        return answer(port)

    with patch.object(scan, 'time', clock), patch.object(scan, 'probe', fake_probe), \
            contextlib.redirect_stdout(out):
        code = scan.main(list(argv))
    return code, out.getvalue().splitlines(), probes


def gaps(probes):
    return [second[0] - first[0] for first, second in zip(probes, probes[1:])]


class PortListTests(unittest.TestCase):
    def test_lists_and_ranges(self):
        self.assertEqual(scan.parse_ports('80,20-22,21,65535'), [80, 20, 21, 22, 65535])

    def test_bad_ports(self):
        for text in ('', 'http', '1,,2', '0', '65536', '30-20', '5-', '1-2-3'):
            with self.subTest(text=text), self.assertRaises(argparse.ArgumentTypeError):
                scan.parse_ports(text)


class ProbeTests(unittest.TestCase):
    def test_open_and_closed_ports(self):
        # The bound socket never listens, so nothing else can open its port meanwhile.
        with socket.create_server(('127.0.0.1', 0)) as listener, socket.socket() as bound:
            bound.bind(('127.0.0.1', 0))
            self.assertEqual(scan.probe('127.0.0.1', listener.getsockname()[1], 5), 'open')
            # Windows retries a refused connection for about 2 s, hence the long timeout
            self.assertEqual(scan.probe('127.0.0.1', bound.getsockname()[1], 5), 'closed')

    def test_silence_is_filtered(self):
        for error in (socket.timeout(), TimeoutError()):
            with self.subTest(error=error), patch('socket.create_connection', side_effect=error):
                self.assertEqual(scan.probe(VICTIM, 80, 1), 'filtered')

    def test_local_problems_are_not_reported_as_a_port_state(self):
        with patch('socket.create_connection', side_effect=OSError('Network is unreachable')):
            with self.assertRaises(OSError):
                scan.probe(VICTIM, 80, 1)


class TimingTests(unittest.TestCase):
    def test_fixed_delay_includes_time_spent_waiting_for_an_answer(self):
        _, _, probes = run_main(VICTIM, '--ports', '1-5', '--delay', '10',
                                answer=lambda port: 'filtered', probe_time=1)
        self.assertEqual(probes, [(0, 1), (10, 2), (20, 3), (30, 4), (40, 5)])

    def test_slow_answers_do_not_cause_a_burst_afterwards(self):
        _, _, probes = run_main(VICTIM, '--ports', '1-4', '--delay', '1', probe_time=3)
        self.assertEqual(gaps(probes), [3, 3, 3])

    def test_jitter_stays_within_bounds_and_varies(self):
        found = gaps(run_main(VICTIM, '--ports', '1-300', '--delay', '10', '--jitter', '0.3')[2])
        self.assertTrue(all(7 - 1e-6 <= gap <= 13 + 1e-6 for gap in found))
        self.assertLess(min(found), 8)
        self.assertGreater(max(found), 12)

    def test_seed_reproduces_order_and_jitter(self):
        options = [VICTIM, '--ports', '1-50', '--delay', '10', '--jitter', '0.3', '--random-order', '--seed']
        first = run_main(*options, '7')[2]
        self.assertEqual(run_main(*options, '7')[2], first)
        self.assertNotEqual(run_main(*options, '8')[2], first)
        order = [port for _, port in first]
        self.assertNotEqual(order, sorted(order))
        self.assertEqual(sorted(order), list(range(1, 51)))

    def test_unseeded_run_reports_the_seed_that_repeats_it(self):
        options = [VICTIM, '--ports', '1-50', '--random-order']
        _, lines, probes = run_main(*options)
        seed, = re.findall(r' seed=(\d+) ', lines[0])
        self.assertEqual(run_main(*options, '--seed', seed)[2], probes)


class DetectionTests(unittest.TestCase):
    OPEN = {22, 80, *range(7001, 7017)}
    PORTS = scan.parse_ports('20-40,75-83')

    def alerts(self, mode, threshold, delay, cover_ports=(), fail_ratio=None, seed=None):
        ports = list(self.PORTS)
        if seed is not None:
            random.Random(seed).shuffle(ports)
        state = detector.new_state(mode, threshold=threshold, fail_ratio=fail_ratio)
        found = []
        for index, (port, _) in enumerate(scan.probe_sequence(ports, cover_ports)):
            result = 'OK' if port in self.OPEN else 'FAIL'
            alert = detector.update(state, detector.Event(index * delay, '172.20.0.10', 40000 + index,
                                                          VICTIM, port, result))
            if alert:
                found.append(alert)
        return found

    def test_one_cover_connection_before_every_probe(self):
        self.assertEqual(list(scan.probe_sequence([1, 2], [80])), [(80, True), (1, False), (80, True), (2, False)])
        self.assertEqual(list(scan.probe_sequence([1, 2])), [(1, False), (2, False)])

    def test_cover_ports_take_turns(self):
        sequence = list(scan.probe_sequence([1, 2, 3, 4], [80, 7001, 7002]))
        self.assertEqual(sequence, [(80, True), (1, False), (7001, True), (2, False),
                                    (7002, True), (3, False), (80, True), (4, False)])

    def test_failure_share_of_any_detectable_window_is_well_below_the_limit(self):
        failed = [not is_cover for _, is_cover in scan.probe_sequence(range(1, 41), [80])]
        for size in range(10, len(failed) + 1):  # a window needs at least 10 attempts to reach 10 ports
            for start in range(len(failed) - size + 1):
                self.assertLess(sum(failed[start:start + size]) / size, 0.6)

    def test_evasion_defeats_only_the_failure_rate_condition(self):
        for threshold in range(10, 15):
            for seed in (None, 1, 2):
                settings = dict(threshold=threshold, delay=10, seed=seed)
                self.assertTrue(self.alerts('proposed', **settings), settings)
                for cover_ports in ([80], [80, *range(7001, 7017)]):
                    with self.subTest(cover_ports=cover_ports, **settings):
                        self.assertEqual(self.alerts('proposed', cover_ports=cover_ports, **settings), [])
                        self.assertTrue(self.alerts('proposed', cover_ports=cover_ports, fail_ratio=0, **settings))
                        self.assertEqual(self.alerts('baseline', cover_ports=cover_ports, **settings), [])

    def test_too_slow_preset_is_missed_at_every_threshold(self):
        for threshold in range(10, 15):
            with self.subTest(threshold=threshold):
                self.assertEqual(self.alerts('proposed', threshold, delay=70), [])
        # 60 s is not slow enough for everyone: 10 ports still fit into 600 s
        self.assertTrue(self.alerts('proposed', 10, delay=60))


class OutputTests(unittest.TestCase):
    def test_log_lines_and_summary(self):
        states = {22: 'open', 23: 'closed', 24: 'filtered', 80: 'open'}
        code, lines, _ = run_main(VICTIM, '--ports', '80,22-24', '--seed', '7', answer=states.__getitem__)
        self.assertEqual(code, 0)
        self.assertTrue(all(re.match(STAMP, line) for line in lines[:-1]))
        self.assertNotIn('[', ''.join(lines))  # Labtainers' getTS would misread the timestamps
        self.assertEqual([line.partition(' ')[2] for line in lines[:-1]], [
            'START target=172.20.0.30 ports=4 delay=1 jitter=0 order=listed seed=7 timeout=1 evade=off',
            'port 80 open', 'port 22 open', 'port 23 closed', 'port 24 filtered',
            'END status=complete probed=4 open=2 closed=1 filtered=1 cover=0'])
        self.assertEqual(lines[-1], 'open ports: 22, 80')

    def test_cover_connections_are_marked_and_counted_separately(self):
        _, lines, _ = run_main(VICTIM, '--ports', '23-24', '--evade', '80',
                               answer=lambda port: 'open' if port == 80 else 'closed')
        self.assertEqual([line.partition(' ')[2] for line in lines[1:-1]], [
            'port 80 open cover', 'port 23 closed', 'port 80 open cover', 'port 24 closed',
            'END status=complete probed=2 open=0 closed=2 filtered=0 cover=2'])
        self.assertEqual(lines[-1], 'open ports: none')

    def test_rotation_through_several_cover_ports(self):
        _, lines, probes = run_main(VICTIM, '--ports', '23-25', '--evade', '80,7001-7002')
        self.assertTrue(lines[0].endswith(' evade=80,7001,7002'), lines[0])  # one field: no spaces
        self.assertEqual([port for _, port in probes], [80, 23, 7001, 24, 7002, 25])

    def test_interrupted_scan_still_reports_its_results(self):
        code, lines, _ = run_main(VICTIM, '--ports', '22-30',
                                  answer=Mock(side_effect=['open', KeyboardInterrupt()]))
        self.assertEqual(code, 130)
        self.assertEqual(lines[-3], '')  # ends the line on which the terminal shows ^C
        self.assertRegex(lines[-2], STAMP + 'END status=interrupted probed=1 open=1 ')
        self.assertEqual(lines[-1], 'open ports: 22')

    def test_local_error_stops_the_scan(self):
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            code, lines, probes = run_main(VICTIM, '--ports', '22-30',
                                           answer=Mock(side_effect=OSError('Network is unreachable')))
        self.assertEqual((code, len(probes)), (1, 1))
        self.assertIn(' END status=error probed=0 ', lines[-2])
        self.assertIn('Network is unreachable', errors.getvalue())


class CommandLineTests(unittest.TestCase):
    def run_scan(self, *argv):
        return subprocess.run([sys.executable, str(SCAN), *argv], capture_output=True, text=True, timeout=20)

    def assert_rejected(self, message, *argv):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), patch.object(scan, 'probe') as probe, \
                self.assertRaises(SystemExit) as stopped:
            scan.main(list(argv))
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn(message, errors.getvalue())
        probe.assert_not_called()

    def test_no_arguments_prints_help(self):
        result = self.run_scan()
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertIn('usage: scan.py', result.stdout)

    def test_targets_outside_the_lab_are_refused(self):
        # 172.20.0.100 is inside the subnet, but it is the Docker host
        for target in ('127.0.0.1', '172.20.1.30', '8.8.8.8', '172.20.0.100'):
            with self.subTest(target=target):
                self.assert_rejected('not a machine in the lab network', target, '--ports', '80')

    def test_invalid_settings_are_refused(self):
        for options in (['--delay', '-1'], ['--delay', 'nan'], ['--timeout', '0'], ['--jitter', '1.5'],
                        ['--jitter', 'nan']):
            with self.subTest(options=options):
                self.assert_rejected('must be', VICTIM, '--ports', '80', *options)
        self.assert_rejected('required: --ports', VICTIM)
        self.assert_rejected("'http' is not a port", VICTIM, '--ports', '80', '--evade', '22,http')

    def test_real_scan_of_a_local_listener_with_the_override(self):
        with socket.create_server(('127.0.0.1', 0)) as listener:
            port = listener.getsockname()[1]
            result = self.run_scan('127.0.0.1', '--ports', str(port), '--allow-outside-lab')
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertRegex(result.stdout, r'(?m)' + STAMP + r'port %d open$' % port)
        self.assertTrue(result.stdout.endswith('open ports: %d\n' % port))


if __name__ == '__main__':
    unittest.main(verbosity=2)
