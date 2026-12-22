#!/usr/bin/env python3
"""Tests for the victim's trw_detector.py and its service. Runs anywhere with Python 3."""
import math
import os
import subprocess
import sys
sys.dont_write_bytecode = True  # no __pycache__ next to lab scripts: it would end up in the image
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
VICTIM_FILES = os.path.join(HERE, '..', 'victim', '_system')
BIN = os.path.join(VICTIM_FILES, 'usr', 'bin')
sys.path[:0] = [HERE, BIN, os.path.join(HERE, '..', 'attacker')]
import scan  # type: ignore  # noqa: E402
import scenarios  # type: ignore  # noqa: E402
import trw_detector  # type: ignore  # noqa: E402
from scenarios import ATTACKER, CLIENT, VICTIM  # type: ignore  # noqa: E402
from trw_detector import detector  # type: ignore  # noqa: E402
import responder  # type: ignore  # noqa: E402

SCRIPT = os.path.join(BIN, 'trw_detector.py')
UNIT = os.path.join(VICTIM_FILES, 'etc', 'systemd', 'system', 'slowscan-trw.service')
RECORDING = os.path.join(HERE, 'evaluation', 'scan_10s_seed1.conn')


def connection(t, port, result='FAIL', src=ATTACKER, dst=VICTIM):
    return detector.Event(float(t), src, 40000, dst, port, result)


def outcomes(text, delay=1.0):
    """'FFO' -> two failures and a success, each on a new port."""
    return [connection(i * delay, 100 + i, {'F': 'FAIL', 'O': 'OK'}[outcome]) for i, outcome in enumerate(text)]


def run(events, **settings):
    state = trw_detector.State(**settings)
    return [alert for alert in (trw_detector.update(state, event) for event in events) if alert]


class DecisionTests(unittest.TestCase):
    def test_settings_of_the_paper(self):
        state = trw_detector.State()
        self.assertAlmostEqual(state.failure_step, math.log(4))
        self.assertAlmostEqual(state.success_step, -math.log(4))
        self.assertAlmostEqual(state.scan_limit, math.log(99))
        self.assertAlmostEqual(state.benign_limit, -math.log(99))

    def test_alert_at_four_more_failures_than_successes(self):
        for text in ('FFFF', 'OFFFFF', 'FOFFFF', 'FFFOFF', 'FOFOFOFFFF', 'OOOFFFFFFF'):
            with self.subTest(text):
                self.assertEqual(run(outcomes(text[:-1])), [])
                self.assertEqual(len(run(outcomes(text))), 1)

    def test_time_between_connections_plays_no_role(self):
        for delay in (0, 0.01, 10, 70, 3600, 86400):
            with self.subTest(delay=delay):
                alert, = run(outcomes('FFFF', delay))
                self.assertEqual((alert.ports, alert.delay), (4, 3 * delay))

    def test_only_the_first_connection_to_a_port_counts(self):
        self.assertEqual(run([connection(i, 7999) for i in range(1000)]), [])
        # A port that fails later, after it has worked, is not a scan either
        self.assertEqual(run(outcomes('O' * 16) + outcomes('F' * 16)), [])

    def test_benign_decision_starts_a_new_test(self):
        alert, = run(outcomes('OOOOFFFF'))
        self.assertEqual((alert.ports, alert.failed, alert.first_seen), (4, 4, 4))
        for successes in range(40):  # so good behavior cannot be saved up for a scan
            self.assertTrue(run(outcomes('O' * successes + 'F' * 7)), successes)

    def test_cooldown_then_new_test(self):
        self.assertEqual([alert.t for alert in run(outcomes('F' * 1300))], [3, 606, 1209])
        rescan = [connection(1000 + event.t, event.dport) for event in outcomes('FFFF')]
        self.assertEqual([alert.t for alert in run(outcomes('FFFF') + rescan)], [3, 1003])

    def test_sources_are_independent(self):
        events = [connection(i, 100 + i, src=src) for i in range(4) for src in (ATTACKER, CLIENT)]
        self.assertEqual(run(events[:6]), [])
        self.assertEqual([alert.src for alert in run(events)], [ATTACKER, CLIENT])

    def test_one_port_on_many_hosts_counts_too(self):  # the paper's kind of scan
        self.assertEqual(len(run([connection(i, 22, dst='172.20.0.%d' % i) for i in range(4)])), 1)

    def test_late_timeout_lines(self):  # the monitor writes them up to 3 s after newer lines
        late = connection(2, 103, 'TIMEOUT')
        for position in range(4):
            events = [connection(3, 100), connection(4, 101), connection(5, 102)]
            events.insert(position, late)
            alert, = run(events)
            self.assertEqual((alert.t, alert.first_seen, alert.failed), (5, 2, 4))

    def test_limit_is_reached_despite_rounding(self):
        # One failure is worth exactly log(0.99 / 0.01) here
        self.assertEqual(len(run(outcomes('F'), benign_success=0.99, scan_success=0.01)), 1)

    def test_invalid_settings(self):
        for settings in (dict(benign_success=0.2, scan_success=0.2), dict(benign_success=1), dict(scan_success=0),
                         dict(false_alarms=0), dict(detection=1), dict(false_alarms=0.6, detection=0.5),
                         dict(cooldown=-1), dict(benign_success=float('nan'))):
            with self.subTest(settings), self.assertRaises(ValueError):
                trw_detector.State(**settings)


class TrafficTests(unittest.TestCase):
    CLUSTER = range(7001, 7017)
    OPEN = {22, 80, *CLUSTER}

    def scan_events(self, ports, delay, cover_ports=()):
        sequence = scan.probe_sequence(scan.parse_ports(ports), cover_ports)
        return [connection(i * delay, port, 'OK' if port in self.OPEN else 'FAIL')
                for i, (port, _) in enumerate(sequence)]

    def test_lab_scenarios(self):
        for name in scenarios.SCENARIOS:
            with self.subTest(name):
                alerts = run([detector.parse_line(line) for line in scenarios.lines(name)])
                self.assertEqual({alert.src for alert in alerts}, {ATTACKER} if 'scan' in name else set())

    def test_an_hour_of_normal_client_traffic(self):
        for seed in range(10):
            events = [detector.parse_line(line) for _, line in scenarios.benign_cluster(seed, duration=3600)]
            self.assertTrue(any(event.failed for event in events))
            self.assertEqual(run(events), [], seed)

    def test_presets_that_the_proposed_detector_misses(self):
        for name, events in (('evasion', self.scan_events('20-40,75-83', 10, [80])),
                             ('rotating evasion', self.scan_events('20-40,75-83', 10, [80, *self.CLUSTER])),
                             ('too slow', self.scan_events('20-34', 70)),
                             ('both', self.scan_events('20-34', 70, [80]))):
            with self.subTest(name):
                for threshold in range(10, 15):
                    state = detector.new_state('proposed', threshold=threshold)
                    self.assertFalse(any([detector.update(state, event) for event in events]))
                self.assertEqual(len(run(events)), 1)

    def test_every_cover_port_delays_the_alert_by_one_failure(self):
        for cover_ports in range(len(self.CLUSTER) + 1):
            with self.subTest(cover_ports=cover_ports):
                events = self.scan_events('1000-1019', 10, self.CLUSTER[:cover_ports])
                alert, = run(events)
                self.assertEqual(alert.failed, cover_ports + 4)
                # A scan that ends before that goes unnoticed
                self.assertEqual(run([event for event in events if event.t < alert.t]), [])

    def test_known_weak_spots(self):
        rotating = outcomes('OF' * 16)  # another open port before every probe
        self.assertEqual(run(rotating), [])
        dead_services = [connection(i * 60, 8000 + i, src=CLIENT) for i in range(4)]
        self.assertEqual([alert.src for alert in run(dead_services)], [CLIENT])


class CommandLineTests(unittest.TestCase):
    def run_script(self, *argv):
        return subprocess.run([sys.executable, SCRIPT, *argv], capture_output=True, text=True, timeout=20)

    def test_replay(self):
        result = self.run_script('--replay', RECORDING)
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertEqual(result.stdout,
                         '2026-12-19T22:04:46 ALERT mode=trw src=172.20.0.10 dst=172.20.0.30 ports=6 attempts=6 '
                         'fail=0.83 first_seen=2026-12-19T22:03:58 delay=48\n')
        self.assertEqual(responder.alert_source(result.stdout), ATTACKER)  # the lab's firewall responder can read it

    def test_errors(self):
        for code, message, argv in ((1, 'No such file', ['--replay', RECORDING + '.missing']),
                                    (2, 'required', ['--replay', RECORDING, '--scan-success', '0.9']),
                                    (2, 'one of the arguments', [])):
            with self.subTest(message):
                result = self.run_script(*argv)
                self.assertEqual((result.returncode, result.stdout), (code, ''))
                self.assertIn(message, result.stderr)
                self.assertNotIn('Traceback', result.stderr)

    def test_follow(self):
        lines = scenarios.lines('slow_scan_10s')[:8]
        with tempfile.TemporaryDirectory() as directory:
            log = os.path.join(directory, 'conn.log')

            def append(*new):
                with open(log, 'a') as conn_log:
                    conn_log.writelines(line + '\n' for line in new)

            append(*lines)  # history of an earlier session: ignored
            process = subprocess.Popen([sys.executable, SCRIPT, '--follow', log], text=True,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            watchdog = threading.Timer(20, process.kill)  # ends a readline() that waits in vain
            watchdog.start()
            try:
                self.assertIn('following', process.stderr.readline())
                append(*lines)
                first = process.stdout.readline()
                self.assertIn(' ALERT mode=trw src=172.20.0.10 ', first)
                # slowscan-reset ends the cooldown: the same scan is reported again
                append('2026-11-20T10:05:00 RESET', *lines)
                self.assertEqual(process.stdout.readline(), first)
            finally:
                watchdog.cancel()
                process.kill()
                process.communicate()


class ServiceTests(unittest.TestCase):
    def wait_for(self, text, path):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if os.path.exists(path):
                with open(path) as log:
                    found = [line for line in log if text in line]
                if found:
                    return found[0]
            time.sleep(0.1)
        self.fail('%r did not appear in %s' % (text, path))

    def test_command_of_the_unit(self):
        with open(UNIT) as unit:
            command, = [line.partition('=')[2].split() for line in unit if line.startswith('ExecStart=')]
        self.assertEqual(command[:2], ['/usr/bin/python3', '/usr/bin/trw_detector.py'])
        with tempfile.TemporaryDirectory() as logs:
            arguments = [argument.replace('/var/log/slowscan', logs) for argument in command[2:]]
            process = subprocess.Popen([sys.executable, SCRIPT, *arguments], stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True)
            try:
                output = os.path.join(logs, 'trw.log')
                self.assertRegex(self.wait_for('HEARTBEAT', output),
                                 r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d HEARTBEAT mode=trw .* events=0$')
                # The monitor creates conn.log, possibly after the detector has started
                with open(os.path.join(logs, 'conn.log'), 'w') as conn_log:
                    conn_log.writelines(line + '\n' for line in scenarios.lines('slow_scan_10s'))
                self.assertEqual(responder.alert_source(self.wait_for('ALERT', output)), ATTACKER)
            finally:
                process.kill()
                process.communicate()


if __name__ == '__main__':
    unittest.main()
