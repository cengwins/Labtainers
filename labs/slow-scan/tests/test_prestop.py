#!/usr/bin/env python3
"""Test assessment with synthetic records and no network traffic."""

import importlib.machinery
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

LAB = Path(__file__).resolve().parents[1]
BIN = LAB / 'victim' / '_system' / 'usr' / 'bin'
PRESTOP = LAB / 'victim' / '_bin' / 'prestop'
sys.dont_write_bytecode = True
sys.path[:0] = [str(BIN), str(LAB / 'attacker')]
import detector  # noqa: E402
from detector import fmt_ts  # noqa: E402
import scan  # noqa: E402
import trw_detector  # noqa: E402

loader = importlib.machinery.SourceFileLoader('prestop', str(PRESTOP))
spec = importlib.util.spec_from_loader(loader.name, loader)
prestop = importlib.util.module_from_spec(spec)
loader.exec_module(prestop)


def write_session(log_dir, test_ports, threshold, *, slow=True, reset=True,
                  personal=True, defense=True, client_blocked=False, evasion=True, trw_source=prestop.ATTACKER):
    """Provide a grading-only session with one changeable piece of evidence."""
    origin = 1795000000
    sender, client, victim = prestop.ATTACKER, prestop.CLIENT, prestop.VICTIM

    def line(at, text):
        return '%s %s\n' % (fmt_ts(origin + at), text)

    def event(at, src, port, result):
        return line(at, 'src=%s sport=41000 dst=%s dport=%s result=%s' % (src, victim, port, result))

    def alert(at, mode, first, src=sender):
        return line(at, 'ALERT mode=%s src=%s dst=%s first_seen=%s'
                    % (mode, src, victim, fmt_ts(origin + first)))

    conn = [event(10 + i, sender, port, 'FAIL') for i, port in enumerate(range(200, 200 + threshold))]
    conn += [event(30 + i, sender, port, 'OK') for i, port in
             enumerate(test_ports if personal else (8010, 9010))]
    baseline = [alert(9 + threshold, 'baseline', 10)]
    proposed = [alert(9 + threshold, 'proposed', 10)]
    trw = []
    response = []
    logs = {'conn': conn, 'baseline': baseline, 'proposed': proposed, 'trw': trw, 'response': response}
    if reset:
        for log in logs.values():
            log.append(line(60, 'RESET'))
    if slow:
        start = 100
        detections = start + (threshold - 1) * 10
        for i in range(threshold + 3):
            conn.append(event(start + i * 10, sender, 300 + i,
                              'TIMEOUT' if defense and i >= threshold else 'FAIL'))
        baseline.append(line(start + 30, 'HEARTBEAT mode=baseline events=1'))
        proposed.append(alert(detections, 'proposed', start))
        if defense:
            response.append(line(detections + 1, 'BLOCK src=%s reason=alert' % sender))
            if client_blocked:
                response.append(line(detections + 9, 'BLOCK src=%s reason=alert' % client))
            conn.append(event(detections + 8, client, 80, 'OK'))
            response.append(line(detections + 31, 'UNBLOCK src=%s reason=expired' % sender))
    if evasion:
        start = 1000
        for log in logs.values():
            log.append(line(start - 10, 'RESET'))
        for i in range(threshold):  # 5 s between connections: too fast to count as the slow scan
            conn.append(event(start + i * 10, sender, 7001 + i % 3, 'OK'))
            conn.append(event(start + i * 10 + 5, sender, 400 + i, 'FAIL'))
        proposed.append(line(start + 30, 'HEARTBEAT mode=proposed events=6'))
        if trw_source:  # 5 s after the last connection: the monitor writes a TIMEOUT late
            trw.append(alert(start + threshold * 10, 'trw', start, trw_source))

    log_dir.mkdir(parents=True, exist_ok=True)
    for name, rows in logs.items():
        (log_dir / (name + '.log')).write_text(''.join(sorted(rows)), encoding='utf-8')
    web = log_dir / 'web.log'
    web.write_text('%s - - [20/Nov/2026:10:15:03 +0000] "GET / HTTP/1.1" 200 -\n' % client, encoding='utf-8')
    return web


class AssessmentTests(unittest.TestCase):
    ports = (8101, 9202)
    threshold = 12

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.logs = Path(tmp.name)

    def grade(self, **kwargs):
        web = write_session(self.logs, self.ports, self.threshold, **kwargs)
        return prestop.assess(self.logs, web, self.ports, self.threshold)[0]

    def test_complete_session(self):
        self.assertEqual(list(self.grade().values()), [True] * 9)

    def test_negative_sessions(self):
        for kwargs, expected in (
            ({'slow': False}, {'slow_episode', 'baseline_quiet', 'proposed_slow', 'defense_block', 'client_alive'}),
            ({'reset': False}, {'slow_episode', 'baseline_quiet', 'proposed_slow', 'defense_block'}),
            ({'personal': False}, {'personal_ports'}),
            ({'defense': False}, {'defense_block', 'client_alive'}),
            ({'client_blocked': True}, {'client_alive'}),
            ({'evasion': False}, {'trw_evasion'}),
            ({'trw_source': None}, {'trw_evasion'}),
            ({'trw_source': prestop.CLIENT}, {'trw_evasion'}),
        ):
            with self.subTest(**kwargs):
                self.assertTrue(expected <= {goal for goal, passed in self.grade(**kwargs).items() if not passed})

    def test_every_objective_is_collected_and_graded(self):
        goals = list(self.grade())
        for name, template in (('results.config', '%s = victim:prestop.stdout : TOKEN : 2 : STARTSWITH : %s'),
                               ('goals.config', '%s = matchlast : string_equal : %s : answer=yes')):
            with self.subTest(name):
                lines = (LAB / 'instr_config' / name).read_text(encoding='utf-8').splitlines()
                self.assertEqual([line for line in lines if line and line[0] not in '#_'],
                                 [template % (goal, goal) for goal in goals])

    def test_missing_logs_do_not_pass(self):
        goals, counts = prestop.assess(self.logs, self.logs / 'web.log', self.ports, self.threshold)
        self.assertFalse(any(goals.values()))
        self.assertEqual(counts['episodes'], 0)

    def test_connection_on_unblock_second_is_not_proof(self):
        web = write_session(self.logs, self.ports, self.threshold, evasion=False)
        response = self.logs / 'response.log'
        lines = response.read_text(encoding='utf-8').splitlines()
        stamp = next(line.split()[0] for line in (self.logs / 'conn.log').read_text().splitlines()
                     if 'src=' + prestop.CLIENT in line)
        lines[-1] = stamp + ' UNBLOCK src=' + prestop.ATTACKER + ' reason=expired'
        response.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        goals, _ = prestop.assess(self.logs, web, self.ports, self.threshold)
        self.assertFalse(goals['client_alive'])
        self.assertFalse(goals['defense_block'])

    def test_full_size_connection_log_within_prestop_budget(self):
        with (self.logs / 'conn.log').open('w', encoding='utf-8') as conn:
            for port in range(1, 65536):
                conn.write('2026-12-19T12:00:00 src=%s sport=41000 dst=%s dport=%d result=FAIL\n'
                           % (prestop.ATTACKER, prestop.VICTIM, port))
        result = subprocess.run([sys.executable, str(PRESTOP), '--log-dir', str(self.logs),
                                 '--web-log', str(self.logs / 'missing'), '--test-ports', '8101', '9202',
                                 '--threshold', '12'], env=dict(os.environ, PYTHONPATH=str(BIN)),
                                check=True, text=True, capture_output=True, timeout=20)
        self.assertIn('personal_ports no', result.stdout)
        self.assertIn('DETAILS episodes=1', result.stdout)


class EvasionTests(unittest.TestCase):
    """Grades scans of scan.py on what the lab's own detectors report about them."""
    OPEN = {22, 80, 8101, 9202, *range(7001, 7017)}
    ROTATING = ('20-40,75-83', 10, '80,7001-7016')

    def passes(self, *steps, threshold=12, stopped=()):
        """Play a session of scans (ports, delay, cover ports), pauses in seconds and resets."""
        logs = {name: [] for name in ('conn', 'baseline', 'proposed', 'trw')}
        now = 1795000000
        for step in ('reset',) + steps:
            if step == 'reset':
                states = {mode: detector.new_state(mode, threshold=threshold) for mode in ('baseline', 'proposed')}
                states['trw'] = trw_detector.State()
                for log in logs.values():
                    log.append('%s RESET' % fmt_ts(now))
            elif isinstance(step, int):
                now += step
            else:
                ports, delay, cover_ports = step
                for port, _ in scan.probe_sequence(scan.parse_ports(ports),
                                                   scan.parse_ports(cover_ports) if cover_ports else ()):
                    logs['conn'].append('%s src=%s sport=41000 dst=%s dport=%d result=%s' % (
                        fmt_ts(now), prestop.ATTACKER, prestop.VICTIM, port, 'OK' if port in self.OPEN else 'FAIL'))
                    for name, state in states.items():
                        if name in stopped:
                            continue
                        update = trw_detector.update if name == 'trw' else detector.update
                        alert = update(state, detector.parse_line(logs['conn'][-1]))
                        logs[name].append(alert.line() if alert else '%s HEARTBEAT mode=%s' % (fmt_ts(now), name))
                    now += delay
        with TemporaryDirectory() as directory:
            for name, lines in logs.items():
                (Path(directory) / (name + '.log')).write_text('\n'.join(lines) + '\n', encoding='utf-8')
            goals, _ = prestop.assess(Path(directory), Path(directory) / 'web.log', (8101, 9202), threshold)
        return goals['trw_evasion']

    def test_presets(self):
        for threshold in range(10, 15):
            for expected, preset in ((False, ('1-200', 0.05, '')),
                                     (False, ('20-40,75-83', 10, '')),
                                     (True, ('20-40,75-83', 10, '80')),
                                     (True, self.ROTATING),
                                     (True, ('20-36', 5, '80,7001-7002')),  # solve.sh
                                     (False, ('20-36', 10, '80,7001-7016')),  # gets past the TRW detector, too
                                     (False, ('20-26', 10, '80')),  # too few ports for the proposed detector anyway
                                     (False, ('20-34,7001-7005', 70, ''))):  # 70 % failures: only too slow
                with self.subTest(threshold=threshold, preset=preset):
                    self.assertEqual(self.passes(preset, threshold=threshold), expected)

    def test_proposed_detector_must_have_had_its_chance(self):
        slow = ('20-40,75-83', 10, '')
        self.assertTrue(self.passes(slow, 'reset', self.ROTATING))
        # Without a reset, the proposed detector is still in the cooldown of its alert on the slow scan
        self.assertFalse(self.passes(slow, 180, self.ROTATING))
        self.assertTrue(self.passes(slow, 600, self.ROTATING))
        self.assertFalse(self.passes(self.ROTATING, stopped=('proposed',)))
        self.assertFalse(self.passes(self.ROTATING, slow))  # one episode, and the detector did report it

    def test_connections_before_the_scan_do_not_matter(self):
        check = ('22,80', 1, '')  # the TRW score carries over into the scan, the alert names this as first_seen
        self.assertTrue(self.passes(check, 300, self.ROTATING))
