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
sys.path.insert(0, str(BIN))
from detector import fmt_ts  # noqa: E402

loader = importlib.machinery.SourceFileLoader('prestop', str(PRESTOP))
spec = importlib.util.spec_from_loader(loader.name, loader)
prestop = importlib.util.module_from_spec(spec)
loader.exec_module(prestop)


def write_session(log_dir, test_ports, threshold, *, slow=True, reset=True,
                  personal=True, defense=True, client_blocked=False):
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
    response = []
    if reset:
        for log in (conn, baseline, proposed, response):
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

    log_dir.mkdir(parents=True, exist_ok=True)
    for name, rows in (('conn', conn), ('baseline', baseline), ('proposed', proposed), ('response', response)):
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
        self.assertEqual(list(self.grade().values()), [True] * 8)

    def test_negative_sessions(self):
        for kwargs, expected in (
            ({'slow': False}, {'slow_episode', 'baseline_quiet', 'proposed_slow', 'defense_block', 'client_alive'}),
            ({'reset': False}, {'slow_episode', 'baseline_quiet', 'proposed_slow', 'defense_block'}),
            ({'personal': False}, {'personal_ports'}),
            ({'defense': False}, {'defense_block', 'client_alive'}),
            ({'client_blocked': True}, {'client_alive'}),
        ):
            with self.subTest(**kwargs):
                self.assertTrue(expected <= {goal for goal, passed in self.grade(**kwargs).items() if not passed})

    def test_missing_logs_do_not_pass(self):
        goals, counts = prestop.assess(self.logs, self.logs / 'web.log', self.ports, self.threshold)
        self.assertFalse(any(goals.values()))
        self.assertEqual(counts['episodes'], 0)

    def test_connection_on_unblock_second_is_not_proof(self):
        web = write_session(self.logs, self.ports, self.threshold)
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
