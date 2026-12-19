#!/usr/bin/env python3
"""Check the response policy with a stub firewall command."""

from io import StringIO
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, call

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'victim' / '_system' / 'usr' / 'bin'))
from responder import CHAIN, INPUT_RULE, Firewall, Responder  # noqa: E402


def alert(src, dst='172.20.0.30'):
    return '2026-12-18T12:00:00 ALERT mode=proposed src=%s dst=%s ports=12' % (src, dst)


class ResponderTests(unittest.TestCase):
    def setUp(self):
        self.command = Mock(return_value='')
        self.log = StringIO()
        self.responder = Responder(Firewall(self.command), self.log, block_seconds=600)

    def test_block_once_then_expire(self):
        source = '172.20.0.10'
        self.responder.on_alert(alert(source), 100.0)
        self.responder.on_alert(alert(source), 101.0)
        self.responder.expire(699.0)
        self.assertEqual(self.command.call_args_list, [call('-A', CHAIN, '-s', source, '-j', 'DROP')])
        self.responder.expire(700.0)
        self.assertEqual(self.command.call_args, call('-D', CHAIN, '-s', source, '-j', 'DROP'))
        self.assertIn(' BLOCK src=' + source, self.log.getvalue())
        self.assertIn(' UNBLOCK src=' + source + ' reason=expired', self.log.getvalue())

    def test_ignores_protected_addresses_foreign_traffic_and_non_alerts(self):
        for source in ('172.20.0.0', '172.20.0.30', '172.20.0.100', '172.20.0.255', '192.0.2.10', 'garbage'):
            self.responder.on_alert(alert(source), 0.0)
        self.responder.on_alert(alert('172.20.0.10', '172.20.0.20'), 0.0)
        self.responder.on_alert('2026-12-18T12:00:00 HEARTBEAT mode=proposed', 0.0)
        self.command.assert_not_called()
        self.responder.on_alert(alert('172.20.0.20'), 0.0)
        self.command.assert_called_once_with('-A', CHAIN, '-s', '172.20.0.20', '-j', 'DROP')

    def test_cleanup_removes_only_the_responder_chain_and_jumps(self):
        self.command.return_value = '\n'.join((
            '-P INPUT ACCEPT', '-N ' + CHAIN, '-N UNRELATED',
            '-A INPUT -j UNRELATED', '-A INPUT ' + ' '.join(INPUT_RULE),
            '-A %s -s 172.20.0.10/32 -j DROP' % CHAIN,
        ))
        self.responder.clear('cleanup')
        self.assertEqual(self.command.call_args_list, [
            call('-S'), call('-D', 'INPUT', *INPUT_RULE), call('-F', CHAIN), call('-X', CHAIN),
        ])
        self.assertIn(' UNBLOCK src=172.20.0.10 reason=cleanup', self.log.getvalue())

    def test_cleanup_when_chain_is_absent(self):
        self.responder.clear('cleanup')
        self.command.assert_called_once_with('-S')
