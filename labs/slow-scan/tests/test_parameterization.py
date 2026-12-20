#!/usr/bin/env python3
"""Verify the lab's parameters using Labtainers' parser."""

import ast
from hashlib import md5
import logging
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB.parent.parent / 'scripts' / 'labtainer-student' / 'lab_bin'))
from ParameterParser import ParameterParser  # noqa: E402

CONFIG = LAB / 'config' / 'parameter.config'


def parameters(email):
    master_seed = next(line.split()[1] for line in (LAB / 'config' / 'start.config').read_text().splitlines()
                       if line.strip().startswith('LAB_MASTER_SEED '))
    seed = md5(('%s%s:%s' % (LAB.name, master_seed, email)).encode()).hexdigest()
    parser = ParameterParser(None, 'ubuntu', seed, logging.getLogger(__name__))
    parser.ParseParameterConfig(str(CONFIG))
    return seed, parser


class ParameterTests(unittest.TestCase):
    def test_grader_configs_support_the_grader_image_ascii_locale(self):
        for path in (CONFIG, LAB / 'instr_config' / 'results.config', LAB / 'instr_config' / 'goals.config'):
            with self.subTest(path=path):
                path.read_text(encoding='ascii')

    def test_two_identities_have_different_reproducible_values(self):
        first = parameters('ef-first@example.invalid')[1].paramlist
        second = parameters('ef-alternate@example.invalid')[1].paramlist
        self.assertEqual(first, parameters('ef-first@example.invalid')[1].paramlist)
        self.assertEqual(set(first), {'test_port1', 'test_port2', 'port_threshold'})
        self.assertTrue(all(first[name] != second[name] for name in first))

    def test_effective_limits_of_framework_random_replacement(self):
        for random_value, expected in (
            (0.0, {'test_port1': '8000', 'test_port2': '9000', 'port_threshold': '10'}),
            (0.999999, {'test_port1': '8499', 'test_port2': '9499', 'port_threshold': '14'}),
        ):
            with self.subTest(random_value=random_value), patch('ParameterParser.random.random', return_value=random_value):
                self.assertEqual(parameters('ef-first@example.invalid')[1].paramlist, expected)

    def test_all_tokens_exist_in_the_files_labtainers_rewrites(self):
        _, parser = parameters('ef-first@example.invalid')
        for target, replacements in parser.randreplacelist.items():
            container, filename = target.split(':', 1)
            filename = filename.replace('\\', '/')
            if filename == '/home/ubuntu/.local/bin/prestop':
                path = LAB / container / '_bin' / 'prestop'
            else:
                path = LAB / container / '_system' / filename.lstrip('/')
            with self.subTest(target=target):
                content = path.read_text(encoding='utf-8')
                for replacement in replacements:
                    token, value = replacement.split(':')
                    self.assertIn(token, content)
                    content = content.replace(token, value)
                self.assertNotIn('SS_TEST_PORT', content)
                self.assertNotIn('SS_PORT_THRESHOLD', content)
                if path.name == 'prestop':
                    ast.parse(content, feature_version=(3, 8))
