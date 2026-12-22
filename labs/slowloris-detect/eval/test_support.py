#!/usr/bin/env python3
"""Offline checks for verdicts and HAProxy configuration parsing."""

import os
import sys
import tempfile
import unittest

LAB = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def load_clients():
    with open(os.path.join(LAB, "benign-gen", "clients.py")) as fh:
        source = fh.read()
    source = source.replace("VICTIMHOST", "10").replace("LISTEN_PORT", "18080")
    source = source.replace("LOGSTEM", "1000")
    namespace = {}
    exec(source, namespace)
    return namespace["phase_verdicts"]


class VerdictTests(unittest.TestCase):
    def test_thin_sample_is_insufficient(self):
        verdicts = load_clients()
        overall, fast, slow = verdicts(9, 9, 6, 6)
        self.assertEqual(fast, "INSUFFICIENT")
        self.assertEqual(overall, "INSUFFICIENT")

    def test_partial_recovery_stays_visible(self):
        verdicts = load_clients()
        overall, fast, slow = verdicts(1466, 1466, 12, 18)
        self.assertEqual(fast, "OK")
        self.assertEqual(slow, "OK")
        self.assertEqual(overall, "OK")

    def test_degraded_during_phase(self):
        verdicts = load_clients()
        overall, fast, slow = verdicts(6, 24, 6, 12)
        self.assertEqual(overall, "DEGRADED")
        self.assertEqual(fast, "DEGRADED")
        self.assertEqual(slow, "DEGRADED")


class CompareTests(unittest.TestCase):
    def test_missing_config_is_an_error(self):
        sys.path.insert(0, os.path.join(LAB, "haproxy"))
        import compare
        previous = os.environ.get("HOME")
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["HOME"] = tmp
            with self.assertRaises(SystemExit):
                compare.configured()
        if previous is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = previous

    def test_unresolved_token_is_an_error(self):
        sys.path.insert(0, os.path.join(LAB, "haproxy"))
        import compare
        previous = os.environ.get("HOME")
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["HOME"] = tmp
            with open(os.path.join(tmp, "haproxy.cfg"), "w") as fh:
                fh.write("frontend fe\n    bind *:LISTEN_PORT\n")
            with self.assertRaises(SystemExit):
                compare.configured()
        if previous is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = previous

    def test_three_backends_are_reported(self):
        sys.path.insert(0, os.path.join(LAB, "haproxy"))
        import compare
        previous = os.environ.get("HOME")
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["HOME"] = tmp
            with open(os.path.join(tmp, "haproxy.cfg"), "w") as fh:
                fh.write(
                    "frontend fe\n    bind *:18085\n"
                    "    server b1 172.25.3.10:18085\n"
                    "    server b2 172.25.3.11:18085\n"
                    "    server b3 172.25.3.12:18085\n")
            port, backends = compare.configured()
        if previous is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = previous
        self.assertEqual(port, 18085)
        self.assertEqual(backends, ["172.25.3.10", "172.25.3.11", "172.25.3.12"])


if __name__ == "__main__":
    unittest.main()
