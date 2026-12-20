#!/usr/bin/env python3
"""Offline tests for quantitative NDP evidence evaluation."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import evaluate
from test_grading import prepare
from test_instructor_report import make_archive


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        prepare(self.evidence)
        self.archive = self.root / "test.lab"

    def tearDown(self):
        self.temp.cleanup()

    def test_direct_evidence(self):
        data = evaluate.evaluate(self.evidence, evaluate.instructor_report.grader_module())
        self.assertEqual(data["scenarios"]["targeted"]["clients"]["client1"]["failed"], 1)
        self.assertEqual(data["scenarios"]["defended"]["firewall"]["unauthorized_dropped"], 1)
        self.assertEqual(data["scenarios"]["defended"]["attack"]["valid_packets_captured_at_attacker_ingress"], 1)
        self.assertEqual(data["scenarios"]["mac-change"]["firewall"]["authorized_accepted"], 2)
        self.assertTrue(any("not a labeled confusion" in x for x in data["interpretation_limits"]))

    def test_native_archive_input(self):
        make_archive(self.archive, self.evidence)
        out = self.root / "summary.json"
        with contextlib.redirect_stdout(io.StringIO()):
            rc = evaluate.main(["--archive", str(self.archive), "--json", str(out)])
        self.assertEqual(rc, 0)
        data = json.loads(out.read_text())
        self.assertEqual(data["archive_inventory"]["present_count"], 24)
        self.assertEqual(data["scenarios"]["detect"]["firewall"]["unauthorized_detected_and_accepted"], 1)
        self.assertEqual(data["scenarios"]["mac-change"]["clients"]["client2"]["successful"], 12)

    def test_missing_attack_capture_fails(self):
        (self.evidence / "defended" / "ingress.pcap").unlink()
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            rc = evaluate.main(["--evidence", str(self.evidence)])
        self.assertEqual(rc, 2)

    def test_invalid_empty_http_fails(self):
        (self.evidence / "targeted" / "client1.csv").write_text("timestamp,client,result,http_code,latency_ms\n")
        with self.assertRaises(ValueError):
            evaluate.evaluate(self.evidence, evaluate.instructor_report.grader_module())


if __name__ == "__main__":
    unittest.main()
