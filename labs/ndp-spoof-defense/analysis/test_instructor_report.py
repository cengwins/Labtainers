#!/usr/bin/env python3
"""Offline regression tests for instructor archive diagnostics (no Docker needed)."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
import zipfile

import instructor_report as report
from ndp_lab import EVIDENCE
from test_grading import prepare


def make_archive(path, evidence_root, omit=(), omit_role=None, extra=None):
    """Simulate Labtainers .lab containing per-container home ZIPs."""
    omitted = set(omit)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as outer:
        for role in report.ROLES:
            if role == omit_role:
                continue
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as inner:
                for scenario, sources in EVIDENCE.items():
                    for name in sources.get(role, ()):
                        if (role, scenario, name) in omitted:
                            continue
                        inner.write(evidence_root / scenario / name, f"ndp-evidence/{scenario}/{name}")
                if extra and role == "attacker":
                    inner.writestr("ndp-evidence/targeted/client1.csv", extra)
            outer.writestr(f"submission/{report.LAB}.{role}.student.zip", stream.getvalue())


class InstructorReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.evidence = self.root / "source"
        self.evidence.mkdir()
        prepare(self.evidence)
        self.archive = self.root / "test.lab"

    def tearDown(self):
        self.tmp.cleanup()

    def test_complete_archive_reproduces_five_goals(self):
        make_archive(self.archive, self.evidence)
        result = report.analyze(self.archive)
        self.assertEqual(result["inventory"]["present_count"], 24)
        self.assertEqual(result["inventory"]["expected_count"], 24)
        self.assertEqual(result["inventory"]["missing"], [])
        self.assertTrue(all(c["passed"] for c in result["checks"]))
        text = report.format_report(result)
        self.assertIn("targeted:", text)
        self.assertIn("valid_captured=1", text)
        self.assertIn("5/5", f"{sum(c['passed'] for c in result['checks'])}/5")

    def test_missing_switch_capture_is_located_and_fails_goal(self):
        make_archive(self.archive, self.evidence, omit={("switch", "targeted", "ingress.pcap")})
        result = report.analyze(self.archive)
        self.assertIn("switch: targeted/ingress.pcap", result["inventory"]["missing"])
        self.assertFalse(next(c for c in result["checks"] if c["name"] == "ATTACK_GENERATED")["passed"])
        self.assertIn("attack evidence issue", report.format_report(result))

    def test_failed_behavior_explains_unmet_condition(self):
        # Packet and logs are present, but victim never experiences poisoning.
        from test_grading import write_csv
        write_csv(self.evidence / "targeted" / "client1.csv", "client1", "defended")
        make_archive(self.archive, self.evidence)
        result = report.analyze(self.archive)
        poisoning = next(c for c in result["checks"] if c["name"] == "POISONING_DEMONSTRATED")
        self.assertFalse(poisoning["passed"])
        self.assertIn("victim mapping poisoned", poisoning["failed_conditions"])
        self.assertIn("unmet: victim mapping poisoned", report.format_report(result))

    def test_missing_entire_role_reported(self):
        make_archive(self.archive, self.evidence, omit_role="server")
        result = report.analyze(self.archive)
        self.assertIn("Missing nested student archive: server", result["inventory"]["notes"])
        self.assertFalse(next(c for c in result["checks"] if c["name"] == "MAC_CHANGE_PRESERVED")["passed"])

    def test_wrong_role_evidence_cannot_replace_missing_client_file(self):
        bad = "client,result,http_code\nclient1,OK,200\n"
        make_archive(self.archive, self.evidence, extra=bad,
                     omit={("client1", "targeted", "client1.csv")})
        result = report.analyze(self.archive)
        self.assertIn("client1: targeted/client1.csv", result["inventory"]["missing"])
        self.assertFalse(next(c for c in result["checks"] if c["name"] == "POISONING_DEMONSTRATED")["passed"])

    def test_missing_or_corrupt_archive_handled(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(report.main(["--archive", str(self.archive)]), 2)
        self.archive.write_bytes(b"not a zip")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(report.main(["--archive", str(self.archive)]), 2)

    def test_ignores_path_traversal_and_unrelated_files(self):
        self.assertIsNone(report.artifact_from_nested_name("../../ndp-evidence/targeted/client1.csv"))
        self.assertIsNone(report.artifact_from_nested_name("ndp-evidence/targeted/../../etc/passwd"))
        self.assertEqual(report.artifact_from_nested_name("home/ubuntu/ndp-evidence/defended/client2.csv"),
                         ("defended", "client2.csv"))

    def test_duplicate_role_archive_refused(self):
        with zipfile.ZipFile(self.archive, "w") as outer:
            outer.writestr(f"{report.LAB}.client1.student.zip", b"bad")
            outer.writestr(f"copy-{report.LAB}.client1.student.zip", b"bad")
        with self.assertRaises(ValueError):
            with tempfile.TemporaryDirectory() as dest:
                report.collect_archive(self.archive, dest)

    def test_explicit_size_cap(self):
        make_archive(self.archive, self.evidence)
        previous = report.MAX_ARTIFACT_BYTES
        try:
            report.MAX_ARTIFACT_BYTES = 10
            with tempfile.TemporaryDirectory() as dest:
                with self.assertRaises(ValueError):
                    report.collect_archive(self.archive, dest)
        finally:
            report.MAX_ARTIFACT_BYTES = previous

    def test_json_output(self):
        make_archive(self.archive, self.evidence)
        out = self.root / "results" / "diagnostics.json"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(report.main(["--archive", str(self.archive), "--json", str(out)]), 0)
        self.assertIn("ATTACK_GENERATED", out.read_text())


if __name__ == "__main__":
    unittest.main()
