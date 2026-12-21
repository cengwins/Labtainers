#!/usr/bin/env python3
"""Assessment trust boundaries, grading/reference consistency and evaluation labels."""
from contextlib import redirect_stdout
import io
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import subprocess
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "bin"))
sys.path.insert(0, str(LAB / "instr_config"))
sys.path.insert(0, str(LAB / "tests"))
import validate_evidence as validator
from evaluate import eligible, metrics


class AssessmentTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "Pregrade shell hook requires Linux")
    def test_native_container_directory_runs_pregrade_and_rejects_forged_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            destination = "test.synflood-detection/synflood-detection.monitor.student"
            result = base / destination / ".local/result"
            result.mkdir(parents=True)
            (result / "assessment.out").write_text("".join(k+" PASS\n" for k in validator.OBJECTIVES))
            completed = subprocess.run(["sh",str(LAB / "instr_config/pregrade.sh"),str(base),destination],
                capture_output=True,text=True,timeout=10)
            self.assertEqual(completed.returncode,0,completed.stderr)
            self.assertEqual((result / "assessment.out").read_text().count("FAIL"),4)
            self.assertNotIn("PASS",(result / "assessment.out").read_text())

    def test_trusted_reference_is_the_validated_protocol_core(self):
        self.assertEqual((LAB / "instr_config/reference_core.py").read_bytes(),
                         (LAB / "monitor/_bin/syn_detector.py").read_bytes())

    def test_missing_evidence_fails_every_objective(self):
        with tempfile.TemporaryDirectory() as folder:
            outcomes, details = validator.assess(Path(folder))
            self.assertFalse(any(outcomes.values()))
            self.assertEqual(len(details), 3)

    def test_pregrade_overwrites_a_forged_pass_report(self):
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            result = home / ".local/result"
            result.mkdir(parents=True)
            (result / "assessment.out").write_text("".join(k + " PASS\n" for k in validator.OBJECTIVES))
            with patch("sys.argv", ["validate_evidence.py", str(home)]), redirect_stdout(io.StringIO()):
                validator.main()
            self.assertNotIn("PASS", (result / "assessment.out").read_text())
            self.assertEqual((result / "assessment.out").read_text().count("FAIL"), 4)

    def test_wrong_individualized_port_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "manifest.json").write_text(json.dumps({"instance": {"port": 8057,
                "workload_seed": 41315}, "status": "valid"}))
            (path / "capture-stats.json").write_text('{"capture_complete":true,"kernel_drops":0}')
            with self.assertRaisesRegex(ValueError, "wrong individualized"):
                validator.load_case(path, {}, expected_port=8099)


class EvaluationTests(unittest.TestCase):
    def test_transition_guards_and_labels_are_independent_of_alerts(self):
        manifest = {"trial_started": 0, "trial_ended": 120,
                    "attack_started": 30, "attack_ended": 90}
        rows = [{"start": t, "mature": True, "handshake_alert": False}
                for t in (5, 25, 30, 40, 80, 90, 95, 100)]
        values = [(row["start"], label) for row, label in eligible(manifest, rows)]
        self.assertEqual(values, [(5, False), (40, True), (80, True), (100, False)])

    def test_undefined_metric_denominators_remain_null(self):
        result = metrics(dict(TP=0, FP=0, TN=10, FN=0))
        self.assertIsNone(result["precision"])
        self.assertIsNone(result["recall"])
        self.assertEqual(result["FPR"], 0)


if __name__ == "__main__":
    unittest.main()

