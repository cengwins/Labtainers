#!/usr/bin/env python3
"""Calibration must meet the declared FPR ceiling before held-out evaluation."""
import json
from pathlib import Path
import tempfile
import unittest

from evaluate import calibrate


class CalibrationTests(unittest.TestCase):
    def make_trial(self, root, benign_n=102, benign_c=102):
        folder = root / "trial"
        folder.mkdir()
        manifest = {"trial_started": 0, "trial_ended": 120,
                    "attack_started": 30, "attack_ended": 90}
        rows = [
            {"start": 10, "mature": True, "N": benign_n, "C": benign_c, "X": 0,
             "unresolved_fraction": (benign_n - benign_c) / benign_n},
            {"start": 50, "mature": True, "N": 52, "C": 0, "X": 0,
             "unresolved_fraction": 1},
        ]
        (folder / "manifest.json").write_text(json.dumps(manifest))
        (folder / "detector.json").write_text(json.dumps({"cohorts": rows}))
        return folder

    def test_fpr_ceiling_and_conservative_tie_break(self):
        with tempfile.TemporaryDirectory() as folder:
            trial = self.make_trial(Path(folder))
            result = calibrate([trial])
            self.assertEqual(result["model"], {"rate": 50, "unresolved": .95,
                                                "baseline_rate": 200})

    def test_no_qualifying_candidate_stops_before_evaluation(self):
        with tempfile.TemporaryDirectory() as folder:
            trial = self.make_trial(Path(folder), benign_n=250, benign_c=0)
            with self.assertRaisesRegex(RuntimeError, "No calibration candidate"):
                calibrate([trial])


if __name__ == "__main__":
    unittest.main()

