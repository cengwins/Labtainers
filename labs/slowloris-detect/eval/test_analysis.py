#!/usr/bin/env python3
"""Offline regressions for the two analyzers and the per-run CSV export."""

from contextlib import nullcontext, redirect_stdout
import csv
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sweep
from sweep import analyze


SAVED = HERE / "saved" / "labtainer-2026-12-16"
BASELINE = "2026-12-16 08:00:01 BENIGN done phase=baseline fast_success_rate=100% slow_success_rate=100%"
DURING = "2026-12-16 08:00:05 BENIGN done phase=during fast_success_rate=0% slow_success_rate=0%"
AFTER = "2026-12-16 08:00:15 BENIGN done phase=after fast_success_rate=95% slow_success_rate=90%"
START = "2026-12-16 08:00:06 DETECTOR start watching"
ALERT = ("2026-12-16 08:00:10 DETECTOR DETECTED SLOWLORIS role=attacker "
         "src=192.0.2.1 detection_delay=4.0s origin=seeded")
LABEL = "2026-12-16 08:00:12 DETECTOR BENIGN role=benign src=192.0.2.2"
FLAG = ALERT.replace("attacker", "benign").replace("192.0.2.1", "192.0.2.2")


def replay(detector, benign=(BASELINE, DURING, AFTER)):
    return analyze.analyze_run(benign, detector)


def csv_rows(files):
    """Run the normal sweep CLI against an in-memory run and CSV file."""
    output = io.StringIO()
    with patch.object(sys, "argv", ["sweep.py", "--runs", "runs", "--out", "out.csv"]), \
            patch("os.listdir", return_value=["run_N42_D19"]), \
            patch("os.path.isdir", return_value=True), \
            patch("os.path.isfile", side_effect=lambda p: Path(p).name in files), \
            patch.object(analyze, "read_lines", side_effect=lambda p: files.get(Path(p).name, [])), \
            patch.object(sweep, "open", return_value=nullcontext(output), create=True), \
            redirect_stdout(io.StringIO()):
        sweep.main()
    output.seek(0)
    return list(csv.DictReader(output))


class AnalysisTests(unittest.TestCase):
    def test_copies_match(self):
        self.assertEqual((HERE.parent / "monitor/analyze.py").read_bytes(),
                         (HERE.parent / "victim/analyze.py").read_bytes())

    def test_saved_december_16(self):
        rows = list(sweep.run_rows(str(SAVED)))
        self.assertEqual([r["phase"] for r in rows], ["baseline", "during", "after"])
        self.assertEqual([r["fast_rate"] for r in rows], [100, 0, 100])
        row = rows[1]
        self.assertEqual((row["detection_delay_s"], row["delay_origin"]), (4.0, "seeded"))
        self.assertEqual((row["fpr_numerator"], row["fpr_denominator"]), (0, 1))
        self.assertEqual([row[key] for key in ("tp", "fp", "tn", "fn")], [1, 0, 1, 0])

    def test_analyzer_missing_empty_and_saved(self):
        prefix = str(SAVED / "slowloris-detect.")
        for detector, expected in [
                ("missing", "unknown (no detector log)"),
                ("monitor.student-detector.summary", "unknown (empty detector log)"),
                ("victim.student-detector.summary", "FPR=0/1")]:
            args = ["analyze.py", "--benign", prefix + "benign-gen.student-benign.log",
                    "--detector", prefix + detector, "--attack", prefix + "missing"]
            with patch.object(sys, "argv", args), redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(analyze.main(), 0)
            self.assertIn(expected, stream.getvalue())
            if "unknown" in expected:
                self.assertNotIn("FN=", stream.getvalue())
            else:
                self.assertIn("4.0 origin=seeded", stream.getvalue())

    def test_unusable_session_does_not_become_a_miss(self):
        for records in ([], [""], ["unreadable"], [START], [ALERT, LABEL],
                        [START, ALERT.replace("4.0s", "4..0s"), LABEL],
                        [START, ALERT.replace("192.0.2.1", "999.1.2.3"), LABEL],
                        [START, LABEL.replace("benign", "other")],
                        [START, ALERT, LABEL, "bad DETECTOR start"]):
            with self.subTest(records=records):
                _, session = replay(records)
                self.assertTrue(session.error)
                self.assertEqual(analyze.source_metrics(session), {})

    def test_latest_baseline_clears_earlier_phases_and_detector(self):
        new = BASELINE.replace("08:00", "09:00")
        phases, session = replay([START, ALERT], [BASELINE, DURING, AFTER, new])
        self.assertEqual(list(phases), ["baseline"])
        self.assertTrue(session.error)
        new_start = "2026-12-16 09:00:00 BENIGN start phase=baseline"
        phases, session = replay([START, LABEL], [BASELINE, DURING, AFTER, new_start])
        self.assertNotIn("fast_rate", phases["baseline"])
        self.assertTrue(session.error)

    def test_detector_must_follow_during_completion(self):
        for records in ([START.replace("00:06", "00:04"), ALERT],
                        [START, ALERT.replace("00:10", "00:03")]):
            self.assertTrue(replay(records)[1].error)
        self.assertIsNone(replay([START.replace("00:06", "00:05"), ALERT])[1].error)

    def test_detector_restart_invalidates_recovery_and_prior_flags(self):
        previous = [START, ALERT, FLAG]
        restart = START.replace("00:06", "00:20")
        phases, session = replay(previous + [restart])
        self.assertNotIn("after", phases)
        self.assertTrue(session.error)
        new_alert = ALERT.replace("00:10", "00:22").replace("4.0", "2.0").replace("seeded", "observed")
        latest = [restart, new_alert, LABEL.replace("00:12", "00:23")]
        phases, session = replay(previous + latest)
        self.assertNotIn("after", phases)
        self.assertEqual((session.delay, session.origin), (2.0, "observed"))
        self.assertEqual(analyze.source_metrics(session)["flagged_benign"], 0)
        # A truncated summary has the same boundary as a concatenated log.
        self.assertEqual(replay(latest), (phases, session))

    def test_sources_are_unique_and_flags_take_priority(self):
        _, session = replay([START, ALERT, ALERT, FLAG, LABEL, LABEL.replace(".2.2", ".2.3")])
        metrics = analyze.source_metrics(session)
        self.assertEqual((metrics["tp"], metrics["fp"], metrics["tn"]), (1, 1, 1))
        self.assertEqual((metrics["fpr_numerator"], metrics["fpr_denominator"]), (1, 2))
        self.assertEqual(metrics["fpr"], 0.5)

    def test_csv_distinguishes_missing_unusable_and_no_benign_coverage(self):
        files = {"benign.log": [BASELINE, DURING]}
        for records in (None, [], [START, "malformed"]):
            if records is not None:
                files.update({"detector.summary": records, "detector.log": [START, ALERT]})
            row = csv_rows(files)[1]
            self.assertEqual(row["fast_rate"], "0.0")
            for field in ("detected_attacker", "flagged_benign", "fn", "fpr",
                          "fpr_denominator", "detection_delay_s", "delay_origin"):
                self.assertEqual(row[field], "")
        files["detector.summary"] = [START, ALERT]
        row = csv_rows(files)[1]
        self.assertEqual(row["detector_status"], "no benign coverage")
        self.assertEqual(row["detected_attacker"], "1")
        self.assertEqual((row["flagged_benign"], row["fpr"], row["fpr_denominator"]), ("", "", "0"))

    def test_csv_valid_miss_has_no_inherited_delay_or_recovery(self):
        detector = [START, ALERT, FLAG, START.replace("00:06", "00:20"),
                    LABEL.replace("00:12", "00:24")]
        rows = csv_rows({"benign.log": [BASELINE, DURING, AFTER], "detector.log": detector})
        self.assertEqual([r["phase"] for r in rows], ["baseline", "during"])
        self.assertEqual([rows[1][k] for k in ("detected_attacker", "flagged_benign", "fn")],
                         ["0", "0", "1"])
        self.assertEqual((rows[1]["detection_delay_s"], rows[1]["delay_origin"]), ("", ""))


if __name__ == "__main__":
    unittest.main()
