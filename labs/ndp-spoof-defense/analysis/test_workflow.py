#!/usr/bin/env python3
"""Offline tests for host-only student workflow convenience commands."""
import contextlib
import io
from pathlib import Path
import sys
import unittest
from unittest import mock
from subprocess import CompletedProcess

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ndp_lab as lab


def cp(returncode=0, stdout="", stderr=""):
    return CompletedProcess([], returncode, stdout, stderr)


class WorkflowTests(unittest.TestCase):
    def test_five_containers_and_expected_evidence(self):
        self.assertEqual(len(lab.ROLES), 5)
        self.assertEqual(len(lab.EVIDENCE), 4)
        self.assertIn("ingress.pcap", lab.EVIDENCE["targeted"]["switch"])
        self.assertIn("new_mac.txt", lab.EVIDENCE["mac-change"]["server"])

    def test_check_refuses_unstarted_lab(self):
        with mock.patch.object(lab, "running", return_value=False), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(lab.check(), 1)

    def test_progress_refuses_unstarted_lab(self):
        with mock.patch.object(lab, "running", return_value=False), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(lab.progress(), 1)

    def test_progress_reports_recorded_all(self):
        output = io.StringIO()
        with mock.patch.object(lab, "running", return_value=True), \
             mock.patch.object(lab, "dexec", return_value=cp()), \
             contextlib.redirect_stdout(output):
            self.assertEqual(lab.progress(), 0)
        self.assertIn("Recording completeness: 4/4", output.getvalue())

    def test_progress_detects_missing(self):
        def dexec(role, *cmd, **kwargs):
            if role == "client2" and "defended/client2.csv" in cmd[-1]:
                return cp(1)
            return cp()
        output = io.StringIO()
        with mock.patch.object(lab, "running", return_value=True), \
             mock.patch.object(lab, "dexec", side_effect=dexec), \
             contextlib.redirect_stdout(output):
            self.assertEqual(lab.progress(), 1)
        self.assertIn("INCOMPLETE defended", output.getvalue())
        self.assertIn("Recording completeness: 3/4", output.getvalue())

    def test_reset_requires_confirmation_without_docker_access(self):
        with mock.patch.object(lab, "dexec") as exe, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(lab.reset(False), 2)
            exe.assert_not_called()

    def test_reset_preserves_policy_and_evidence(self):
        records = []
        def dexec(role, *cmd, **kwargs):
            records.append((role, cmd, kwargs))
            if cmd[:3] == ("sh", "-c", "test -f /run/ndp-mac-original"):
                return cp(1)
            return cp(stdout="NDP guard mode: enforce\n")
        output = io.StringIO()
        with mock.patch.object(lab, "running", return_value=True), \
             mock.patch.object(lab, "active_capture", return_value=None), \
             mock.patch.object(lab, "dexec", side_effect=dexec), \
             contextlib.redirect_stdout(output):
            self.assertEqual(lab.reset(True), 0)
        self.assertTrue(any(c[1] == ("python3", "/usr/local/sbin/ndp_guard.py", "enforce") for c in records))
        self.assertFalse(any("rm" in c[1] or "cp" in c[1] for c in records))

    def test_reset_stops_capture_and_restores_mac(self):
        records = []
        def dexec(role, *cmd, **kwargs):
            records.append((role, cmd))
            return cp()
        with mock.patch.object(lab, "running", return_value=True), \
             mock.patch.object(lab, "active_capture", return_value="detect"), \
             mock.patch.object(lab, "dexec", side_effect=dexec), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(lab.reset(True), 0)
        self.assertIn(("switch", ("ndp-scenario", "detect", "stop")), records)
        self.assertIn(("server", ("ndp-mac", "restore")), records)

    def test_capture_pid_unrecognized_is_not_stopped(self):
        with mock.patch.object(lab, "dexec", return_value=cp(stdout="python3 -m something")):
            with self.assertRaises(lab.DockerError):
                lab.active_capture()

if __name__ == "__main__":
    unittest.main()
