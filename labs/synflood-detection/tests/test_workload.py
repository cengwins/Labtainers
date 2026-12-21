#!/usr/bin/env python3
"""Workload overload accounting and HTTP connection cleanup."""
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / "client/_bin/benign_workload.py"
spec = importlib.util.spec_from_file_location("benign_workload", source)
workload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workload)


class WorkloadTests(unittest.TestCase):
    def test_steady_rate_ignores_periodic_burst_parameters(self):
        for elapsed in (0, 5, 7, 25, 120):
            self.assertEqual(workload.workload_rate(elapsed, "steady", 2, 100, 5, 5, 20), 2)

    def test_periodic_bursts_add_to_baseline_with_exclusive_end(self):
        for elapsed, expected in ((4.9, 2), (5, 102), (9.9, 102), (10, 2),
                                  (24.9, 2), (25, 102), (30, 2), (45, 102)):
            self.assertEqual(workload.workload_rate(elapsed, "burst", 2, 100, 5, 5, 20), expected)

    def test_slow_requests_have_bounded_admission_and_explicit_skips(self):
        def slow_request():
            time.sleep(.5)
            return {"started": time.time(), "elapsed_ms": 500,
                    "success": False, "error": "Simulated slow server"}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "requests.jsonl"
            output = io.StringIO()
            argv = ["benign_workload.py", "--duration", "1", "--rate", "100",
                    "--output", str(path)]
            with patch("sys.argv", argv), patch.object(workload, "request", slow_request), patch.object(workload, "load_config", return_value={"port":8080,"workload_seed":519}):
                with redirect_stdout(output):
                    workload.main()
            summary = json.loads(output.getvalue())
            self.assertGreater(summary["skipped_due_to_backpressure"], 0)
            self.assertEqual(summary["requests"] + summary["skipped_due_to_backpressure"],
                             summary["scheduled_requests"])
            self.assertEqual(summary["failed"], summary["requests"])
            self.assertEqual(len(path.read_text().splitlines()), summary["requests"])

    def test_failed_http_transaction_closes_connection(self):
        class FailedConnection:
            closed = False
            def request(self, *args, **kwargs):
                raise TimeoutError("Simulated timeout")
            def close(self):
                self.closed = True
        connection = FailedConnection()
        with patch.object(workload.http.client, "HTTPConnection", return_value=connection):
            result = workload.request()
        self.assertFalse(result["success"])
        self.assertIn("TimeoutError", result["error"])
        self.assertTrue(connection.closed)


if __name__ == "__main__":
    unittest.main()

