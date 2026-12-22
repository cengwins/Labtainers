"""Exercise the deployed detector with no capture, sockets or system writes."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch


class ControlTests(unittest.TestCase):
    def setUp(self):
        folder = Path(__file__).resolve().parents[1] / "victim"
        script = folder / "detector.py"
        source = script.read_text()
        for token, value in {
            "VICTIMHOST": 10, "BENIGNHOST": 81, "ATTACKERHOST": 41,
            "LISTEN_PORT": 18080, "LOGSTEM": 1234, "CONC_LIMIT": 14,
            "SLOW_LIMIT": 3, "RATE_LIMIT": 60,
        }.items():
            source = source.replace(token, str(value))
        self.ns = {"__file__": str(script), "__name__": "detector_test"}
        with patch.object(sys, "path", list(sys.path)), patch.dict(
                sys.modules, {"scapy": MagicMock(), "scapy.all": MagicMock()}):
            exec(compile(source, str(script), "exec"), self.ns)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.conf = Path(directory.name) / "detector.conf"
        self.ns.update(CONF_PATH=self.conf, log=MagicMock(), _write=MagicMock(),
                       _reqtimeout_ready=MagicMock(return_value=True),
                       _connlimit_present=MagicMock(return_value=True),
                       socket=MagicMock())

    def test_conf_defaults_and_override(self):
        self.assertEqual(self.ns["load_conf"](), (14, 3, 60))
        self.conf.write_text("conc_threshold=11\nslow_seconds=2\nmax_byte_rate=39\n")
        self.assertEqual(self.ns["load_conf"](), (11, 2, 39))
        self.conf.write_text("conc_threshold=0\nslow_seconds=2\nmax_byte_rate=39\n")
        with self.assertRaises(SystemExit):
            self.ns["load_conf"]()

    def activate(self, errors=None):
        with patch("builtins.open", MagicMock()), patch.object(
                subprocess, "check_call", side_effect=errors) as commands:
            self.ns["apply_mitigation"](18080)
            return commands.call_count

    def test_failure_then_safe_retry(self):
        failure = subprocess.CalledProcessError(1, "restart")
        self.activate([None, None, failure, failure])
        self.assertFalse(self.ns["mitigation_done"])
        self.ns["_write"].assert_not_called()
        self.assertEqual(self.activate(), 0)
        self.ns["next_retry"] = 0
        self.activate()
        self.assertTrue(self.ns["mitigation_done"])
        self.ns["_write"].assert_called_once_with(
            self.ns["MITIGATION_PATH"], "MITIGATION_VERIFIED", truncate=True)
        self.assertEqual(self.activate(), 0)

    def test_listener_down(self):
        self.ns["socket"].create_connection.side_effect = ConnectionRefusedError()
        self.activate()
        self.ns["_write"].assert_not_called()

    def test_missing_control(self):
        for key in ("_reqtimeout_ready", "_connlimit_present"):
            with self.subTest(key=key):
                self.ns["next_retry"] = 0
                self.ns[key].return_value = False
                self.activate()
                self.ns["_write"].assert_not_called()
                self.ns[key].return_value = True
