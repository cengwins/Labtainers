#!/usr/bin/env python3
"""Static and grader-robustness tests for native per-student IPv6 parameterization."""
import importlib.util
import ipaddress
import json
import stat
from pathlib import Path
import tempfile
import unittest

BASE = Path(__file__).resolve().parents[1]
GRADER_TESTS = BASE / "analysis/test_grading.py"
spec = importlib.util.spec_from_file_location("ndp_test_grading", GRADER_TESTS)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

REQUIRED = {
    "client1": ("/etc/systemd/system/ndp-ipv6.service", "/usr/local/bin/ndp-measure", "/usr/local/bin/http_monitor.py"),
    "client2": ("/etc/systemd/system/ndp-ipv6.service", "/usr/local/bin/ndp-measure", "/usr/local/bin/http_monitor.py"),
    "server": ("/etc/systemd/system/ndp-ipv6.service", "/etc/systemd/system/ndp-http.service"),
    "attacker": ("/etc/systemd/system/ndp-ipv6.service", "/usr/local/bin/ndp-attack", "/usr/local/bin/forge_na.py"),
    "switch": ("/etc/ndp-guard/policy.json",),
}


class TestIndividualization(unittest.TestCase):
    def test_one_shared_parameter_and_all_files(self):
        lines = [line.strip() for line in (BASE / "config/parameter.config").read_text().splitlines()
                 if line.strip() and not line.startswith("#")]
        self.assertEqual(1, len(lines), "One seeded parameter should be shared by every container")
        parts = lines[0].split(" : ")
        self.assertEqual(["ndp_ipv6_slot", "RAND_REPLACE"], parts[:2])
        self.assertEqual("NDP_SLOT", parts[3])
        self.assertEqual(["2000", "8999"], parts[4:6])
        self.assertEqual({f"{role}:{path}" for role, paths in REQUIRED.items() for path in paths},
                         set(parts[2].split(";")))

    def test_placeholders_present_and_ipv6_valid_after_replacement(self):
        for role, paths in REQUIRED.items():
            for path in paths:
                source = BASE / role / "_system" / path.lstrip("/")
                self.assertTrue(source.exists(), source)
                text = source.read_text()
                self.assertIn("fd42:NDP_SLOT:1::", text, str(source))
                trial = text.replace("NDP_SLOT", "5261")
                self.assertNotIn("NDP_SLOT", trial)
                if path.endswith(".service") and path.endswith("ndp-ipv6.service"):
                    self.assertIn("After=network.target waitparam.service", text)
                if path.endswith("policy.json"):
                    policy = json.loads(trial)
                    self.assertEqual(ipaddress.IPv6Address("fd42:5261:1::20"),
                                     ipaddress.IPv6Address(policy["bindings"][0]["target_ipv6"]))

    def test_parameterized_wrappers_are_executable(self):
        # Labtainers copies these files into container images; ZIP modes matter.
        for role, tool in (("client1", "ndp-measure"),
                           ("client2", "ndp-measure"),
                           ("attacker", "ndp-attack")):
            source = BASE / role / "_system/usr/local/bin" / tool
            self.assertTrue(source.stat().st_mode & stat.S_IXUSR,
                            f"{source} lost its executable permission (e.g. ZIP 0644)")

    def test_grader_accepts_another_student_target(self):
        new_target = ipaddress.IPv6Address("fd42:5261:1::20")
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            m.prepare(root)
            for scenario in ("targeted", "detect", "defended", "mac-change"):
                policy = root / scenario / "policy.json"
                data = json.loads(policy.read_text())
                data["bindings"][0]["target_ipv6"] = str(new_target)
                policy.write_text(json.dumps(data))
                if scenario != "mac-change":
                    log = root / scenario / "attack.log"
                    log.write_text(log.read_text().replace(str(m.TARGET), str(new_target)))
                    m.pcap(root / scenario / "ingress.pcap", m.packet(target=new_target))
            self.assertTrue(all(check(root) for _, check in m.g.CHECKS))


if __name__ == "__main__":
    unittest.main()
