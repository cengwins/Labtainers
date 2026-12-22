#!/usr/bin/env python3
"""Student skeleton, reference rule and defense grading conditions."""
import importlib.util
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "bin"))
sys.path.insert(0, str(LAB / "instr_config"))
import validate_evidence as validator


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def row(started, completed, reset=0):
    return {"started": started, "completed": completed, "reset": reset}


def trial(block_delay=4, outage_ok=False, recovered=True):
    onset, end = 14.0, 34.0
    last = onset + block_delay
    requests = []
    for i in range(340):
        t = i / 10
        attacked = onset <= t < last + 1
        requests.append({"started": t, "success": outage_ok if attacked else (recovered or t < onset)})
    manifest = {"attack_started": onset, "attack_ended": end, "blocked_syn_packets": 3000}
    return manifest, requests, [onset, last]


class RuleTests(unittest.TestCase):
    def test_student_skeleton_is_unsolved(self):
        rule = load(LAB / "monitor/student_rule.py")
        with self.assertRaises(NotImplementedError):
            rule.is_attack(1, 1, 0)
        with self.assertRaises(NotImplementedError):
            rule.choose_source({})

    def test_reference_rule_blocks_only_the_attacker(self):
        rule = load(LAB / "instr_config/reference_rule.py")
        self.assertIsNone(rule.choose_source({"client": row(104, 104)}))
        self.assertIsNone(rule.choose_source({"client": row(4, 0)}))
        self.assertEqual(rule.choose_source({"client": row(4, 0), "attacker": row(200, 0)}), "attacker")


class DefenseGradingTests(unittest.TestCase):
    def outcome(self, burst=True, **changes):
        checks, _ = validator.defense_checks(*trial(**changes), burst)
        return checks

    def test_outage_block_and_recovery_pass(self):
        self.assertTrue(all(self.outcome().values()))

    def test_missing_outage_late_block_no_recovery_and_no_burst_fail(self):
        self.assertFalse(self.outcome(outage_ok=True)["outage_observed"])
        self.assertFalse(self.outcome(block_delay=20)["attack_stopped_reaching_server"])
        self.assertFalse(self.outcome(recovered=False)["service_recovered_during_attack"])
        self.assertFalse(self.outcome(burst=False)["legitimate_burst_served"])


if __name__ == "__main__":
    unittest.main()
