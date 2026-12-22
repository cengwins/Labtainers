"""Exercise the actual course parameter engine without replacing any live files."""
import logging
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB.parents[1] / "scripts/labtainer-student/lab_bin"))
from ParameterParser import ParameterParser


class ParameterizationTests(unittest.TestCase):
    def parse(self, seed, role):
        engine = ParameterParser(role,"ubuntu",seed,logger=logging.getLogger("parameter-test"))
        return engine.ParseParameterConfig(str(LAB / "config/parameter.config"))

    def test_course_engine_off_by_one_is_explicitly_compensated(self):
        engine = ParameterParser("monitor","ubuntu","unused",logger=logging.getLogger("parameter-test"))
        with patch("random.random", return_value=1-1e-12):
            self.assertEqual(engine.compatRandInt(8000,8099),8100)
            self.assertEqual(self.parse("upper-bound","monitor"),
                             {"HTTP_PORT":"8099","WORKLOAD_SEED":"99999"})

    def test_lower_bound_remains_valid(self):
        with patch("random.random",return_value=0):
            self.assertEqual(self.parse("lower-bound","client"),
                             {"HTTP_PORT":"8000","WORKLOAD_SEED":"10000"})

    def test_shared_role_values_are_deterministic_and_instance_dependent(self):
        values = []
        for seed in ("synflood-instance-a","synflood-instance-b"):
            roles = [self.parse(seed,role) for role in ("attacker","client","monitor","webserver")]
            self.assertTrue(all(row==roles[0] for row in roles))
            self.assertEqual(self.parse(seed,"monitor"),roles[0])
            self.assertTrue(8000<=int(roles[0]["HTTP_PORT"])<=8099)
            self.assertTrue(10000<=int(roles[0]["WORKLOAD_SEED"])<=99999)
            values.append(roles[0])
        self.assertNotEqual(values[0],values[1])


if __name__ == "__main__":
    unittest.main()
