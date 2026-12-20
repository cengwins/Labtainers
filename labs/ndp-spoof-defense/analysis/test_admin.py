#!/usr/bin/env python3
"""Offline policy transition tests; never execute nft or require root."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

BASE = Path(__file__).resolve().parents[1]
SCRIPTS = BASE / "switch/_system/usr/local/sbin"
sys.path.insert(0, str(SCRIPTS))
import ndp_guard as guard

ADMIN_FILE = SCRIPTS / "ndp_guard_admin.py"
spec = importlib.util.spec_from_file_location("ndp_guard_admin", ADMIN_FILE)
admin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admin)

OLD = "fd42:6223:1::20"
NEW = "fd42:6223:1::21"
PORT = "10.240.13.2"


def policy():
    return {"unknown_target": "allow",
            "bindings": [{"target_ipv6": OLD, "switch_port_ipv4": PORT}]}


class TestAdmin(unittest.TestCase):
    def test_replace_makes_old_retired_and_new_active(self):
        updated = admin.make_updated_policy(policy(), "replace", OLD, NEW)
        bindings, retired = guard.parse_policy(updated)
        self.assertEqual([(NEW, PORT)], bindings)
        self.assertEqual([OLD], retired)

    def test_retired_na_is_dropped_even_on_trusted_port(self):
        updated = admin.make_updated_policy(policy(), "replace", OLD, NEW)
        bindings, retired = guard.parse_policy(updated)
        rules = guard.render_rules([(NEW, "eth3")], "enforce", retired)
        old_hex = f"0x{int(__import__('ipaddress').IPv6Address(OLD)):032x}"
        new_hex = f"0x{int(__import__('ipaddress').IPv6Address(NEW)):032x}"
        old_rule = next(x for x in rules.splitlines() if old_hex in x)
        self.assertIn('NDP_RETIRED ', old_rule)
        self.assertIn(' drop', old_rule)
        self.assertNotIn('iifname', old_rule)
        self.assertIn(f'{new_hex} iifname != "eth3"', rules)
        self.assertIn(f'{new_hex} iifname "eth3" counter accept', rules)

    def test_release_allows_old_to_be_reassigned(self):
        updated = admin.make_updated_policy(policy(), "replace", OLD, NEW)
        released = admin.make_updated_policy(updated, "release", OLD)
        self.assertEqual([], guard.parse_policy(released)[1])
        self.assertEqual(NEW, released['bindings'][0]['target_ipv6'])

    def test_duplicate_new_target_rejected(self):
        p = policy()
        p['bindings'].append({"target_ipv6": NEW, "switch_port_ipv4": "10.240.11.2"})
        with self.assertRaises(ValueError):
            admin.make_updated_policy(p, "replace", OLD, NEW)

    def test_unknown_old_address_rejected(self):
        with self.assertRaises(ValueError):
            admin.make_updated_policy(policy(), "replace", NEW, "fd42:6223:1::22")

    def test_previously_retired_new_address_rejected(self):
        p = policy()
        p['retired_targets'] = [NEW]
        with self.assertRaises(ValueError):
            admin.make_updated_policy(p, "replace", OLD, NEW)

    def test_bad_policy_overlap_rejected(self):
        p = policy()
        p['retired_targets'] = [OLD]
        with self.assertRaises(ValueError):
            guard.parse_policy(p)

    def test_enforcement_rules_checked_before_file_commit(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "policy.json"
            original = policy()
            path.write_text(json.dumps(original))
            updated = admin.make_updated_policy(original, "replace", OLD, NEW)
            with patch.object(guard, "apply_policy", side_effect=RuntimeError("nft failed")):
                with self.assertRaises(RuntimeError):
                    admin.write_and_apply(original, updated, path)
            self.assertEqual(original, json.loads(path.read_text()))
            self.assertEqual([], list(Path(d).glob(".ndp-policy-*")))

    def test_file_committed_after_enforcement(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "policy.json"
            original = policy()
            path.write_text(json.dumps(original))
            updated = admin.make_updated_policy(original, "replace", OLD, NEW)
            with patch.object(guard, "apply_policy") as fake_apply:
                admin.write_and_apply(original, updated, path)
                fake_apply.assert_called_once_with(updated, "enforce")
            self.assertEqual(updated, json.loads(path.read_text()))


if __name__ == "__main__":
    unittest.main()
