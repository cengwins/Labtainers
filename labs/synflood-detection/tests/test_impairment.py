#!/usr/bin/env python3
"""Wire checksum and TTL invariants for the userspace impairment backend."""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "bin"))
from test_detector import frame

spec = importlib.util.spec_from_file_location("impair_network", LAB / "monitor/_bin/impair_network.py")
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)


class ImpairmentTests(unittest.TestCase):
    def test_partial_tcp_checksum_is_materialized_on_raw_forward(self):
        original = frame()
        routed = relay.rewrite(original, b"\x02" * 6, b"\x04" * 6)
        self.assertEqual(routed[:12], b"\x04" * 6 + b"\x02" * 6)
        self.assertEqual(routed[22], original[22] - 1)
        self.assertEqual(relay.checksum(routed[14:34]), 0)
        tcp = routed[34:54]
        pseudo = routed[26:34] + struct.pack("!BBH", 0, 6, len(tcp))
        self.assertEqual(relay.checksum(pseudo + tcp), 0)
        self.assertEqual(routed[34:50], original[34:50])

    def test_expired_ttl_is_not_forwarded(self):
        original = bytearray(frame())
        original[22] = 1
        self.assertIsNone(relay.rewrite(bytes(original), b"\x02" * 6, b"\x04" * 6))


if __name__ == "__main__":
    unittest.main()

