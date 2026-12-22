#!/usr/bin/env python3
"""Unit tests for header reassembly and source classification."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "monitor"))

from detect_logic import FlowTable, classify  # noqa: E402


# Fixture addresses. The lab LAN uses randomized octets; these are not it.
ATTACK = "172.25.1.20"
BENIGN = "172.25.1.30"


class ReassemblyTests(unittest.TestCase):
    def test_blank_line_split_across_packets_completes(self):
        table = FlowTable()
        table.on_packet(BENIGN, 40000, b"GET / HTTP/1.1\r\nHost: v\r\n", 0x02, 0)
        table.on_packet(BENIGN, 40000, b"Connection: close\r\n", 0x18, 1)
        self.assertEqual(table.completed.get(BENIGN, 0), 0)
        # The terminating CRLF arrives alone; "\r\n\r\n" exists only after reassembly.
        table.on_packet(BENIGN, 40000, b"\r\n", 0x18, 2)
        self.assertEqual(table.completed.get(BENIGN, 0), 1)
        self.assertTrue(table.flows[(BENIGN, 40000)]["complete"])

    def test_slowloris_drip_never_completes(self):
        table = FlowTable()
        table.on_packet(ATTACK, 50000,
                        b"GET / HTTP/1.1\r\nHost: v\r\nUser-Agent: x\r\n", 0x02, 0)
        table.on_packet(ATTACK, 50000, b"X-a: 1\r\n", 0x18, 10)
        table.on_packet(ATTACK, 50000, b"X-a: 2\r\n", 0x18, 20)
        self.assertEqual(table.completed.get(ATTACK, 0), 0)
        aged, oldest, rates = table.aged_incomplete(now=25, slow_seconds=3)
        self.assertEqual(aged.get(ATTACK), 1)
        self.assertEqual(oldest.get(ATTACK), 0)
        self.assertLess(rates[ATTACK], 40.0)

    def test_fin_does_not_forget_a_completed_request(self):
        table = FlowTable()
        table.on_packet(BENIGN, 40001, b"GET / HTTP/1.1\r\n\r\n", 0x18, 0)
        table.on_packet(BENIGN, 40001, b"", 0x11, 1)  # FIN
        self.assertNotIn((BENIGN, 40001), table.flows)
        self.assertEqual(table.completed[BENIGN], 1)


class ClassifyTests(unittest.TestCase):
    def test_separates_attack_from_honest_slow(self):
        # Honest-slow holds 6 aged sockets; attack holds 30. Threshold 12.
        aged = {BENIGN: 6, ATTACK: 30}
        done = {BENIGN: 4}
        labels = classify(aged, done, conc_threshold=12)
        self.assertEqual(labels[ATTACK], "DETECTED")
        self.assertEqual(labels[BENIGN], "BENIGN")

    def test_low_threshold_flags_honest_slow(self):
        labels = classify({BENIGN: 6, ATTACK: 30}, {BENIGN: 4}, conc_threshold=4)
        self.assertEqual(labels[BENIGN], "DETECTED")
        self.assertEqual(labels[ATTACK], "DETECTED")

    def test_high_threshold_misses_attack(self):
        labels = classify({BENIGN: 6, ATTACK: 30}, {BENIGN: 4}, conc_threshold=100)
        self.assertNotIn(ATTACK, labels)
        self.assertEqual(labels[BENIGN], "BENIGN")

    def test_silence_is_not_benign(self):
        self.assertEqual(classify({}, {}, conc_threshold=12), {})

    def test_young_attack_is_not_yet_detected(self):
        table = FlowTable()
        for port in range(40):
            table.on_packet(ATTACK, port, b"GET / HTTP/1.1\r\nHost: v\r\n", 0x02, 0)
        aged, _oldest, _rates = table.aged_incomplete(now=2, slow_seconds=3)
        self.assertEqual(aged, {})
        aged, oldest, _rates = table.aged_incomplete(now=4, slow_seconds=3)
        self.assertEqual(aged[ATTACK], 40)
        self.assertEqual(oldest[ATTACK], 0)

    def test_fast_incomplete_flood_is_not_slowloris(self):
        labels = classify(
            {ATTACK: 30}, {}, 12,
            byte_rates={ATTACK: 5000.0}, max_byte_rate=40)
        self.assertNotIn(ATTACK, labels)

    def test_seeded_flow_is_not_called_observed(self):
        table = FlowTable()
        table.flows[("10.0.0.8", 9)] = {
            "buf": b"", "start": 0, "complete": False, "bytes": 1, "seeded": True}
        self.assertEqual(table.origin_for("10.0.0.8"), "seeded")
        table.on_packet("10.0.0.9", 9, b"GET / HTTP/1.1\r\nHost: v\r\n", 0x02, 0)
        self.assertEqual(table.origin_for("10.0.0.9"), "observed")

    def test_slow_drip_rate_is_detected(self):
        labels = classify(
            {ATTACK: 30}, {}, 12,
            byte_rates={ATTACK: 5.0}, max_byte_rate=40)
        self.assertEqual(labels[ATTACK], "DETECTED")


if __name__ == "__main__":
    unittest.main()
