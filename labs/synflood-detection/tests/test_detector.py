#!/usr/bin/env python3
"""Protocol edge cases and evidence-validation tests; no network access."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

LAB = Path(__file__).resolve().parents[1]
MODULE = LAB / "monitor/_bin/syn_detector.py"
spec = importlib.util.spec_from_file_location("syn_detector", MODULE)
d = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = d
spec.loader.exec_module(d)

CLIENT, SERVER = "10.77.1.20", "10.77.2.10"


def packet(t=10.1, flags=d.SYN, seq=100, ack=0, reverse=False, port=40000, payload=0):
    return d.Packet(t, SERVER if reverse else CLIENT, CLIENT if reverse else SERVER,
                    8080 if reverse else port, port if reverse else 8080,
                    seq, ack, flags, payload)


def handshake(detector, t=10.1, port=40000, seq=100, server_seq=500, data=0):
    detector.feed(packet(t, seq=seq, port=port))
    detector.feed(packet(t + .01, flags=d.SYN | d.ACK, seq=server_seq,
                         ack=(seq + 1) & d.MASK32, reverse=True, port=port))
    detector.feed(packet(t + .02, flags=d.ACK, seq=(seq + 1) & d.MASK32,
                         ack=(server_seq + 1) & d.MASK32, port=port, payload=data))


def frame():
    import socket
    tcp = struct.pack("!HHIIBBHHH", 40000, 8080, 100, 0, 5 << 4, 2, 1000, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0,
                     socket.inet_aton(CLIENT), socket.inet_aton(SERVER))
    return b"\0" * 12 + b"\x08\x00" + ip + tcp


def pcap_bytes(endian="<", nano=False):
    magic = (b"\x4d\x3c\xb2\xa1" if nano else b"\xd4\xc3\xb2\xa1")
    if endian == ">":
        magic = magic[::-1]
    payload = frame()
    return (magic + struct.pack(endian + "HHIIII", 2, 4, 0, 0, 65535, 1)
            + struct.pack(endian + "IIII", 10, 100000000 if nano else 100000,
                          len(payload), len(payload)) + payload)


class HandshakeTests(unittest.TestCase):
    def setUp(self):
        self.detector = d.Detector(rate_threshold=1)

    def row(self, end=14):
        return self.detector.finish(end)["cohorts"][0]

    def test_complete_handshake_with_data(self):
        handshake(self.detector, data=100)
        row = self.row()
        self.assertEqual((row["N"], row["C"], row["X"]), (1, 1, 0))
        self.assertFalse(row["handshake_alert"])

    def test_incorrect_synack_does_not_complete(self):
        self.detector.feed(packet())
        self.detector.feed(packet(10.2, d.SYN | d.ACK, 500, 999, True))
        self.detector.feed(packet(10.3, d.ACK, 101, 501))
        self.assertEqual(self.row()["C"], 0)

    def test_incorrect_final_sequence_or_ack(self):
        self.detector.feed(packet())
        self.detector.feed(packet(10.2, d.SYN | d.ACK, 500, 101, True))
        self.detector.feed(packet(10.3, d.ACK, 102, 501))
        self.detector.feed(packet(10.4, d.ACK, 101, 502))
        self.assertEqual(self.row()["C"], 0)

    def test_ack_of_later_synack_sequence_can_complete(self):
        self.detector.feed(packet())
        self.detector.feed(packet(10.2, d.SYN | d.ACK, 500, 101, True))
        self.detector.feed(packet(10.3, d.SYN | d.ACK, 700, 101, True))
        self.detector.feed(packet(10.4, d.ACK, 101, 701))
        row = self.row()
        self.assertEqual((row["N"], row["C"], row["synack"]), (1, 1, 1))

    def test_excessive_synack_sequences_invalidate_evidence(self):
        self.detector.feed(packet())
        with self.assertRaises(d.InvalidCapture):
            for i in range(9):
                self.detector.feed(packet(10.2 + i * .01, d.SYN | d.ACK,
                                          500 + i, 101, True))

    def test_retransmission_deduplicated_even_after_expiry(self):
        self.detector.feed(packet())
        self.detector.feed(packet(13.2))
        result = self.detector.finish(16)
        self.assertEqual(result["attempts"], 1)
        self.assertEqual(result["duplicate_syns"], 1)

    def test_new_sequence_on_reused_port_is_distinct(self):
        self.detector.feed(packet())
        self.detector.feed(packet(10.3, seq=200))
        self.assertEqual(self.row()["N"], 2)

    def test_client_reset_is_separate_outcome(self):
        self.detector.feed(packet())
        self.detector.feed(packet(10.2, d.RST, 101))
        self.detector.feed(packet(10.3, d.SYN | d.ACK, 500, 101, True))
        self.detector.feed(packet(10.4, d.ACK, 101, 501))
        row = self.row()
        self.assertEqual((row["C"], row["X"]), (0, 1))

    def test_server_rejection_must_acknowledge_syn(self):
        self.detector.feed(packet())
        self.detector.feed(packet(10.2, d.RST | d.ACK, 0, 999, True))
        self.detector.feed(packet(10.3, d.RST | d.ACK, 0, 101, True))
        self.assertEqual(self.row()["X"], 1)
        self.assertEqual(self.detector.invalid_resets, 1)

    def test_server_reset_after_synack_must_match_sequence(self):
        self.detector.feed(packet())
        self.detector.feed(packet(10.2, d.SYN | d.ACK, 500, 101, True))
        self.detector.feed(packet(10.3, d.RST, 900, 0, True))
        self.detector.feed(packet(10.4, d.RST, 501, 0, True))
        self.assertEqual(self.row()["X"], 1)
        self.assertEqual(self.detector.invalid_resets, 1)

    def test_reset_after_completion_does_not_double_count(self):
        handshake(self.detector)
        self.detector.feed(packet(10.3, d.RST, 101))
        self.assertEqual((self.row()["C"], self.row()["X"]), (1, 0))

    def test_late_completion_is_unresolved_at_horizon(self):
        self.detector.feed(packet())
        self.detector.feed(packet(10.2, d.SYN | d.ACK, 500, 101, True))
        self.detector.feed(packet(12.2, d.ACK, 101, 501))
        self.assertEqual(self.row()["unresolved_fraction"], 1)

    def test_sequence_wraparound(self):
        handshake(self.detector, seq=d.MASK32, server_seq=d.MASK32)
        self.assertEqual(self.row()["C"], 1)

    def test_unmatured_cohort_not_classified(self):
        self.detector.feed(packet())
        row = self.row(11.5)
        self.assertTrue(row["rate_alert"])
        self.assertIsNone(row["handshake_alert"])
        self.assertIsNone(row["unresolved_fraction"])

    def test_distinguishes_completed_burst_from_syn_only(self):
        completed = d.Detector()
        unresolved = d.Detector()
        for i in range(30):
            handshake(completed, t=10.01 + i * .02, port=40000 + i)
            unresolved.feed(packet(10.01 + i * .02, port=40000 + i))
        benign = completed.finish(14)["cohorts"][0]
        attack = unresolved.finish(14)["cohorts"][0]
        self.assertTrue(benign["rate_alert"])
        self.assertFalse(benign["handshake_alert"])
        self.assertTrue(attack["handshake_alert"])

    def test_baseline_and_handshake_rules_can_use_different_rate_thresholds(self):
        detector = d.Detector(rate_threshold=50, baseline_rate_threshold=200)
        for i in range(52):
            detector.feed(packet(10.01 + i * .01, port=40000 + i))
        row = detector.finish(14)["cohorts"][0]
        self.assertFalse(row["rate_alert"])
        self.assertTrue(row["handshake_alert"])

    def test_capacity_overflow_invalidates_evidence(self):
        detector = d.Detector(max_attempts=1)
        detector.feed(packet())
        with self.assertRaises(d.InvalidCapture):
            detector.feed(packet(10.2, port=40001))

    def test_out_of_order_observation_rejected(self):
        self.detector.feed(packet())
        with self.assertRaises(d.InvalidCapture):
            self.detector.feed(packet(9))

    def test_excessive_idle_span_rejected(self):
        self.detector.feed(packet())
        with self.assertRaises(d.InvalidCapture):
            self.detector.finish(100000)

    def test_syn_data_outside_model(self):
        with self.assertRaises(d.InvalidCapture):
            self.detector.feed(packet(payload=5))


class CaptureTests(unittest.TestCase):
    def parse(self, content):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "test.pcap"
            file.write_bytes(content)
            return list(d.read_pcap(file))

    def test_endianness_and_timestamp_resolution(self):
        for endian in ("<", ">"):
            for nano in (False, True):
                with self.subTest(endian=endian, nano=nano):
                    packets = self.parse(pcap_bytes(endian, nano))
                    self.assertEqual(len(packets), 1)
                    self.assertAlmostEqual(packets[0].time, 10.1)
                    self.assertEqual(packets[0].dst, SERVER)

    def test_truncated_record_fails(self):
        with self.assertRaises(d.InvalidCapture):
            self.parse(pcap_bytes()[:-1])

    def test_truncated_packet_fails(self):
        content = bytearray(pcap_bytes())
        struct.pack_into("<I", content, 24 + 8, len(frame()) - 1)
        with self.assertRaises(d.InvalidCapture):
            self.parse(content)

    def test_non_ethernet_capture_rejected(self):
        content = bytearray(pcap_bytes())
        struct.pack_into("<I", content, 20, 113)
        with self.assertRaises(d.InvalidCapture):
            self.parse(content)

    def test_missing_or_dropped_capture_evidence_fails_cli(self):
        for quality in ({}, {"kernel_drops": 1, "capture_complete": True}):
            with self.subTest(quality=quality), tempfile.TemporaryDirectory() as folder:
                path = Path(folder)
                (path / "data.pcap").write_bytes(pcap_bytes())
                (path / "quality.json").write_text(json.dumps(quality))
                result = subprocess.run([sys.executable, str(MODULE),
                    str(path / "data.pcap"), "--capture-stats", str(path / "quality.json")],
                    text=True, capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stdout)["status"], "invalid")


if __name__ == "__main__":
    unittest.main()

