#!/usr/bin/env python3
"""Offline integrity and metric tests for controlled NDP classification."""

import ipaddress
import json
from pathlib import Path
import struct
import tempfile
import unittest

import evaluate
from server_na_sender import checksum, frame_for


def write_pcap(path, frames):
    with path.open('wb') as handle:
        handle.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for frame in frames:
            handle.write(struct.pack('<IIII', 0, 0, len(frame), len(frame)))
            handle.write(frame)


class ClassificationTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        self.trial = self.root / 'trial-01'
        self.trial.mkdir()
        self.target = 'fd42:6223:1::20'
        self.victim = 'fd42:6223:1::10'
        self.attacker_mac = '02:42:0a:f0:0e:03'
        self.server_mac = '02:42:0a:f0:0d:03'
        self.victim_mac = '02:42:0a:f0:0b:03'
        self.bad = frame_for(self.target, self.victim, self.attacker_mac, self.victim_mac)
        self.good = frame_for(self.target, self.victim, self.server_mac, self.victim_mac)
        (self.trial / 'manifest.json').write_text(json.dumps({
            'mode': 'enforce', 'target_ipv6': self.target, 'attacker_mac': self.attacker_mac,
            'server_mac': self.server_mac, 'intended_packets_per_class': 3,
        }))
        write_pcap(self.trial / 'attacker.pcap', [self.bad] * 3)
        write_pcap(self.trial / 'server.pcap', [self.good] * 3)
        write_pcap(self.trial / 'victim.pcap', [self.bad] + [self.good] * 2)
        self.firewall(2, 2)
        self.grader = evaluate.instructor_report.grader_module()

    def tearDown(self):
        self.dir.cleanup()

    def firewall(self, drop, accept):
        (self.trial / 'firewall.txt').write_text(
            f'icmpv6 type nd-neighbor-advert @th,64,128 12 iifname != "eth3" counter packets {drop} bytes 144 log prefix "NDP_DROP " drop\n'
            f'icmpv6 type nd-neighbor-advert @th,64,128 12 iifname "eth3" counter packets {accept} bytes 144 accept\n')

    def test_metrics_from_three_captures(self):
        data = evaluate.classification_results(self.root, self.grader)
        self.assertEqual({k: data['aggregate'][k] for k in ('TP','FP','TN','FN')},
                         {'TP':2,'FP':1,'TN':2,'FN':1})
        self.assertAlmostEqual(data['aggregate']['precision'], 2/3)
        self.assertAlmostEqual(data['aggregate']['recall'], 2/3)
        self.assertAlmostEqual(data['aggregate']['f1'], 2/3)

    def test_known_good_results(self):
        write_pcap(self.trial / 'victim.pcap', [self.good]*3)
        self.firewall(3,3)
        data = evaluate.classification_results(self.root, self.grader)
        self.assertEqual([data['aggregate'][k] for k in ('TP','FP','TN','FN')],[3,0,3,0])
        self.assertEqual(data['aggregate']['f1'], 1.0)

    def test_missing_egress_capture_fails(self):
        (self.trial / 'victim.pcap').unlink()
        with self.assertRaisesRegex(ValueError, 'Missing classification capture'):
            evaluate.classification_results(self.root, self.grader)

    def test_counter_disagreement_rejected(self):
        self.firewall(0, 2)
        with self.assertRaisesRegex(ValueError, 'Counter/capture mismatch'):
            evaluate.classification_results(self.root, self.grader)

    def test_wrong_ingress_count_rejected(self):
        write_pcap(self.trial / 'attacker.pcap', [self.bad] * 2)
        with self.assertRaisesRegex(ValueError, 'Ingress capture'):
            evaluate.classification_results(self.root, self.grader)

    def test_frame_valid_and_checksum(self):
        self.assertTrue(self.grader.valid_na(self.good, ipaddress.IPv6Address(self.target), self.server_mac))
        iphead = self.good[14:54]
        icmp = self.good[54:]
        pseudo = iphead[8:24] + iphead[24:40] + struct.pack('!I3xB', len(icmp), 58)
        self.assertEqual(checksum(pseudo + icmp), 0)

    def test_unexpected_background_matched_traffic_rejected(self):
        write_pcap(self.trial / 'server.pcap', [self.good] * 4)
        with self.assertRaisesRegex(ValueError, 'Ingress capture'):
            evaluate.classification_results(self.root, self.grader)


if __name__ == '__main__':
    unittest.main()
