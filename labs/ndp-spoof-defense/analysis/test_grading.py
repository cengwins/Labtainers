#!/usr/bin/env python3
"""Offline regression tests for the instructor-side grader; no Docker needed."""
import csv
import importlib.util
import ipaddress
from pathlib import Path
import struct
import tempfile
import unittest

GRADER = Path(__file__).resolve().parents[1] / "instr_config" / "grade_evidence.py"
spec = importlib.util.spec_from_file_location("grade_evidence", GRADER)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

TARGET = ipaddress.IPv6Address("fd42:1234:1::20")
VICTIM = ipaddress.IPv6Address("fd42:1234:1::10")
ATTACK = "02:42:0a:f0:0e:03"
OLD = "02:42:0a:f0:0d:03"
NEW = "02:42:0a:f0:0d:43"


def packet(hop=255, target=TARGET, flags=0x20000000):
    mac = bytes.fromhex(ATTACK.replace(":", ""))
    na = struct.pack("!BBHI16s", 136, 0, 0, flags, target.packed) + b"\x02\x01" + mac
    ipv6 = struct.pack("!IHBB16s16s", 6 << 28, len(na), 58, hop,
                       target.packed, VICTIM.packed)
    return bytes.fromhex("02420af00b03") + mac + b"\x86\xdd" + ipv6 + na


def pcap(path, frame):
    # Standard little-endian, Ethernet PCAP.
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
                     + struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame)


def write_csv(path, client, mode):
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["timestamp", "client", "result", "http_code", "latency_ms", "neighbor_mac", "neighbor_state"])
        for i in range(12):
            poisoned = mode in ("targeted", "detect") and client == "client1" and i == 5
            mac = ATTACK if poisoned else NEW if mode == "mac-change" else OLD
            w.writerow(["2026-12-19T00:00:00+00:00", client, "FAIL" if poisoned else "OK",
                        "000" if poisoned else "200", 2.0, mac, "REACHABLE"])


def prepare(root):
    for s in ("targeted", "detect", "defended", "mac-change"):
        d = root/s
        d.mkdir(parents=True)
        for c in ("client1", "client2"):
            write_csv(d/f"{c}.csv", c, s)
        (d/"policy.json").write_text('{"unknown_target":"allow","bindings":[{"target_ipv6":"fd42:1234:1::20","switch_port_ipv4":"10.240.13.2"}]}')
        (d/"firewall.txt").write_text(
            'icmpv6 type nd-neighbor-advert @th,64,128 123 iifname != "eth3" '
            f'counter packets {1 if s == "detect" else 1 if s == "defended" else 0} bytes 72 '
            f'log prefix "{"NDP_DETECT " if s == "detect" else "NDP_DROP "}" '
            f'{"accept" if s == "detect" else "drop"}\n'
            'icmpv6 type nd-neighbor-advert @th,64,128 123 iifname "eth3" counter packets 2 bytes 144 accept\n'
        )
        if s != "mac-change":
            (d/"attack.log").write_text(
                f'Target IPv6 identity: {TARGET}\nAdvertised MAC: {ATTACK}\n'
                '2026-12-19T00:00:00+00:00 NA sent 1/1\n')
            pcap(d/"ingress.pcap", packet())
    (root/"mac-change"/"old_mac.txt").write_text(OLD)
    (root/"mac-change"/"new_mac.txt").write_text(NEW)


class TestGrader(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        prepare(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_all_five_pass(self):
        self.assertTrue(all(check(self.root) for _,check in g.CHECKS))

    def test_missing_attack_capture_fails(self):
        (self.root/"targeted"/"ingress.pcap").unlink()
        self.assertRaises(FileNotFoundError, g.attack_generated, self.root)

    def test_wrong_hop_limit_fails(self):
        pcap(self.root/"targeted"/"ingress.pcap", packet(hop=64))
        self.assertRaises(ValueError, g.attack_generated, self.root)

    def test_wrong_target_fails(self):
        pcap(self.root/"targeted"/"ingress.pcap", packet(target=VICTIM))
        self.assertRaises(ValueError, g.attack_generated, self.root)

    def test_override_flag_required(self):
        pcap(self.root/"targeted"/"ingress.pcap", packet(flags=0))
        self.assertRaises(ValueError, g.attack_generated, self.root)

    def test_no_actual_poisoning_fails(self):
        write_csv(self.root/"targeted"/"client1.csv", "client1", "defended")
        self.assertFalse(g.poisoning(self.root))

    def test_malformed_counter_fails(self):
        (self.root/"defended"/"firewall.txt").write_text('no firewall rules\n')
        self.assertFalse(g.prevention(self.root))

    def test_legitimate_mac_violation_fails(self):
        d = self.root/"mac-change"
        (d/"firewall.txt").write_text(
            'icmpv6 type nd-neighbor-advert @th,64,128 123 iifname != "eth3" counter packets 1 bytes 72 log prefix "NDP_DROP " drop\n'
            'icmpv6 type nd-neighbor-advert @th,64,128 123 iifname "eth3" counter packets 2 bytes 144 accept\n')
        self.assertFalse(g.mac_change(self.root))

if __name__ == "__main__":
    unittest.main()
