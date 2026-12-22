#!/usr/bin/env python3
"""Offline unit tests for dns-nxdomain-anomaly core scripts."""
import argparse
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESOLVER_BIN = os.path.join(LAB_DIR, "resolver", "_system", "usr", "local", "bin")
sys.path.insert(0, RESOLVER_BIN)

import types

if "fcntl" not in sys.modules:
    try:
        import fcntl  # noqa: F401
    except ImportError:
        sys.modules["fcntl"] = types.ModuleType("fcntl")

import dns_monitor  # noqa: E402
import nx_detector  # noqa: E402
import nx_eval  # noqa: E402
import nxdga  # noqa: E402


def build_dns_packet(qname, qtype=1, rcode=3, is_response=True):
    flags = (0x8180 if is_response else 0x0100) | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", 0x1234, flags, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".") if p)
    question = labels + b"\x00" + struct.pack("!HH", qtype, 1)
    return header + question


def build_eth_ipv4_udp_frame(src_ip, dst_ip, src_port, dst_port, payload, proto=17):
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload
    total_len = 20 + len(udp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip + udp


class TestDgaGenerator(unittest.TestCase):
    def test_deterministic_random_mode(self):
        name1 = nxdga.dga("17082", 124, "random")
        name2 = nxdga.dga("17082", 124, "random")
        self.assertEqual(name1, name2)
        self.assertRegex(name1, r"^[a-z]{7,12}\.lab$")

    def test_dictionary_mode_format(self):
        name = nxdga.dga("51692", 10, "dictionary")
        self.assertTrue(name.endswith(".lab"))
        label = name[:-4]
        self.assertRegex(label, r"^[a-z]+$")
        self.assertGreaterEqual(len(label), 6)


class TestDnsMonitor(unittest.TestCase):
    def test_parse_nxdomain_udp_frame(self):
        dns_payload = build_dns_packet("qkzjfwta.lab", qtype=1, rcode=3, is_response=True)
        frame = build_eth_ipv4_udp_frame("172.30.20.10", "172.30.10.147", 53, 51234, dns_payload)
        parsed = dns_monitor.parse_frame(frame, port=53)
        self.assertEqual(parsed, ("172.30.10.147", "qkzjfwta.lab", "A", 3))

    def test_ignore_dns_query_packet(self):
        dns_payload = build_dns_packet("shop.lab", qtype=1, rcode=0, is_response=False)
        frame = build_eth_ipv4_udp_frame("172.30.10.147", "172.30.20.10", 53, 51234, dns_payload)
        self.assertIsNone(dns_monitor.parse_frame(frame, port=53))

    def test_ignore_non_udp_frame(self):
        dns_payload = build_dns_packet("qkzjfwta.lab", qtype=1, rcode=3, is_response=True)
        frame = build_eth_ipv4_udp_frame("172.30.20.10", "172.30.10.147", 53, 51234, dns_payload, proto=6)
        self.assertIsNone(dns_monitor.parse_frame(frame, port=53))


class TestNxDetector(unittest.TestCase):
    def _default_args(self, mode="behavior"):
        return argparse.Namespace(
            mode=mode,
            nx_threshold=20,
            min_queries=15,
            ratio=0.5,
            diversity=0.8,
        )

    def test_summary_uses_first_alert_window(self):
        # Nine failures, then six successes trigger behavior at 15 queries.
        ip = "192.0.2.2"
        rows = [f"{i},{ip},missing{i}.lab,A,3" for i in range(1, 10)]
        rows.extend(f"{i},{ip},shop.lab,A,0" for i in range(10, 16))
        cases = [
            ([], [], "15 NXDOMAIN: 9 distinct: 9 ratio: 0.6", "ALERT"),
            ([f"16,{ip},later.lab,A,3"], [], "15 NXDOMAIN: 9 distinct: 9 ratio: 0.6", "ALERT"),
            ([], ["--min-queries", "20"], "9 NXDOMAIN: 9 distinct: 9 ratio: 1.0", "no alert"),
            ([], ["--stats"], "9 NXDOMAIN: 9 distinct: 9 ratio: 1.0", "-"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "dns.csv")
            for role in ("resolver", "router"):
                script = os.path.join(LAB_DIR, role, "_system", "usr", "local", "bin", "nx_detector.py")
                for extra, options, counts, result in cases:
                    with self.subTest(role=role, options=options, extra=extra):
                        with open(log, "w") as stream:
                            print("ts,client,qname,qtype,rcode", *rows, *extra, sep="\n", file=stream)
                        output = subprocess.check_output([
                            sys.executable, script, log, "--mode", "behavior",
                            "--alerts-file", os.path.join(tmp, "alerts.log"), *options
                        ], text=True)
                        summary = next(line for line in output.splitlines() if line.startswith(ip))
                        self.assertIn("total: " + counts, summary)
                        self.assertTrue(summary.endswith("result: " + result), summary)

    def test_suffix_retry_multi_label_order(self):
        recent = {}
        self.assertFalse(nx_detector.is_suffix_retry(recent, 100.0, "172.30.10.111", "shpo.lab", "A", 3))
        self.assertTrue(nx_detector.is_suffix_retry(recent, 100.2, "172.30.10.111", "shpo.lab.corp.lab", "A", 3))

    def test_suffix_retry_single_label_probe_order(self):
        recent = {}
        self.assertFalse(nx_detector.is_suffix_retry(recent, 200.0, "172.30.10.111", "abcdefghij.corp.lab", "A", 3))
        self.assertTrue(nx_detector.is_suffix_retry(recent, 200.1, "172.30.10.111", "abcdefghij", "A", 3))

    def test_suffix_retry_expires_after_two_seconds(self):
        recent = {}
        self.assertFalse(nx_detector.is_suffix_retry(recent, 300.0, "172.30.10.111", "shpo.lab", "A", 3))
        self.assertFalse(nx_detector.is_suffix_retry(recent, 303.0, "172.30.10.111", "shpo.lab.corp.lab", "A", 3))

    def test_cusum_detects_slow_dga_but_not_misconfigured(self):
        # 10 new names per minute: the sum grows by 10 - 4 = 6 per minute.
        cusum = nx_detector.Cusum(4.0, 8.0)
        values = [cusum.update("10.0.0.3", i * 6.0, "dga%03d.lab" % i, 3) for i in range(20)]
        self.assertGreaterEqual(max(values), 8.0)
        # The same stale name every 6 s for 10 minutes adds only once.
        cusum = nx_detector.Cusum(4.0, 8.0)
        values = [cusum.update("10.0.0.2", i * 6.0, "oldbackup-42.corp.lab", 3) for i in range(100)]
        self.assertLess(max(values), 8.0)
        # 2 new names per minute stay below k: no alert.
        cusum = nx_detector.Cusum(4.0, 8.0)
        values = [cusum.update("10.0.0.3", i * 30.0, "slow%03d.lab" % i, 3) for i in range(40)]
        self.assertLess(max(values), 8.0)

    def test_behavior_separates_dga_from_misconfigured(self):
        args = self._default_args("behavior")

        # Misconfigured client: 25 repeated NXDOMAINs on one stale hostname -> low diversity
        stale_rows = []
        for i in range(25):
            stats = nx_detector.update_window(stale_rows, 1000.0 + i, "oldbackup-42.corp.lab", 3, 60.0)
        total, nx_count, distinct, ratio, diversity = stats
        self.assertEqual(distinct, 1)
        self.assertFalse(nx_detector.is_alert(total, nx_count, ratio, diversity, args))

        # Infected DGA client: 20 distinct NXDOMAINs in 40 s -> high ratio and diversity
        dga_rows = []
        for i in range(20):
            name = nxdga.dga("17082", i, "random")
            stats = nx_detector.update_window(dga_rows, 1000.0 + i * 2.0, name, 3, 60.0)
        total, nx_count, distinct, ratio, diversity = stats
        self.assertEqual(distinct, 20)
        self.assertTrue(nx_detector.is_alert(total, nx_count, ratio, diversity, args))


class TestNxEval(unittest.TestCase):
    def test_summary_counts_benign_run_and_repeats(self):
        results = [
            ["r30x1", "behavior", "30.0", "yes", "25.0", "14", "none"],
            ["r30x2", "behavior", "30.0", "yes", "27.0", "14", "none"],
            ["r2x1", "behavior", "2.0", "no", "-", "-", "none"],
            ["benignx1", "behavior", "0.5", "no", "-", "-", "172.30.10.150"],
            ["benignx2", "behavior", "0.0", "yes", "3.0", "1", "none"],
        ]
        clients = {run[0]: ["172.30.10.150", "172.30.10.160", "172.30.10.170"]
                   for run in results}
        lines = nx_eval.summarize(results, clients)
        self.assertIn("TP=2 FP=2 TN=10 FN=1", lines[0])
        self.assertEqual(nx_eval.base_name("r30x2"), "r30")
        self.assertTrue(any(line.split()[:3] == ["r30", "behavior", "2/2"] for line in lines))
        benign = [line for line in lines if "n/a (benign)" in line]
        # one alert on another client + one on the (idle) infected IP
        self.assertEqual(benign[0].split()[-1], "2")
        self.assertEqual(nx_eval.SERVERS, {"172.30.20.10", "172.30.20.20"})

    def test_find_runs_captures_marker_client(self):
        rows = [
            (100.0, "172.30.10.147", "nxlab-exp-r30-start.lab", "A", 3),
            (102.0, "172.30.10.147", "qkzjfwta.lab", "A", 3),
            (220.0, "172.30.10.147", "nxlab-exp-r30-end.lab", "A", 3),
        ]
        runs = nx_eval.find_runs(rows)
        self.assertEqual(runs, [("r30", 100.0, 220.0, "172.30.10.147")])
        self.assertTrue(nx_eval.DGA_NAME.match("qkzjfwta.lab"))
        self.assertFalse(nx_eval.DGA_NAME.match("oldbackup-42.corp.lab"))
        self.assertFalse(nx_eval.DGA_NAME.match("shpo.lab"))


class TestClientRoles(unittest.TestCase):
    """nxlab_role.sh: every ROLE_PERM gives each role to exactly one client."""

    def _role(self, client, perm, tmp):
        import subprocess
        src = os.path.join(LAB_DIR, client, "_system", "etc", "nxlab", "lab.conf")
        conf = os.path.join(tmp, client + ".conf")
        with open(src) as fh, open(conf, "w") as out:
            out.write(fh.read().replace("ROLE_PERM_TOKEN", str(perm)))
        script = os.path.join(LAB_DIR, client, "_system", "usr", "local", "bin", "nxlab_role.sh")
        role = subprocess.run(["bash", script, conf, os.path.join(tmp, client + ".role")],
                              capture_output=True, text=True, check=True).stdout.strip()
        with open(conf) as fh:
            profile = [l for l in fh.read().splitlines() if l.startswith("BENIGN_PROFILE=")]
        return role, profile

    def test_each_order_is_a_permutation(self):
        import tempfile
        expected_profile = {"benign": "browse,typo,probe", "misconfigured": "browse,typo,stale",
                            "infected": "browse"}
        orders = set()
        for perm in range(60, 120):
            with tempfile.TemporaryDirectory() as tmp:
                roles = []
                for client in ("client1", "client2", "client3"):
                    role, profile = self._role(client, perm, tmp)
                    self.assertEqual(profile, ["BENIGN_PROFILE=" + expected_profile[role]])
                    roles.append(role)
            self.assertEqual(sorted(roles), ["benign", "infected", "misconfigured"])
            orders.add(tuple(roles))
        self.assertEqual(len(orders), 6)

    def test_client_files_identical_except_index(self):
        files = ["_bin/fixlocal.sh", "_bin/prestop", "_system/usr/local/bin/nxlab_role.sh",
                 "_system/usr/local/bin/dga_client.py", "_system/usr/local/bin/nxdga.py",
                 "_system/usr/local/bin/dga_experiment.sh", "_system/usr/local/bin/benign_gen.py",
                 "_system/etc/systemd/system/dga.service"]
        for name in files:
            texts = [open(os.path.join(LAB_DIR, c, name)).read() for c in ("client1", "client2", "client3")]
            self.assertEqual(texts[0], texts[1], name)
            self.assertEqual(texts[0], texts[2], name)
        confs = [open(os.path.join(LAB_DIR, c, "_system/etc/nxlab/lab.conf")).read()
                 .replace("CLIENT_INDEX=%d" % i, "CLIENT_INDEX=N")
                 for i, c in ((1, "client1"), (2, "client2"), (3, "client3"))]
        self.assertEqual(confs[0], confs[1])
        self.assertEqual(confs[0], confs[2])


if __name__ == "__main__":
    unittest.main()
