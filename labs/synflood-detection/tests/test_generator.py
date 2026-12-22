#!/usr/bin/env python3
"""Raw packet construction tests; run on Linux, without transmitting packets."""
import importlib.util
from pathlib import Path
import socket
import struct
import sys
import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))


@unittest.skipUnless(sys.platform.startswith("linux"), "Generator uses Linux fcntl")
class GeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = Path(__file__).resolve().parents[1] / "attacker/_bin/generate_syn.py"
        spec = importlib.util.spec_from_file_location("generate_syn", source)
        cls.gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.gen)

    def test_internet_checksum_known_vector(self):
        # RFC 1071 section 3's 16-bit arithmetic example, complemented sum.
        data = bytes.fromhex("0001 f203 f4f5 f6f7")
        self.assertEqual(self.gen.checksum(data), 0x220d)

    def test_syn_header_fields_and_pseudoheader_checksum(self):
        header = self.gen.syn_header(40000, 0x12345678)
        fields = struct.unpack("!HHIIBBHHH", header)
        self.assertEqual(fields[:6], (40000, 8080, 0x12345678, 0, 0x50, 2))
        pseudo = socket.inet_aton(self.gen.SOURCE) + socket.inet_aton(self.gen.TARGET)
        pseudo += struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(header))
        self.assertEqual(self.gen.checksum(pseudo + header), 0)


if __name__ == "__main__":
    unittest.main()

