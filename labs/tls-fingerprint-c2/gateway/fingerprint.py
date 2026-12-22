#!/usr/bin/env python3
"""
Passive TLS ClientHello fingerprinting (JA3 and JA4) without decryption.

Reads a pcap file or sniffs a live interface, reassembles the client side of
each TCP stream until a complete ClientHello is available, parses it and
prints one line per handshake.

References: JA3 (Salesforce, BSD-3-Clause), JA4 specification (FoxIO,
BSD-3-Clause for JA4 TLS client fingerprinting), RFC 8446, RFC 8701.
"""

import argparse
import datetime
import fcntl
import hashlib
import os
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
SIOCGIFADDR = 0x8915

EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000a
EXT_EC_POINT_FORMATS = 0x000b
EXT_SIGNATURE_ALGORITHMS = 0x000d
EXT_ALPN = 0x0010
EXT_SUPPORTED_VERSIONS = 0x002b

TLS_VERSION_LABELS = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
    0x0002: "s2",
    0xfeff: "d1",
    0xfefd: "d2",
    0xfefc: "d3",
}


def is_grease(value):
    return (value & 0x0f0f) == 0x0a0a and (value >> 8) == (value & 0xff)


def without_grease(values):
    result = []
    for value in values:
        if not is_grease(value):
            result.append(value)
    return result


class ParseError(Exception):
    pass


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, n):
        if self.pos + n > len(self.data):
            raise ParseError("truncated")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack("!H", self.take(2))[0]

    def u24(self):
        b = self.take(3)
        return (b[0] << 16) | (b[1] << 8) | b[2]

    def vector(self, length_size):
        if length_size == 1:
            n = self.u8()
        elif length_size == 2:
            n = self.u16()
        else:
            n = self.u24()
        return self.take(n)

    def remaining(self):
        return len(self.data) - self.pos


def u16_list(data):
    count = len(data) // 2
    return list(struct.unpack("!%dH" % count, data[:count * 2]))


def parse_client_hello(body):
    r = Reader(body)
    hello = {
        "legacy_version": r.u16(),
        "ciphers": [],
        "extensions": [],
        "sni": "",
        "groups": [],
        "point_formats": [],
        "sig_algs": [],
        "alpn": [],
        "versions": [],
    }
    r.take(32)
    r.vector(1)
    hello["ciphers"] = u16_list(r.vector(2))
    r.vector(1)
    if r.remaining() == 0:
        return hello
    ext_reader = Reader(r.vector(2))
    while ext_reader.remaining() >= 4:
        ext_type = ext_reader.u16()
        ext_data = ext_reader.vector(2)
        hello["extensions"].append(ext_type)
        parse_extension(hello, ext_type, ext_data)
    return hello


def parse_extension(hello, ext_type, data):
    try:
        r = Reader(data)
        if ext_type == EXT_SERVER_NAME and data:
            names = Reader(r.vector(2))
            while names.remaining() >= 3:
                name_type = names.u8()
                name = names.vector(2)
                if name_type == 0:
                    hello["sni"] = name.decode("ascii", "replace")
                    break
        elif ext_type == EXT_SUPPORTED_GROUPS:
            hello["groups"] = u16_list(r.vector(2))
        elif ext_type == EXT_EC_POINT_FORMATS:
            hello["point_formats"] = list(r.vector(1))
        elif ext_type == EXT_SIGNATURE_ALGORITHMS:
            hello["sig_algs"] = u16_list(r.vector(2))
        elif ext_type == EXT_ALPN:
            protos = Reader(r.vector(2))
            while protos.remaining() > 0:
                hello["alpn"].append(protos.vector(1))
        elif ext_type == EXT_SUPPORTED_VERSIONS:
            hello["versions"] = u16_list(r.vector(1))
    except ParseError:
        pass


def ja3_string(hello):
    fields = [
        str(hello["legacy_version"]),
        "-".join(str(v) for v in without_grease(hello["ciphers"])),
        "-".join(str(v) for v in without_grease(hello["extensions"])),
        "-".join(str(v) for v in without_grease(hello["groups"])),
        "-".join(str(v) for v in hello["point_formats"]),
    ]
    return ",".join(fields)


def ja3(hello):
    return hashlib.md5(ja3_string(hello).encode()).hexdigest()


def alpn_label(hello):
    if not hello["alpn"] or not hello["alpn"][0]:
        return "00"
    value = hello["alpn"][0]
    first = chr(value[0])
    last = chr(value[-1])
    if first.isascii() and first.isalnum() and last.isascii() and last.isalnum():
        return first + last
    hex_value = value.hex()
    return hex_value[0] + hex_value[-1]


def tls_version_label(hello):
    versions = without_grease(hello["versions"])
    version = max(versions) if versions else hello["legacy_version"]
    return TLS_VERSION_LABELS.get(version, "00")


def short_sha256(text):
    if not text:
        return "000000000000"
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def ja4_parts(hello):
    ciphers = without_grease(hello["ciphers"])
    extensions = without_grease(hello["extensions"])
    sni_flag = "d" if EXT_SERVER_NAME in extensions else "i"
    part_a = "t%s%s%02d%02d%s" % (
        tls_version_label(hello),
        sni_flag,
        min(len(ciphers), 99),
        min(len(extensions), 99),
        alpn_label(hello),
    )
    cipher_text = ",".join(sorted("%04x" % c for c in ciphers))
    kept = []
    for ext in extensions:
        if ext != EXT_SERVER_NAME and ext != EXT_ALPN:
            kept.append("%04x" % ext)
    ext_text = ",".join(sorted(kept))
    sig_text = ",".join("%04x" % s for s in hello["sig_algs"])
    if ext_text and sig_text:
        ext_text = ext_text + "_" + sig_text
    return part_a, cipher_text, ext_text


def ja4(hello):
    part_a, cipher_text, ext_text = ja4_parts(hello)
    return "%s_%s_%s" % (part_a, short_sha256(cipher_text), short_sha256(ext_text))


def ja4_raw(hello):
    return "%s_%s_%s" % ja4_parts(hello)


def offers_pq_group(hello):
    for group in hello["groups"]:
        if group in (0x11ec, 0x11eb, 0x11ed, 0x6399):
            return True
    return False


def extract_client_hello(stream):
    """Return the ClientHello body from reassembled client bytes.

    Returns None while more bytes are needed and False if the stream is not a
    TLS handshake that starts with a ClientHello.
    """
    handshake = bytearray()
    pos = 0
    while True:
        if len(stream) < pos + 5:
            return None
        content_type = stream[pos]
        if content_type != 0x16 or stream[pos + 1] != 0x03:
            return False
        record_len = struct.unpack("!H", stream[pos + 3:pos + 5])[0]
        if len(stream) < pos + 5 + record_len:
            return None
        handshake.extend(stream[pos + 5:pos + 5 + record_len])
        pos += 5 + record_len
        if len(handshake) >= 4:
            if handshake[0] != 1:
                return False
            hs_len = (handshake[1] << 16) | (handshake[2] << 8) | handshake[3]
            if len(handshake) >= 4 + hs_len:
                return bytes(handshake[4:4 + hs_len])


class Packet:
    __slots__ = ("ts", "src", "dst", "sport", "dport", "seq", "flags", "payload")


def decode_ip(data, ts):
    if len(data) < 20 or (data[0] >> 4) != 4:
        return None
    ihl = (data[0] & 0x0f) * 4
    total = struct.unpack("!H", data[2:4])[0]
    if data[9] != 6:
        return None
    data = data[:total] if total else data
    tcp = data[ihl:]
    if len(tcp) < 20:
        return None
    offset = (tcp[12] >> 4) * 4
    pkt = Packet()
    pkt.ts = ts
    pkt.src = socket.inet_ntoa(data[12:16])
    pkt.dst = socket.inet_ntoa(data[16:20])
    pkt.sport, pkt.dport, pkt.seq = struct.unpack("!HHI", tcp[:8])
    pkt.flags = tcp[13]
    pkt.payload = bytes(tcp[offset:])
    return pkt


def decode_frame(data, linktype, ts):
    if linktype == 1:
        ethertype = struct.unpack("!H", data[12:14])[0]
        start = 14
        while ethertype in (0x8100, 0x88a8) and len(data) >= start + 4:
            ethertype = struct.unpack("!H", data[start + 2:start + 4])[0]
            start += 4
        if ethertype != 0x0800:
            return None
        return decode_ip(data[start:], ts)
    if linktype == 113:
        if struct.unpack("!H", data[14:16])[0] != 0x0800:
            return None
        return decode_ip(data[16:], ts)
    if linktype == 276:
        if struct.unpack("!H", data[0:2])[0] != 0x0800:
            return None
        return decode_ip(data[20:], ts)
    if linktype in (101, 228, 12, 14):
        return decode_ip(data, ts)
    return None


class FlowTable:
    """Reassembles the first bytes sent by each TCP client."""

    MAX_FLOWS = 20000
    MAX_BYTES = 65536

    def __init__(self):
        self.flows = {}

    def feed(self, pkt):
        key = (pkt.src, pkt.sport, pkt.dst, pkt.dport)
        state = self.flows.get(key)
        if pkt.flags & 0x05:
            if state is not None and not pkt.payload:
                del self.flows[key]
            return None
        if pkt.flags & 0x02 and not pkt.flags & 0x10:
            self.flows[key] = {"base": (pkt.seq + 1) & 0xffffffff, "segs": {}, "ts": None, "done": False}
            self.trim()
            return None
        if not pkt.payload:
            return None
        if state is None:
            state = {"base": pkt.seq, "segs": {}, "ts": None, "done": False}
            self.flows[key] = state
            self.trim()
        if state["done"]:
            return None
        offset = (pkt.seq - state["base"]) & 0xffffffff
        if offset > self.MAX_BYTES:
            return None
        if state["ts"] is None or offset == 0:
            state["ts"] = pkt.ts if state["ts"] is None else min(state["ts"], pkt.ts)
        previous = state["segs"].get(offset, b"")
        if len(pkt.payload) > len(previous):
            state["segs"][offset] = pkt.payload
        stream = self.contiguous(state["segs"])
        body = extract_client_hello(stream)
        if body is None:
            if len(stream) > self.MAX_BYTES:
                state["done"] = True
            return None
        state["done"] = True
        state["segs"] = {}
        if body is False:
            return None
        return key, state["ts"], body

    @staticmethod
    def contiguous(segs):
        out = bytearray()
        for offset in sorted(segs):
            if offset > len(out):
                break
            chunk = segs[offset]
            end = offset + len(chunk)
            if end > len(out):
                out.extend(chunk[len(out) - offset:])
        return bytes(out)

    def trim(self):
        if len(self.flows) > self.MAX_FLOWS:
            for key in list(self.flows)[: self.MAX_FLOWS // 2]:
                del self.flows[key]


class Handshake:
    __slots__ = ("ts", "src", "sport", "dst", "dport", "hello", "sni", "ja3", "ja3_string", "ja4", "ja4_raw", "pq")

    def __init__(self, key, ts, hello):
        self.ts = ts
        self.src, self.sport, self.dst, self.dport = key
        self.hello = hello
        self.sni = hello["sni"] or "-"
        self.ja3 = ja3(hello)
        self.ja3_string = ja3_string(hello)
        self.ja4 = ja4(hello)
        self.ja4_raw = ja4_raw(hello)
        self.pq = offers_pq_group(hello)

    def line(self, verbose=False):
        stamp = datetime.datetime.fromtimestamp(self.ts).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        text = "%s %s:%d -> %s:%d sni=%s ja3=%s ja4=%s pq=%s" % (
            stamp, self.src, self.sport, self.dst, self.dport, self.sni, self.ja3, self.ja4,
            "yes" if self.pq else "no",
        )
        if verbose:
            text += "\n    ja3_string=%s\n    ja4_raw=%s" % (self.ja3_string, self.ja4_raw)
        return text


def handshakes_from_packets(packets):
    table = FlowTable()
    for pkt in packets:
        if pkt is None:
            continue
        result = table.feed(pkt)
        if result is None:
            continue
        key, ts, body = result
        try:
            hello = parse_client_hello(body)
        except ParseError:
            continue
        yield Handshake(key, ts, hello)


def read_pcap(path):
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            raise SystemExit("%s: not a pcap file" % path)
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            raise SystemExit("%s is pcapng; capture with tcpdump -w or convert with editcap -F pcap" % path)
        else:
            raise SystemExit("%s: unknown capture format" % path)
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0fffffff
        divisor = 1e9 if nano else 1e6
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, _ = struct.unpack(endian + "IIII", rec)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield decode_frame(data, linktype, sec + frac / divisor)


def interface_addresses():
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    result = {}
    try:
        for _, name in socket.if_nameindex():
            try:
                packed = struct.pack("256s", name[:15].encode())
                raw = fcntl.ioctl(probe.fileno(), SIOCGIFADDR, packed)
                result[name] = socket.inet_ntoa(raw[20:24])
            except OSError:
                pass
    finally:
        probe.close()
    return result


def resolve_interface(name, prefix):
    if name != "auto":
        return name
    for iface, address in interface_addresses().items():
        if address.startswith(prefix):
            return iface
    raise SystemExit("no interface with an address in %s*; use -i" % prefix)


def live_packets(iface):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    while True:
        data = sock.recv(65535)
        yield decode_frame(data, 1, time.time())


def packet_source(args):
    if args.read:
        return read_pcap(args.read)
    iface = resolve_interface(args.interface, args.internal_prefix)
    print("listening on %s" % iface, flush=True)
    return live_packets(iface)


def add_source_arguments(parser):
    parser.add_argument("-r", "--read", help="read packets from a pcap file")
    parser.add_argument("-i", "--interface", default="auto",
                        help="interface to sniff (default: the internal LAN interface)")
    parser.add_argument("--internal-prefix", default="172.25.1.",
                        help="address prefix used to find the internal interface")


LAB_LOG_DIR = "/var/log/tlslab"


def lab_log(name, text):
    """Append a line to the lab's log, which the automated assessment reads."""
    try:
        with open(os.path.join(LAB_LOG_DIR, name), "a") as log:
            log.write(text + "\n")
    except OSError:
        pass


def emit(name, text):
    print(text, flush=True)
    lab_log(name, text)


def main():
    parser = argparse.ArgumentParser(description="Print JA3/JA4 fingerprints of TLS ClientHellos")
    add_source_arguments(parser)
    parser.add_argument("-v", "--verbose", action="store_true", help="also print the raw JA3 and JA4 strings")
    args = parser.parse_args()
    count = 0
    try:
        for handshake in handshakes_from_packets(packet_source(args)):
            emit("fingerprint.log", handshake.line(args.verbose))
            count += 1
    except KeyboardInterrupt:
        pass
    print("%d ClientHello(s)" % count, file=sys.stderr)


if __name__ == "__main__":
    main()
