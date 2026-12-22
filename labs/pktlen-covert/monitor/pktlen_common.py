# Shared codec/stats module, copied identically into every container.
import math
import os
import socket
import struct

MAGIC = b"\xAA\x55"

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0


def crc8(data: bytes, poly: int = 0x07) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 0x80:
                crc = ((crc << 1) ^ poly) & 0xFF
            else:
                crc = (crc << 1) & 0xFF
    return crc


def build_frame(payload: bytes) -> bytes:
    if len(payload) > 255:
        raise ValueError("payload too long for a 1-byte length field")
    body = bytes([len(payload)]) + payload
    return MAGIC + body + bytes([crc8(body)])


class FrameParser:
    # Only emits a payload once MAGIC+len+CRC8 all validate.

    def __init__(self, max_buffer: int = 4096):
        self.buf = bytearray()
        self.max_buffer = max_buffer
        self._frames = []

    def feed_byte(self, b: int):
        self.buf.append(b & 0xFF)
        if len(self.buf) > self.max_buffer:
            del self.buf[: len(self.buf) - self.max_buffer]
        self._try_extract()

    def _try_extract(self):
        while True:
            idx = self.buf.find(MAGIC)
            if idx < 0:
                if len(self.buf) > 1:
                    del self.buf[: len(self.buf) - 1]
                return
            if idx > 0:
                del self.buf[:idx]
            if len(self.buf) < 3:
                return
            length = self.buf[2]
            total = 2 + 1 + length + 1
            if len(self.buf) < total:
                return
            body = bytes(self.buf[2 : 3 + length])
            crc_rx = self.buf[3 + length]
            if crc8(body) == crc_rx:
                payload = bytes(self.buf[3 : 3 + length])
                self._frames.append(payload)
                del self.buf[:total]
            else:
                del self.buf[:2]

    def pop_frame(self):
        if self._frames:
            return self._frames.pop(0)
        return None


def bits_per_symbol(codebook_size: int) -> int:
    b = int(math.log2(codebook_size))
    if 2 ** b != codebook_size:
        raise ValueError("codebook_size must be a power of two")
    return b


def bytes_to_symbols(data: bytes, codebook_size: int):
    # Packs bytes into b-bit symbols, MSB-first, zero-padded.
    b = bits_per_symbol(codebook_size)
    bitstr = "".join(f"{byte:08b}" for byte in data)
    pad = (-len(bitstr)) % b
    bitstr += "0" * pad
    return [int(bitstr[i : i + b], 2) for i in range(0, len(bitstr), b)]


def symbols_to_bytes(symbols, codebook_size: int, n_bytes: int) -> bytes:
    # Inverse of bytes_to_symbols; n_bytes trims the zero-padding.
    b = bits_per_symbol(codebook_size)
    bitstr = "".join(f"{s:0{b}b}" for s in symbols)
    needed = n_bytes * 8
    bitstr = bitstr[:needed]
    return bytes(int(bitstr[i : i + 8], 2) for i in range(0, len(bitstr), 8))


class Codebook:
    """Maps symbol index -> target ICMP payload length, and back."""

    def __init__(self, size: int, base_len: int = 8, step: int = 8):
        self.size = size
        self.base_len = base_len
        self.step = step
        self.lengths = [base_len + i * step for i in range(size)]

    def encode(self, symbol: int) -> int:
        return self.lengths[symbol]

    def decode(self, observed_len: int, tolerance: int = None):
        # Nearest symbol within tolerance bytes, or None.
        if tolerance is None:
            tolerance = self.step // 2
        best_i, best_d = None, None
        for i, L in enumerate(self.lengths):
            d = abs(observed_len - L)
            if best_d is None or d < best_d:
                best_i, best_d = i, d
        if best_d is not None and best_d <= tolerance:
            return best_i
        return None


def shannon_entropy(lengths) -> float:
    if not lengths:
        return 0.0
    counts = {}
    for L in lengths:
        counts[L] = counts.get(L, 0) + 1
    n = len(lengths)
    H = 0.0
    for c in counts.values():
        p = c / n
        H -= p * math.log2(p)
    return H


def normalized_entropy(lengths) -> float:
    # Normalized by window size, not distinct count.
    n = len(lengths)
    if n <= 1:
        return 0.0
    H = shannon_entropy(lengths)
    return H / math.log2(n)


def histogram(lengths, bin_width, lo, hi):
    nbins = max(1, (hi - lo) // bin_width + 1)
    bins = [0] * nbins
    for L in lengths:
        idx = int((max(lo, min(hi, L)) - lo) // bin_width)
        idx = min(idx, nbins - 1)
        bins[idx] += 1
    return bins


def chi_square(observed_hist, baseline_hist) -> float:
    n_obs = sum(observed_hist)
    n_base = sum(baseline_hist)
    if n_obs == 0 or n_base == 0:
        return 0.0
    chi = 0.0
    for o, b in zip(observed_hist, baseline_hist):
        expected = (b / n_base) * n_obs
        if expected < 0.5:
            expected = 0.5
        chi += ((o - expected) ** 2) / expected
    return chi


def anomaly_score(lengths, baseline_hist, bin_width, lo, hi,
                   w_entropy: float = 0.5, w_chi: float = 0.5,
                   chi_scale: float = None) -> float:
    # Low entropy + high chi-square vs. baseline both push toward 1.
    if len(lengths) < 4:
        return 0.0
    ne = normalized_entropy(lengths)
    obs_hist = histogram(lengths, bin_width, lo, hi)
    chi = chi_square(obs_hist, baseline_hist)
    if chi_scale is None:
        chi_scale = max(1.0, 4.0 * len(lengths))
    chi_norm = min(1.0, chi / chi_scale)
    return w_entropy * (1.0 - ne) + w_chi * chi_norm


def inet_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def build_icmp_echo(ident: int, seq: int, payload: bytes,
                     icmp_type: int = ICMP_ECHO_REQUEST) -> bytes:
    header = struct.pack("!BBHHH", icmp_type, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    csum = inet_checksum(header + payload)
    header = struct.pack("!BBHHH", icmp_type, 0, csum, ident & 0xFFFF, seq & 0xFFFF)
    return header + payload


def random_payload(n: int) -> bytes:
    return os.urandom(max(0, n))


class IcmpEchoFrame:
    __slots__ = ("src_ip", "dst_ip", "icmp_type", "ident", "seq", "payload_len", "payload")

    def __init__(self, src_ip, dst_ip, icmp_type, ident, seq, payload_len, payload):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.icmp_type = icmp_type
        self.ident = ident
        self.seq = seq
        self.payload_len = payload_len
        self.payload = payload


def parse_eth_ip_icmp(frame: bytes):
    # Returns None if not an IPv4/ICMP frame.
    if len(frame) < 34:
        return None
    eth_proto = struct.unpack("!H", frame[12:14])[0]
    if eth_proto != 0x0800:  # not IPv4
        return None
    ip_hdr = frame[14:34]
    ihl = (ip_hdr[0] & 0x0F) * 4
    proto = ip_hdr[9]
    if proto != 1:  # not ICMP
        return None
    total_len = struct.unpack("!H", ip_hdr[2:4])[0]
    icmp_start = 14 + ihl
    icmp_end = 14 + total_len
    if icmp_end > len(frame) or icmp_end - icmp_start < 8:
        return None
    icmp = frame[icmp_start:icmp_end]
    icmp_type = icmp[0]
    ident, seq = struct.unpack("!HH", icmp[4:8])
    payload = icmp[8:]
    src_ip = socket.inet_ntoa(ip_hdr[12:16])
    dst_ip = socket.inet_ntoa(ip_hdr[16:20])
    return IcmpEchoFrame(src_ip, dst_ip, icmp_type, ident, seq, len(payload), payload)


def open_capture_socket(iface: str, timeout: float = None) -> socket.socket:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    s.bind((iface, 0))
    if timeout is not None:
        s.settimeout(timeout)
    return s


def open_icmp_send_socket() -> socket.socket:
    return socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
