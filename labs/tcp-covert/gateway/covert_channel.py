#!/usr/bin/env python3
import hashlib

PREAMBLE = b'\xA5\x5A'
DEFAULT_PERIODS = (1, 2, 3, 4, 5, 8, 10, 16, 24, 32, 40, 48, 64)


def crc16(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def keystream_mask(channel_key, seq, mask):
    if not channel_key:
        return 0
    key_bytes = channel_key.encode('utf-8') if isinstance(channel_key, str) else channel_key
    digest = hashlib.blake2s(key_bytes + seq.to_bytes(4, 'big'), digest_size=2).digest()
    return int.from_bytes(digest, 'big') & mask


class _WinLsbField:
    def __init__(self, name, bits):
        self.name = name
        self.bits = bits
        self.data_bits = bits
        self.mask = (1 << bits) - 1

    def embed(self, header, value, base_window=64240, channel_key=''):
        seq = header.get('seq', 0) & 0xFFFFFFFF
        ks = keystream_mask(channel_key, seq, self.mask)
        encoded = (value ^ ks) & self.mask
        header['window'] = (base_window & ~self.mask) | encoded

    def extract(self, header, channel_key=''):
        seq = header.get('seq', 0) & 0xFFFFFFFF
        ks = keystream_mask(channel_key, seq, self.mask)
        raw = header.get('window', 0) & self.mask
        return (raw ^ ks) & self.mask


FIELDS = {
    'win_lsb4': _WinLsbField('win_lsb4', 4),
    'win_lsb2': _WinLsbField('win_lsb2', 2),
    'win_lsb1': _WinLsbField('win_lsb1', 1),
}

FIELD_IDS = ['win_lsb4', 'win_lsb2', 'win_lsb1']


def field_by_id(i):
    return FIELDS[FIELD_IDS[int(i) % len(FIELD_IDS)]]


def _bytes_to_bits(data):
    bits = []
    for b in data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    return bits


def _bits_to_int(bits):
    v = 0
    for bit in bits:
        v = (v << 1) | bit
    return v


def _int_to_bits(value, width):
    return [(value >> i) & 1 for i in range(width - 1, -1, -1)]


def build_frame(secret):
    if isinstance(secret, str):
        secret = secret.encode('utf-8', 'replace')
    if len(secret) > 255:
        raise ValueError('secret too long for 1-byte length field (max 255)')
    body = bytes([len(secret)]) + secret
    chk = crc16(body)
    return PREAMBLE + body + chk.to_bytes(2, 'big')


def parse_frame_from_bits(bits):
    pre = _bytes_to_bits(PREAMBLE)
    n = len(bits)
    i = 0
    while i + 16 <= n:
        if bits[i:i + 16] == pre:
            if i + 24 <= n:
                length = _bits_to_int(bits[i + 16:i + 24])
                need = 16 + 8 + length * 8 + 16
                if i + need <= n:
                    body_bits = bits[i + 16:i + 24 + length * 8]
                    crc_bits = bits[i + 24 + length * 8:i + need]
                    body = bytes(_bits_to_int(body_bits[j:j + 8])
                                 for j in range(0, len(body_bits), 8))
                    if crc16(body) == _bits_to_int(crc_bits):
                        return body[1:1 + length]
        i += 1
    return None


def encode(secret, field, redundancy=2):
    bits = _bytes_to_bits(build_frame(secret)) * int(redundancy)
    db = field.data_bits
    values = []
    for off in range(0, len(bits), db):
        chunk = bits[off:off + db]
        if len(chunk) < db:
            chunk = chunk + [0] * (db - len(chunk))
        values.append(_bits_to_int(chunk))
    return values


def decode(values, field):
    db = field.data_bits
    bits = []
    for v in values:
        bits.extend(_int_to_bits(v, db))
    return parse_frame_from_bits(bits)


def decode_candidates(values, field, periods=DEFAULT_PERIODS):
    min_vals = (40 + field.data_bits - 1) // field.data_bits
    if len(values) < min_vals:
        return None
    for p in periods:
        sampled = values[::p]
        if len(sampled) < min_vals:
            continue
        secret = decode(sampled, field)
        if secret is not None:
            return secret
    return None
