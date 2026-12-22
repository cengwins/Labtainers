#!/usr/bin/env python3
PREAMBLE = 0xA5


def crc8(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 0x80:
                crc = ((crc << 1) ^ 0x07) & 0xFF
            else:
                crc = (crc << 1) & 0xFF
    return crc


class _UrgField:

    def __init__(self, name, bits):
        self.name = name
        self.bits = bits
        self.data_bits = bits - 1
        self.marker = 1 << (bits - 1)

    def embed(self, header, value):
        header['flag_urg'] = 0
        header['urg_ptr'] = self.marker | (value & (self.marker - 1))

    def extract(self, header):
        if header['flag_urg'] == 0 and header['urg_ptr'] != 0:
            return True, header['urg_ptr'] & (self.marker - 1)
        return False, 0

    def anomaly(self, header):
        return header['flag_urg'] == 0 and header['urg_ptr'] != 0


class _ReservedField:

    name = 'reserved4'
    bits = 4
    data_bits = 3
    marker = 1 << 3

    def embed(self, header, value):
        header['reserved'] = self.marker | (value & (self.marker - 1))

    def extract(self, header):
        if header.get('reserved', 0) != 0:
            return True, header['reserved'] & (self.marker - 1)
        return False, 0

    def anomaly(self, header):
        return header.get('reserved', 0) != 0


FIELDS = {
    'urgptr':   _UrgField('urgptr', 16),
    'urgptr8':  _UrgField('urgptr8', 8),
    'reserved4': _ReservedField(),
}


FIELD_IDS = ['urgptr', 'urgptr8', 'reserved4']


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
    return bytes([PREAMBLE]) + body + bytes([crc8(body)])


def parse_frame_from_bits(bits):
    pre = _bytes_to_bits(bytes([PREAMBLE]))
    n = len(bits)
    i = 0
    while i + 8 <= n:
        if bits[i:i + 8] == pre:

            if i + 16 <= n:
                length = _bits_to_int(bits[i + 8:i + 16])
                need = 8 + 8 + length * 8 + 8
                if i + need <= n:
                    body_bits = bits[i + 8:i + 16 + length * 8]
                    crc_bits = bits[i + 16 + length * 8:i + need]
                    body = bytes(_bits_to_int(body_bits[j:j + 8])
                                 for j in range(0, len(body_bits), 8))
                    if crc8(body) == _bits_to_int(crc_bits):
                        return body[1:1 + length]
        i += 1
    return None


def encode(secret, field, redundancy=3):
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

