#!/usr/bin/env python3
"""
covert_channel.py  --  Shared covert-channel framing and TCP header-field
encoding for the tcp-covert Labtainer exercise.

This module is intentionally self-contained (Python standard library only) so
that the same code runs, unmodified, on the attacker (sender), the target
(receiver) and -- for the field definitions -- the gateway (detector).

A "covert frame" is a self-delimiting, self-verifying byte string:

    +----------+--------+------------------+--------+
    | PREAMBLE |  LEN   |      SECRET      |  CRC8  |
    |  1 byte  | 1 byte |     LEN bytes    | 1 byte |
    +----------+--------+------------------+--------+

The frame is serialised to a bit string (MSB first) and chopped into
`data_bits`-wide groups.  Each group travels in ONE TCP segment, carried in a
chosen, normally-unused header field (see FIELDS below).  The most significant
bit of the field is reserved as a "covert present" marker so that a field value
of zero is unambiguously an ordinary (cover) segment and any non-zero value is a
covert segment.  This lets the sender freely interleave conformant cover
segments between covert ones (the stealth / rate knob) without the receiver ever
confusing the two.

The whole frame is transmitted `redundancy` times back to back; the receiver
scans the reassembled bit stream for the first copy that parses and whose CRC
checks, so a handful of lost or reordered segments do not break delivery.
"""

PREAMBLE = 0xA5


# --------------------------------------------------------------------------
# CRC-8 (polynomial 0x07, the ATM/ITU-T I.432.1 variant).  Small, standard,
# good enough to reject a corrupted redundant copy.
# --------------------------------------------------------------------------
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


# --------------------------------------------------------------------------
# Covert field table.
#
# Each entry describes WHERE a covert segment hides data and WHAT makes a
# segment anomalous.  `bits` is the full width of the storage location; the top
# bit is the covert marker, so `data_bits` = bits - 1 are usable for payload.
#
# embed(header, value):   write `value` (0..2**data_bits-1) into a header dict
# extract(header):        -> (is_covert, data_value) read back from a header
# anomaly(header):        -> True if the segment violates protocol conformance
#                            for this field (used by the blind detector)
#
# A "header" is a plain dict with the keys produced by tcpkit.parse_tcp():
#   flag_urg (0/1), urg_ptr (16 bit), reserved (4 bit), ...
# --------------------------------------------------------------------------
class _UrgField:
    """TCP urgent pointer used while the URG control flag is clear.

    RFC 9293: when URG is not set the urgent pointer field is not significant
    and senders set it to zero.  A non-zero urgent pointer with URG=0 is both
    unused in practice and invisible to payload inspection -- an ideal storage
    channel."""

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
    """The four reserved bits that follow the TCP data-offset field.

    RFC 9293: reserved bits must be zero when sent.  Any non-zero value is a
    conformance violation and, like the urgent pointer, is never examined by
    payload-oriented middleboxes."""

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
    'urgptr':   _UrgField('urgptr', 16),    # 15 data bits / segment  (loud)
    'urgptr8':  _UrgField('urgptr8', 8),    #  7 data bits / segment  (medium)
    'reserved4': _ReservedField(),          #  3 data bits / segment  (stealth)
}

# Order matters only for the numeric id used by parameterization.
FIELD_IDS = ['urgptr', 'urgptr8', 'reserved4']


def field_by_id(i):
    return FIELDS[FIELD_IDS[int(i) % len(FIELD_IDS)]]


# --------------------------------------------------------------------------
# bit helpers (MSB first)
# --------------------------------------------------------------------------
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


# --------------------------------------------------------------------------
# frame <-> byte string
# --------------------------------------------------------------------------
def build_frame(secret):
    if isinstance(secret, str):
        secret = secret.encode('utf-8', 'replace')
    if len(secret) > 255:
        raise ValueError('secret too long for 1-byte length field (max 255)')
    body = bytes([len(secret)]) + secret
    return bytes([PREAMBLE]) + body + bytes([crc8(body)])


def parse_frame_from_bits(bits):
    """Scan a bit list for the first valid covert frame.  Returns the secret
    bytes, or None if no complete, CRC-valid frame is present yet."""
    pre = _bytes_to_bits(bytes([PREAMBLE]))
    n = len(bits)
    i = 0
    while i + 8 <= n:
        if bits[i:i + 8] == pre:
            # need at least preamble+len
            if i + 16 <= n:
                length = _bits_to_int(bits[i + 8:i + 16])
                need = 8 + 8 + length * 8 + 8      # pre+len+secret+crc
                if i + need <= n:
                    body_bits = bits[i + 8:i + 16 + length * 8]
                    crc_bits = bits[i + 16 + length * 8:i + need]
                    body = bytes(_bits_to_int(body_bits[j:j + 8])
                                 for j in range(0, len(body_bits), 8))
                    if crc8(body) == _bits_to_int(crc_bits):
                        return body[1:1 + length]
        i += 1
    return None


# --------------------------------------------------------------------------
# high level: secret -> list of per-segment field data values, and back
# --------------------------------------------------------------------------
def encode(secret, field, redundancy=3):
    """Return the ordered list of (data) values to place in successive covert
    segments.  Each value is in [0, 2**field.data_bits)."""
    bits = _bytes_to_bits(build_frame(secret)) * int(redundancy)
    db = field.data_bits
    values = []
    for off in range(0, len(bits), db):
        chunk = bits[off:off + db]
        if len(chunk) < db:                     # pad final group
            chunk = chunk + [0] * (db - len(chunk))
        values.append(_bits_to_int(chunk))
    return values


def decode(values, field):
    """Inverse of encode(): given data values recovered from covert segments
    (in arrival order), return the secret bytes or None."""
    db = field.data_bits
    bits = []
    for v in values:
        bits.extend(_int_to_bits(v, db))
    return parse_frame_from_bits(bits)
