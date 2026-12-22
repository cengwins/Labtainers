#!/usr/bin/env python3
import random
import socket
import struct
import sys

import covert_channel as cc
import covert_features as cf
import tcpkit

random.seed(1234)
FAILS = []


def check(cond, msg):
    print(('  ok  ' if cond else 'FAIL  ') + msg)
    if not cond:
        FAILS.append(msg)


# 1. frame + CRC
secret = b'a1b2c3d4e5f6'
bits = cc._bytes_to_bits(cc.build_frame(secret))
check(cc.parse_frame_from_bits(bits) == secret, 'clean frame parses back')
bad = bits[:]
bad[20] ^= 1
check(cc.parse_frame_from_bits(bad) != secret, 'single-bit corruption rejected by CRC')

# 2. encode/decode per field, loud
for fname in cc.FIELD_IDS:
    field = cc.FIELDS[fname]
    vals = cc.encode(secret, field, redundancy=3)
    check(cc.decode(vals, field) == secret, f'{fname}: encode->decode round-trips')

# 3. stealth: interleaved cover segments, receiver still recovers
field = cc.FIELDS['urgptr']
for sp in (2, 5, 10):
    vals = cc.encode(secret, field, redundancy=3)
    recovered = []
    anom = tot = 0
    for v in vals:
        for _ in range(sp - 1):
            h = {'flag_urg': 0, 'urg_ptr': 0, 'reserved': 0}
            tot += 1
            if field.anomaly(h):
                anom += 1
            isc, dv = field.extract(h)
            if isc:
                recovered.append(dv)
        h = {'flag_urg': 0, 'urg_ptr': 0, 'reserved': 0}
        field.embed(h, v)
        tot += 1
        anom += 1 if field.anomaly(h) else 0
        isc, dv = field.extract(h)
        if isc:
            recovered.append(dv)
    check(cc.decode(recovered, field) == secret,
          f'stealth stego_period={sp:d} recovers (anomaly density {anom / tot:.2f})')

# 4. redundancy under light (10%) loss
oks = 0
for _ in range(30):
    vals = cc.encode(secret, field, redundancy=6)
    kept = [v for v in vals if random.random() >= 0.10]
    oks += (cc.decode(kept, field) == secret)
check(oks >= 28, f'redundancy survives 10% loss ({oks:d}/30)')

# 5. raw header build/parse + feature extraction
src, dst = '172.25.10.20', '203.0.113.20'
h = {'sport': 44000, 'dport': 9000, 'seq': 1000, 'ack': 1, 'flag_ack': 1, 'flag_psh': 1}
field.embed(h, 0x1234 & (field.marker - 1))
seg = tcpkit.build_tcp(src, dst, h, payload=b'GET / HTTP/1.0\r\n')
pseudo = struct.pack('!4s4sBBH', socket.inet_aton(src), socket.inet_aton(dst),
                     0, socket.IPPROTO_TCP, len(seg))
check(tcpkit._checksum(pseudo + seg) == 0, 'TCP checksum verifies')
ph = tcpkit.parse_tcp(seg)
feats = cf.extract(ph)
check(feats['urg_anomaly'] == 1, 'detector flags covert segment (urg anomaly)')

hb = {'sport': 51000, 'dport': 80, 'seq': 5, 'ack': 9, 'flag_ack': 1, 'flag_psh': 1}
pb = tcpkit.parse_tcp(tcpkit.build_tcp(dst, src, hb, b'HTTP/1.0 200 OK\r\n'))
fb = cf.extract(pb)
check(fb['urg_anomaly'] == 0 and fb['reserved_anomaly'] == 0,
      'detector leaves benign segment unflagged')

# reserved-field variant
hr = {'sport': 44100, 'dport': 9000, 'flag_ack': 1}
cc.FIELDS['reserved4'].embed(hr, 0x5)
pr = tcpkit.parse_tcp(tcpkit.build_tcp(src, dst, hr, b'x'))
check(cf.extract(pr)['reserved_anomaly'] == 1, 'detector flags reserved-bits covert segment')

print()
if FAILS:
    print(f'RESULT: {len(FAILS):d} FAILURE(S)')
    sys.exit(1)
print('RESULT: ALL CHECKS PASS')
