#!/usr/bin/env python3
import argparse
import os
import random
import socket
import struct
import sys
import tempfile
from unittest import mock

import covert_channel as cc
import covert_features as cf
import detector
import tcpkit

random.seed(1234)
FAILS = []


def check(cond, msg):
    print(('  ok  ' if cond else 'FAIL  ') + msg)
    if not cond:
        FAILS.append(msg)


secret = b'a1b2c3d4e5f6'
bits = cc._bytes_to_bits(cc.build_frame(secret))
check(cc.parse_frame_from_bits(bits) == secret, 'clean frame parses back')
bad = bits[:]
bad[20] ^= 1
check(cc.parse_frame_from_bits(bad) != secret, 'single-bit corruption rejected by CRC')

for fname in cc.FIELD_IDS:
    field = cc.FIELDS[fname]
    vals = cc.encode(secret, field, redundancy=3)
    check(cc.decode(vals, field) == secret, f'{fname}: encode->decode round-trips')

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
          f'stealth stego_period={sp} recovers (anomaly density {anom / tot:.2f})')

oks = 0
for _ in range(30):
    vals = cc.encode(secret, field, redundancy=6)
    kept = [v for v in vals if random.random() >= 0.10]
    oks += (cc.decode(kept, field) == secret)
check(oks >= 28, f'redundancy survives 10% loss ({oks}/30)')

src, dst = '172.25.10.20', '203.0.113.20'
h = {'sport': 44000, 'dport': 9000, 'seq': 1000, 'ack': 1, 'flag_ack': 1, 'flag_psh': 1}
field.embed(h, 0x1234 & (field.marker - 1))
seg = tcpkit.build_tcp_packet(src, dst, h, payload=b'GET / HTTP/1.0\r\n')
pseudo = struct.pack('!4s4sBBH', socket.inet_aton(src), socket.inet_aton(dst),
                     0, socket.IPPROTO_TCP, len(seg))
check(tcpkit._checksum(pseudo + seg) == 0, 'TCP checksum verifies')
ph = tcpkit.parse_tcp(seg)
feats = cf.extract(ph)
check(feats['urg_anomaly'] == 1, 'detector flags covert segment (urg anomaly)')

hb = {'sport': 51000, 'dport': 80, 'seq': 5, 'ack': 9, 'flag_ack': 1, 'flag_psh': 1}
pb = tcpkit.parse_tcp(tcpkit.build_tcp_packet(dst, src, hb, b'HTTP/1.0 200 OK\r\n'))
fb = cf.extract(pb)
check(fb['urg_anomaly'] == 0 and fb['reserved_anomaly'] == 0,
      'detector leaves benign segment unflagged')

hr = {'sport': 44100, 'dport': 9000, 'flag_ack': 1}
cc.FIELDS['reserved4'].embed(hr, 0x5)
pr = tcpkit.parse_tcp(tcpkit.build_tcp_packet(src, dst, hr, b'x'))
check(cf.extract(pr)['reserved_anomaly'] == 1, 'detector flags reserved-bits covert segment')

check(tcpkit.parse_ip_packet(b'\x40' + b'\x00' * 19) is None, 'rejects IPv4 ihl < 20')
check(tcpkit.parse_ip_packet(b'\x45\x00\x00\x04' + b'\x00' * 16) is None, 'rejects IPv4 total < ihl')
check(tcpkit.parse_tcp(struct.pack('!HHLLBBHHH', 1, 2, 0, 0, 0x40, 0, 0, 0, 0)) is None, 'rejects TCP offset < 5')
check(tcpkit.parse_tcp(struct.pack('!HHLLBBHHH', 1, 2, 0, 0, 0xf0, 0, 0, 0, 0)) is None, 'rejects TCP offset > len')

here = os.path.dirname(os.path.abspath(__file__))
conf_loaded = detector.load_conf(os.path.join(here, 'detector.conf'))
check(conf_loaded.get('benign_ip') == '172.25.10.30', 'detector.load_conf reads [detector] section')

with tempfile.TemporaryDirectory() as td:
    log_p = os.path.join(td, 'det.log')
    csv_p = os.path.join(td, 'stats.csv')
    conf = {
        'threshold': '5', 'window': '10', 'features': 'urg,reserved',
        'internal_ip': '172.25.10.10', 'benign_ip': '172.25.10.30',
        'mitigate': '0', 'log_file': log_p, 'stats_file': csv_p,
    }
    args = argparse.Namespace(threshold=0, mitigate=False)
    det = detector.Detector(conf, args)
    det.summary()
    content = open(log_p).read()
    check('BENIGN_UNOBSERVED' in content and 'BENIGN_CLEAN' not in content,
          'BENIGN_UNOBSERVED logged when 0 benign segments seen')
    check('cpu_pct=' in content, 'SUMMARY includes CPU overhead metrics')

    det.process({'src': '172.25.10.30', 'dst': '203.0.113.20'},
                {'sport': 50000, 'dport': 80, 'flag_urg': 0, 'urg_ptr': 0, 'reserved': 0},
                100.0)
    det.summary()
    check('BENIGN_CLEAN src=172.25.10.30 segments=1' in open(log_p).read(),
          'BENIGN_CLEAN logged after observing benign segment')

    with mock.patch('detector.subprocess.call', return_value=1):
        check(det.install_drop('172.25.10.20', 9000) is False,
              'install_drop returns False when iptables fails')
    with mock.patch('detector.subprocess.call', side_effect=[0, 1]):
        check(det.install_drop('172.25.10.20', 9000) is False,
              'install_drop returns False when iptables rule verification fails')
    with mock.patch('detector.subprocess.call', return_value=0):
        check(det.install_drop('172.25.10.20', 9000) is True,
              'install_drop returns True when iptables succeeds')

print()
if FAILS:
    print(f'RESULT: {len(FAILS)} FAILURE(S)')
    sys.exit(1)
print('RESULT: ALL CHECKS PASS')
