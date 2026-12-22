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
import rl_env
import tcpkit

rng = random.Random(1234)
FAILS = []


def check(cond, msg):
    print(('  ok  ' if cond else 'FAIL  ') + msg)
    if not cond:
        FAILS.append(msg)


secret = b'a1b2c3d4e5f6'
bits = cc._bytes_to_bits(cc.build_frame(secret))
check(cc.parse_frame_from_bits(bits) == secret, 'clean CRC16 frame parses back')
bad = bits[:]
bad[24] ^= 1
check(cc.parse_frame_from_bits(bad) != secret, 'single-bit corruption rejected by CRC16')

key = 'deadbeef01234567'
for fname in cc.FIELD_IDS:
    field = cc.FIELDS[fname]
    vals = cc.encode(secret, field, redundancy=2)
    recovered = []
    wrong_key = []
    seq = 10000
    for v in vals:
        h = {'seq': seq, 'window': 64240}
        field.embed(h, v, base_window=64240, channel_key=key)
        recovered.append(field.extract(h, channel_key=key))
        wrong_key.append(field.extract(h, channel_key='0000000000000000'))
        seq += 54
    check(cc.decode(recovered, field) == secret, f'{fname}: keyed encode->decode round-trips')
    check(cc.decode(wrong_key, field) is None, f'{fname}: wrong key fails decode')

field = cc.FIELDS['win_lsb4']
for sp in (1, 2, 4, 8):
    vals = cc.encode(secret, field, redundancy=2)
    observed = []
    seq = 50000
    for v in vals:
        h = {'seq': seq, 'window': 64240}
        field.embed(h, v, base_window=64240, channel_key=key)
        cur_w = h['window']
        observed.append(field.extract(h, channel_key=key))
        seq += 54
        for _ in range(sp - 1):
            hc = {'seq': seq, 'window': cur_w}
            observed.append(field.extract(hc, channel_key=key))
            seq += 54
    check(cc.decode_candidates(observed, field) == secret,
          f'stealth stego_period={sp} recovers without marker bit')

src, dst = '172.25.10.50', '203.0.113.50'
h = {'sport': 44000, 'dport': 9000, 'seq': 1000, 'ack': 1, 'flag_ack': 1, 'flag_psh': 1, 'window': 64240}
field.embed(h, 0xA, base_window=64240, channel_key=key)
seg = tcpkit.build_tcp_packet(src, dst, h, payload=b'GET / HTTP/1.0\r\n')
pseudo = struct.pack('!4s4sBBH', socket.inet_aton(src), socket.inet_aton(dst),
                     0, socket.IPPROTO_TCP, len(seg))
check(tcpkit._checksum(pseudo + seg) == 0, 'TCP checksum verifies')
ph = tcpkit.parse_tcp(seg)
check(field.extract(ph, channel_key=key) == 0xA, 'raw TCP build+parse preserves win_lsb value')
check(ph['flag_urg'] == 0 and ph['urg_ptr'] == 0 and ph['reserved'] == 0, 'win_lsb segment is RFC-conformant')

check(tcpkit.parse_ip_packet(b'\x40' + b'\x00' * 19) is None, 'rejects IPv4 ihl < 20')
check(tcpkit.parse_ip_packet(b'\x45\x00\x00\x04' + b'\x00' * 16) is None, 'rejects IPv4 total < ihl')
check(tcpkit.parse_tcp(struct.pack('!HHLLBBHHH', 1, 2, 0, 0, 0x40, 0, 0, 0, 0)) is None, 'rejects TCP offset < 5')
check(tcpkit.parse_tcp(struct.pack('!HHLLBBHHH', 1, 2, 0, 0, 0xf0, 0, 0, 0, 0)) is None, 'rejects TCP offset > len')

decider = cf.Decision(40, 10.0, min_segs=12)
for fid, fname in enumerate(cc.FIELD_IDS):
    cov_flow = rl_env.generate_covert_flow(rng, cc.field_by_id(fid), redundancy=2, stego_period=1)
    cov_feats = cf.extract_window_features([w for w, _, _ in cov_flow[:40]])
    cov_score = decider.score(cov_feats)
    check(cov_score >= 50.0, f'{fname}: statistical score detects loud flow ({cov_score:.1f})')

ben_scores = []
for prof in rl_env.BENIGN_PROFILES:
    for _ in range(10):
        ben_flow = rl_env.generate_benign_flow(rng, profile=prof)
        ben_scores.append(decider.score(cf.extract_window_features([w for w, _, _ in ben_flow])))
mean_ben = sum(ben_scores) / len(ben_scores)
check(mean_ben < 20.0, f'realistic benign flows average well below threshold (mean {mean_ben:.1f})')

here = os.path.dirname(os.path.abspath(__file__))
conf_loaded = detector.load_conf(os.path.join(here, 'detector.conf'))
check(conf_loaded.get('benign_ip') == '172.25.10.30', 'detector.load_conf reads [detector] section')

with tempfile.TemporaryDirectory() as td:
    log_p = os.path.join(td, 'det.log')
    csv_p = os.path.join(td, 'stats.csv')
    conf = {
        'threshold': '40', 'min_segs': '12', 'window': '10',
        'internal_ip': '172.25.10.10', 'benign_ip': '172.25.10.30',
        'mitigate': '0', 'log_file': log_p, 'stats_file': csv_p,
    }
    args = argparse.Namespace(threshold=0, mitigate=False, policy='')
    det = detector.Detector(conf, args)
    det.summary()
    content = open(log_p).read()
    check('BENIGN_UNOBSERVED' in content and 'BENIGN_CLEAN' not in content,
          'BENIGN_UNOBSERVED logged when 0 benign segments seen')
    check('cpu_pct=' in content, 'SUMMARY includes CPU overhead metrics')

    for i in range(20):
        det.process({'src': '172.25.10.30', 'dst': '203.0.113.50'},
                    {'sport': 50000, 'dport': 80, 'flag_syn': 0, 'window': 502},
                    100.0 + i * 0.02)
    cov_flow = rl_env.generate_covert_flow(rng, cc.FIELDS['win_lsb4'], redundancy=2, stego_period=1)
    for w, t, _ in cov_flow[:30]:
        det.process({'src': '172.25.10.50', 'dst': '203.0.113.50'},
                    {'sport': 44000, 'dport': 9123, 'flag_syn': 0, 'window': w},
                    100.0 + t)
    det.summary()
    content = open(log_p).read()
    check('BENIGN_CLEAN src=172.25.10.30 segments=20' in content,
          'BENIGN_CLEAN logged after observing benign segments')
    check('ALERT CONN 172.25.10.50:44000->203.0.113.50:9123' in content,
          'Detector alerts on live win_lsb flow')

    with mock.patch('detector.subprocess.call', return_value=1):
        check(det.install_drop('172.25.10.50', 9123) is False,
              'install_drop returns False when iptables fails')
    with mock.patch('detector.subprocess.call', side_effect=[0, 1]):
        check(det.install_drop('172.25.10.50', 9123) is False,
              'install_drop returns False when iptables rule verification fails')
    with mock.patch('detector.subprocess.call', return_value=0):
        check(det.install_drop('172.25.10.50', 9123) is True,
              'install_drop returns True when iptables succeeds')

    env, lin_pol = rl_env.train_agent(episodes=700, seed=7, min_segs=12, periods=(1, 2, 4))
    lin_path = os.path.join(td, 'linear_policy.json')
    lin_pol.save(lin_path)
    loaded_lin = cf.load_policy(lin_path)
    res_lin = rl_env.evaluate_policy(env, loaded_lin, episodes=100, seed=9)
    check(loaded_lin.policy_type == 'linear' and res_lin['f1'] >= 0.75,
          f'LinearQ trains and evaluates LinearPolicy (F1={res_lin["f1"]:.3f}, FP={res_lin["FP"]})')

    env_d, dqn_pol = rl_env.train_dqn(episodes=700, seed=7, min_segs=12, periods=(1, 2, 4))
    dqn_path = os.path.join(td, 'dqn_policy.json')
    dqn_pol.save(dqn_path)
    loaded_dqn = cf.load_policy(dqn_path)
    res_dqn = rl_env.evaluate_policy(env_d, loaded_dqn, episodes=100, seed=9)
    check(loaded_dqn.policy_type == 'dqn' and res_dqn['f1'] >= 0.85,
          f'DQN trains and evaluates MLPPolicy (F1={res_dqn["f1"]:.3f}, FP={res_dqn["FP"]})')

print()
if FAILS:
    print(f'RESULT: {len(FAILS)} FAILURE(S)')
    sys.exit(1)
print('RESULT: ALL CHECKS PASS')
