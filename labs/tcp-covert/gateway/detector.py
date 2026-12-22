#!/usr/bin/env python3
import argparse
import collections
import configparser
import os
import signal
import socket
import struct
import subprocess
import sys
import time

import tcpkit
import covert_features as cf

HERE = os.path.dirname(os.path.abspath(__file__))
ETH_P_IP = 0x0800


def load_conf(path):
    parser = configparser.ConfigParser()
    conf = {}
    loaded = parser.read(path, encoding='utf-8')
    if loaded and parser.has_section('detector'):
        conf = dict(parser['detector'])
    return conf


def iface_for_ip(ip):
    try:
        out = subprocess.check_output(['ip', '-o', '-4', 'addr', 'show']).decode()
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[3].split('/')[0] == ip:
                return parts[1]
    except Exception:
        pass
    return None


def in_subnet(ip, prefix):
    return ip.startswith(prefix)


class Conn:
    __slots__ = ('total', 'anom', 'win', 'alerted', 'mitigated',
                 'first_ts', 'alert_ts', 'max_score')

    def __init__(self):
        self.total = 0
        self.anom = 0
        self.win = collections.deque()
        self.alerted = False
        self.mitigated = False
        self.first_ts = None
        self.alert_ts = None
        self.max_score = 0.0


class Detector:
    def __init__(self, conf, args):
        default_threshold = int(conf['threshold']) if conf.get('threshold', '').isdigit() else 40
        self.threshold = args.threshold if args.threshold else default_threshold
        self.min_segs = int(conf.get('min_segs', 12))
        self.window = float(conf.get('window', 10))
        self.internal_ip = conf.get('internal_ip', '172.25.10.10')
        self.internal_prefix = self.internal_ip.rsplit('.', 1)[0] + '.'
        self.benign_ip = conf.get('benign_ip', '')
        self.mitigate = args.mitigate or conf.get('mitigate', '0') == '1'
        self.log_file = conf.get('log_file', '/var/log/covert_detector.log')
        self.stats_file = conf.get('stats_file', '/home/admin/detector_stats.csv')
        policy_path = getattr(args, 'policy', '') or conf.get('policy', '')
        self.policy_path = policy_path
        policy = cf.load_policy(policy_path) if policy_path and os.path.isfile(policy_path) else None
        self.decider = cf.Decision(self.threshold, self.window, min_segs=self.min_segs, policy=policy)
        self.conns = {}
        self.src_flagged = collections.Counter()
        self.src_total = collections.Counter()
        self.start_cpu = time.process_time()
        self.start_wall = time.monotonic()
        try:
            self.logfh = open(self.log_file, 'a')
        except PermissionError:
            self.logfh = None

    def log(self, msg):
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
        print(line, flush=True)
        if self.logfh:
            self.logfh.write(line + '\n')
            self.logfh.flush()

    def install_drop(self, src, dport):
        rule = ['FORWARD', '-s', src, '-p', 'tcp', '--dport', str(dport), '-j', 'DROP']
        try:
            rc = subprocess.call(['iptables', '-I'] + rule)
            if rc != 0:
                self.log(f'MITIGATION_ERROR iptables returned {rc}')
                return False
            check_rc = subprocess.call(['iptables', '-C'] + rule)
            if check_rc != 0:
                self.log(f'MITIGATION_ERROR rule verification failed ({check_rc})')
                return False
            return True
        except Exception as e:
            self.log(f'MITIGATION_ERROR {e}')
            return False

    def process(self, ip, tcp, now):
        src, dst = ip['src'], ip['dst']
        if not in_subnet(src, self.internal_prefix) or src == self.internal_ip:
            return
        key = (src, tcp['sport'], dst, tcp['dport'])
        c = self.conns.get(key)
        if c is None:
            c = self.conns[key] = Conn()
            c.first_ts = now
        c.total += 1
        self.src_total[src] += 1

        if tcp.get('flag_syn', 0):
            return

        c.win.append((now, tcp.get('window', 0)))
        while c.win and c.win[0][0] < now - self.window:
            c.win.popleft()

        windows = [w for _, w in c.win]
        feats = cf.extract_window_features(windows)
        action, sc = self.decider.decide(feats, len(c.win), mitigate=self.mitigate)
        if sc > c.max_score:
            c.max_score = sc
        if sc >= self.threshold:
            c.anom += 1

        if not c.alerted and action in (1, 2):
            c.alerted = True
            c.alert_ts = now
            self.src_flagged[src] += 1
            detect_delay = now - c.first_ts
            mode = 'rl' if self.decider.policy is not None else 'stat'
            self.log(
                f'ALERT CONN {src}:{tcp["sport"]}->{dst}:{tcp["dport"]} '
                f'mode={mode} action={cf.ACTIONS[action]} score={sc:.1f} '
                f'threshold={self.threshold} window_segs={len(c.win)} '
                f'detect_delay={detect_delay:.2f}s'
            )
            if self.mitigate and action == 2 and not c.mitigated:
                if self.install_drop(src, tcp['dport']):
                    c.mitigated = True
                    self.log(
                        f'MITIGATION installed FORWARD DROP src={src} dport={tcp["dport"]} '
                        f'({src}:{tcp["sport"]}->{dst}:{tcp["dport"]})'
                    )

    def summary(self):
        wall = max(time.monotonic() - self.start_wall, 1e-6)
        cpu = time.process_time() - self.start_cpu
        cpu_pct = 100.0 * cpu / wall
        mode = 'rl' if self.decider.policy is not None else 'stat'
        self.log(
            f'SUMMARY connections={len(self.conns)} mode={mode} mitigate={self.mitigate} '
            f'threshold={self.threshold} min_segs={self.min_segs} window={self.window:.0f}s '
            f'cpu={cpu:.3f}s wall={wall:.3f}s cpu_pct={cpu_pct:.2f}%'
        )
        try:
            with open(self.stats_file, 'w') as f:
                f.write('src,sport,dst,dport,total,anomalous,ratio,flagged,'
                        'first_ts,alert_ts,detect_delay,max_score\n')
                for (src, sp, dst, dp), c in sorted(self.conns.items()):
                    ratio = c.anom / c.total if c.total else 0
                    delay = (c.alert_ts - c.first_ts) if c.alert_ts else ''
                    alert_s = f'{c.alert_ts:.3f}' if c.alert_ts else ''
                    delay_s = f'{delay:.3f}' if delay != '' else ''
                    f.write(
                        f'{src},{sp},{dst},{dp},{c.total},{c.anom},{ratio:.3f},'
                        f'{1 if c.alerted else 0},{c.first_ts:.3f},{alert_s},{delay_s},{c.max_score:.2f}\n'
                    )
        except Exception as e:
            self.log(f'STATS_ERROR {e}')
        if self.benign_ip:
            flagged = self.src_flagged.get(self.benign_ip, 0)
            t = self.src_total.get(self.benign_ip, 0)
            if t == 0:
                self.log(f'BENIGN_UNOBSERVED src={self.benign_ip} segments=0')
            elif flagged == 0:
                self.log(f'BENIGN_CLEAN src={self.benign_ip} segments={t} anomalies=0 (not flagged)')
            else:
                self.log(f'BENIGN_FLAGGED src={self.benign_ip} flagged_conns={flagged}')


def main():
    conf = load_conf(os.path.join(HERE, 'detector.conf'))
    ap = argparse.ArgumentParser(description='Gateway TCP window LSB covert-channel detector')
    ap.add_argument('--mitigate', action='store_true', help='block flagged connections')
    ap.add_argument('--threshold', type=int, default=0, help='override configured score threshold (0-100)')
    ap.add_argument('--policy', default='', help='optional trained RL policy JSON path')
    args = ap.parse_args()

    det = Detector(conf, args)
    ifname = iface_for_ip(det.internal_ip)
    if ifname is None:
        det.log(f'ERROR could not find interface for {det.internal_ip}')
        sys.exit(1)

    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
        s.bind((ifname, 0))
    except PermissionError:
        print('ERROR: AF_PACKET needs root. Re-run with sudo.', file=sys.stderr)
        sys.exit(1)

    mode = f'rl({det.policy_path})' if det.decider.policy is not None else f'stat(threshold={det.threshold})'
    det.log(
        f'DETECTOR START iface={ifname}({det.internal_ip}) '
        f'mode={mode} min_segs={det.min_segs} window={det.window:.0f}s mitigate={det.mitigate}'
    )

    stop = {'flag': False}

    def on_sig(signum, frame):
        stop['flag'] = True

    signal.signal(signal.SIGINT, on_sig)
    signal.signal(signal.SIGTERM, on_sig)
    s.settimeout(1.0)

    while not stop['flag']:
        try:
            frame = s.recv(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        if len(frame) < 14:
            continue
        (ethertype,) = struct.unpack('!H', frame[12:14])
        if ethertype != ETH_P_IP:
            continue
        ip = tcpkit.parse_ip_packet(frame[14:])
        if ip is None or ip['proto'] != socket.IPPROTO_TCP:
            continue
        tcp = tcpkit.parse_tcp(ip['payload'])
        if tcp is None:
            continue
        det.process(ip, tcp, time.time())

    det.log('DETECTOR STOP')
    det.summary()


if __name__ == '__main__':
    main()
