#!/usr/bin/env python3
import argparse
import collections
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
    parser = configparser.ConfigParser(allow_unnamed_section=True)
    conf = {}
    loaded = parser.read(path, encoding="utf-8")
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
                 'first_ts', 'first_anom_ts', 'alert_ts', 'feature')

    def __init__(self):
        self.total = 0
        self.anom = 0
        self.win = collections.deque()
        self.alerted = False
        self.mitigated = False
        self.first_ts = None
        self.first_anom_ts = None
        self.alert_ts = None
        self.feature = '-'


class Detector:
    def __init__(self, conf, args):
        self.threshold = args.threshold if args.threshold else int(conf.get('threshold', 15))
        self.window = float(conf.get('window', 10))
        self.features = [f.strip() for f in conf.get('features', 'urg,reserved').split(',')]
        self.internal_ip = conf.get('internal_ip', '172.25.10.10')
        self.internal_prefix = self.internal_ip.rsplit('.', 1)[0] + '.'
        self.benign_ip = conf.get('benign_ip', '')
        self.mitigate = args.mitigate or conf.get('mitigate', '0') == '1'
        self.log_file = conf.get('log_file', '/var/log/covert_detector.log')
        self.stats_file = conf.get('stats_file', '/home/admin/detector_stats.csv')
        self.decider = cf.Decision(self.features, self.threshold, self.window)
        self.conns = {}
        self.src_anom = collections.Counter()
        self.src_total = collections.Counter()
        try:
            self.logfh = open(self.log_file, 'a')
        except PermissionError:
            self.logfh = None

    def log(self, msg):
        line = f'{time.strftime("%Y-%m-%d %H:%M:%S")} {msg}'
        print(line, flush=True)
        if self.logfh:
            self.logfh.write(line + '\n')
            self.logfh.flush()

    def install_drop(self, src, dport):
        try:
            subprocess.call(['iptables', '-I', 'FORWARD', '-s', src, '-p', 'tcp',
                             '--dport', str(dport), '-j', 'DROP'])
            return True
        except Exception as e:
            self.log(f'MITIGATION_ERROR {e}')
            return False

    def process(self, ip, tcp, now):
        src, dst = ip['src'], ip['dst']
        # only internal hosts' outbound seggsents (skip the gateway's own IP)
        if not in_subnet(src, self.internal_prefix) or src == self.internal_ip:
            return
        key = (src, tcp['sport'], dst, tcp['dport'])
        # Check if connection is etablished before
        c = self.conns.get(key)
        if c is None:
            c = self.conns[key] = Conn()
            c.first_ts = now
        c.total += 1
        self.src_total[src] += 1

        feats = cf.extract(tcp)
        if self.decider.is_anomalous(feats):
            c.anom += 1
            self.src_anom[src] += 1
            if c.first_anom_ts is None:
                c.first_anom_ts = now
                c.feature = self.decider.which(feats)
            c.win.append(now)
            while c.win and c.win[0] < now - self.window:
                c.win.popleft()
            if not c.alerted and len(c.win) >= self.threshold:
                c.alerted = True
                c.alert_ts = now
                delay = now - c.first_anom_ts
                self.log(f'''ALERT CONN {src}:{tcp["sport"]:d}->{dst}:{tcp["dport"]:d} feature={c.feature} window_count={len(c.win):d} threshold={self.threshold:d} first_anomaly_delay={delay:.2f}s''')
                if self.mitigate and not c.mitigated:
                    if self.install_drop(src, tcp['dport']):
                        c.mitigated = True
                        self.log(f'MITIGATION installed FORWARD DROP src={src} dport={tcp["dport"]:d} ({src}:{tcp["sport"]:d}->{dst}:{tcp["dport"]:d})')

    def summary(self):
        self.log(f'SUMMARY connections={len(self.conns):d} mitigateu={self.mitigate} threshold={self.threshold} window={self.window:.0f}s')
        try:
            with open(self.stats_file, 'w') as f:
                f.write('src,sport,dst,dport,total,anomalous,ratio,flagged,'
                        'first_ts,alert_ts,detect_delay\n')
                for (src, sp, dst, dp), c in sorted(self.conns.items()):
                    ratio = c.anom / c.total if c.total else 0
                    delay = (c.alert_ts - c.first_ts) if c.alert_ts else ''
                    f.write(f'{src},{sp:d},{dst},{dp:d},{c.total:d},{c.anom:d},{ratio:.3f},{1 if c.alerted else 0:d},{c.first_ts:.3f},{("%.3f" % c.alert_ts) if c.alert_ts else ""},{("%.3f" % delay) if delay != "" else ""}\n')
        except Exception as e:
            self.log(f'STATS_ERROR {e}')
        if self.benign_ip:
            a = self.src_anom.get(self.benign_ip, 0)
            t = self.src_total.get(self.benign_ip, 0)
            if a == 0:
                self.log(f'BENIGN_CLEAN src={self.benign_ip} segments={t:d} anomalies=0 (not flagged)')
            else:
                self.log(f'BENIGN_FLAGGED src={self.benign_ip} anomalies={a:d}' % (self.benign_ip, a))


def main():
    conf = load_conf(os.path.join(HERE, 'detector.conf'))
    ap = argparse.ArgumentParser(description='Gateway covert-channel detector')
    ap.add_argument('--mitigate', action='store_true', help='block flagged connections')
    ap.add_argument('--threshold', type=int, default=0, help='override configured threshold')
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

    det.log(f'DETECTOR START iface={ifname}({det.internal_ip}) threshold={det_threshold:d} window={det.window:.0f}s features={"+".join(det.features)} mitigate={det.mitigate}'
            % (ifname, det.internal_ip, det.threshold, det.window,
               '+'.join(det.features), det.mitigate))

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
        ip = tcpkit.parse_ip(frame[14:])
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
