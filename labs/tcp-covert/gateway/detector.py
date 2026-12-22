#!/usr/bin/env python3
"""
detector.py  --  gateway TCP header-field covert-channel detector (student code)

Sniffs every segment the internal hosts send outbound (the gateway is the only
path to the external network), extracts conformance features with
covert_features.py, and keeps a per-connection sliding-window count of anomalous
segments.  When a connection's count reaches the (individualized) threshold
within the window it logs an ALERT; if mitigation is enabled it installs an
iptables FORWARD drop rule for that connection and logs a MITIGATION line.

The detector is deliberately BLIND: it does not know which header field the
attacker chose, nor the covert port.  It watches the urgent-pointer and
reserved-bit anomaly features at once, which between them cover every channel
variant, and never uses any host's address in the decision.

Run with sudo (AF_PACKET + iptables).  Stop with Ctrl-C to print the summary.

  sudo ./detector.py                 # detect only
  sudo ./detector.py --mitigate      # detect and block flagged connections
  sudo ./detector.py --threshold 8   # override the configured threshold
"""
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
    conf = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.split('#', 1)[0].strip()
                if '=' in line:
                    k, v = line.split('=', 1)
                    conf[k.strip()] = v.strip()
    except FileNotFoundError:
        pass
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
        line = '%s %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg)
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
            self.log('MITIGATION_ERROR %s' % e)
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
                self.log('ALERT CONN %s:%d->%s:%d feature=%s window_count=%d '
                         'threshold=%d first_anomaly_delay=%.2fs'
                         % (src, tcp['sport'], dst, tcp['dport'], c.feature,
                            len(c.win), self.threshold, delay))
                if self.mitigate and not c.mitigated:
                    if self.install_drop(src, tcp['dport']):
                        c.mitigated = True
                        self.log('MITIGATION installed FORWARD DROP src=%s dport=%d (%s:%d->%s:%d)'
                                 % (src, tcp['dport'], src, tcp['sport'], dst, tcp['dport']))

    def summary(self):
        self.log('SUMMARY connections=%d mitigate=%s threshold=%d window=%.0fs'
                 % (len(self.conns), self.mitigate, self.threshold, self.window))
        try:
            with open(self.stats_file, 'w') as f:
                f.write('src,sport,dst,dport,total,anomalous,ratio,flagged,'
                        'first_ts,alert_ts,detect_delay\n')
                for (src, sp, dst, dp), c in sorted(self.conns.items()):
                    ratio = c.anom / c.total if c.total else 0
                    delay = (c.alert_ts - c.first_ts) if c.alert_ts else ''
                    f.write('%s,%d,%s,%d,%d,%d,%.3f,%d,%.3f,%s,%s\n'
                            % (src, sp, dst, dp, c.total, c.anom, ratio,
                               1 if c.alerted else 0, c.first_ts,
                               ('%.3f' % c.alert_ts) if c.alert_ts else '',
                               ('%.3f' % delay) if delay != '' else ''))
        except Exception as e:
            self.log('STATS_ERROR %s' % e)
        # blind-safe benign check: report whether the known benign host stayed clean
        if self.benign_ip:
            a = self.src_anom.get(self.benign_ip, 0)
            t = self.src_total.get(self.benign_ip, 0)
            if a == 0:
                self.log('BENIGN_CLEAN src=%s segments=%d anomalies=0 (not flagged)'
                         % (self.benign_ip, t))
            else:
                self.log('BENIGN_FLAGGED src=%s anomalies=%d' % (self.benign_ip, a))


def main():
    conf = load_conf(os.path.join(HERE, 'detector.conf'))
    ap = argparse.ArgumentParser(description='Gateway covert-channel detector')
    ap.add_argument('--mitigate', action='store_true', help='block flagged connections')
    ap.add_argument('--threshold', type=int, default=0, help='override configured threshold')
    args = ap.parse_args()

    det = Detector(conf, args)
    ifname = iface_for_ip(det.internal_ip)
    if ifname is None:
        det.log('ERROR could not find interface for %s' % det.internal_ip)
        sys.exit(1)

    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
        s.bind((ifname, 0))
    except PermissionError:
        print('ERROR: AF_PACKET needs root. Re-run with sudo.', file=sys.stderr)
        sys.exit(1)

    det.log('DETECTOR START iface=%s(%s) threshold=%d window=%.0fs features=%s mitigate=%s'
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
