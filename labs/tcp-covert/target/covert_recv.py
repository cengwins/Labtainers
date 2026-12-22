#!/usr/bin/env python3
import configparser
import os
import socket
import struct
import sys
import threading
import time

import covert_channel as cc
import tcpkit

HERE = os.path.dirname(os.path.abspath(__file__))
ETH_P_IP = 0x0800


def load_conf(path):
    parser = configparser.ConfigParser()
    conf = {}
    loaded = parser.read(path, encoding='utf-8')
    if loaded and parser.has_section('target'):
        conf = dict(parser['target'])
    return conf


def log(fh, msg):
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
    print(line, flush=True)
    if fh:
        fh.write(line + '\n')
        fh.flush()


def drain_conn(conn):
    try:
        conn.settimeout(5.0)
        while conn.recv(4096):
            pass
    except OSError:
        pass
    finally:
        conn.close()


def start_listener(port, log_fn):
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('0.0.0.0', port))
        srv.listen(16)
    except OSError as e:
        log_fn(f'WARN listener bind failed on port {port}: {e}')
        return None

    def accept_loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            t = threading.Thread(target=drain_conn, args=(conn,), daemon=True)
            t.start()

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    return srv


def main():
    conf = load_conf(os.path.join(HERE, 'target.conf'))
    port = int(conf.get('covert_port', 9000))
    field = cc.field_by_id(int(conf.get('field_id', 0)))
    channel_key = conf.get('channel_key', '')
    attacker_ip = conf.get('attacker_ip', '0.0.0.0')
    out_file = conf.get('out_file', '/home/admin/received_secret.txt')
    log_file = conf.get('log_file', '/var/log/covert_recv.log')

    try:
        logfh = open(log_file, 'a')
    except PermissionError:
        logfh = None

    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
    except PermissionError:
        print('ERROR: AF_PACKET needs root.', file=sys.stderr)
        sys.exit(1)

    start_listener(port, lambda msg: log(logfh, msg))
    log(logfh, f'RECV START port={port} field={field.name} filter_src={attacker_ip}')

    buffers = {}
    seen_seqs = {}
    last_secret = {}

    while True:
        frame = s.recv(65535)
        if len(frame) < 14:
            continue
        (ethertype,) = struct.unpack('!H', frame[12:14])
        if ethertype != ETH_P_IP:
            continue
        ip = tcpkit.parse_ip_packet(frame[14:])
        if ip is None or ip['proto'] != socket.IPPROTO_TCP:
            continue
        if attacker_ip != '0.0.0.0' and ip['src'] != attacker_ip:
            continue
        tcp = tcpkit.parse_tcp(ip['payload'])
        if tcp is None or tcp['dport'] != port:
            continue
        if not tcp['flag_ack'] or not tcp['payload']:
            continue

        key = (ip['src'], tcp['sport'])
        seen = seen_seqs.setdefault(key, set())
        if tcp['seq'] in seen:
            continue
        seen.add(tcp['seq'])

        value = field.extract(tcp, channel_key=channel_key)
        buf = buffers.setdefault(key, [])
        buf.append(value)
        secret = cc.decode_candidates(buf, field)
        if secret is not None and last_secret.get(key) != secret:
            last_secret[key] = secret
            text = secret.decode('utf-8', 'replace')
            try:
                with open(out_file, 'w') as f:
                    f.write(text + '\n')
            except Exception as e:
                log(logfh, f'WARN could not write {out_file}: {e}')
            log(logfh, f'RECONSTRUCTED from {ip["src"]}:{tcp["sport"]} secret="{text}" ({len(secret)} bytes, {len(buf)} data segments)')
            buffers[key] = []


if __name__ == '__main__':
    main()
