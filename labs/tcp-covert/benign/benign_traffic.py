#!/usr/bin/env python3
import configparser
import http.client
import os
import random
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def load_conf(path):
    parser = configparser.ConfigParser()
    conf = {}
    loaded = parser.read(path, encoding='utf-8')
    if loaded and parser.has_section('benign'):
        conf = dict(parser['benign'])
    return conf


class Logger:
    def __init__(self, path):
        self._lock = threading.Lock()
        try:
            self._fh = open(path, 'a')
        except Exception:
            self._fh = None

    def log(self, msg):
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
        with self._lock:
            print(line, flush=True)
            if self._fh:
                self._fh.write(line + '\n')
                self._fh.flush()


def run_keepalive_session(host, port, rng, counter, logger):
    conn = http.client.HTTPConnection(host, port, timeout=6)
    paths = ['/', '/api/status', '/assets/bundle.js', f'/download?kb={rng.choice((16, 32, 64))}']
    steps = rng.randint(6, 14)
    try:
        for _ in range(steps):
            path = rng.choice(paths)
            conn.request('GET', path, headers={'Connection': 'keep-alive', 'User-Agent': 'Mozilla/5.0'})
            resp = conn.getresponse()
            body = resp.read()
            n = counter()
            logger.log(f'BENIGN_OK {resp.status} keepalive {path} bytes={len(body)} req#{n}')
            time.sleep(rng.uniform(0.05, 0.35))
    finally:
        conn.close()


def run_upload_session(host, port, rng, counter, logger):
    conn = http.client.HTTPConnection(host, port, timeout=6)
    kb = rng.choice((16, 32, 48, 64))
    payload = os.urandom(kb * 1024)
    try:
        for _ in range(rng.randint(2, 4)):
            conn.request(
                'POST',
                '/upload',
                body=payload,
                headers={
                    'Content-Type': 'application/octet-stream',
                    'Connection': 'keep-alive',
                    'User-Agent': 'benign-sync/1.2',
                },
            )
            resp = conn.getresponse()
            resp.read()
            n = counter()
            logger.log(f'BENIGN_OK {resp.status} upload kb={kb} req#{n}')
            time.sleep(rng.uniform(0.08, 0.30))
    finally:
        conn.close()


def run_short_poll(host, port, rng, counter, logger):
    conn = http.client.HTTPConnection(host, port, timeout=5)
    path = rng.choice(('/', '/api/status'))
    try:
        conn.request('GET', path, headers={'Connection': 'close', 'User-Agent': 'curl/7.68'})
        resp = conn.getresponse()
        body = resp.read()
        n = counter()
        logger.log(f'BENIGN_OK {resp.status} poll {path} bytes={len(body)} req#{n}')
    finally:
        conn.close()


def worker_loop(wid, host, port, interval, counter, logger):
    rng = random.Random(int(time.time() * 1000) ^ (wid * 7919))
    profiles = (run_keepalive_session, run_keepalive_session, run_upload_session, run_short_poll)
    while True:
        profile = rng.choice(profiles)
        try:
            profile(host, port, rng, counter, logger)
        except Exception as e:
            n = counter()
            logger.log(f'BENIGN_FAIL worker={wid} req#{n} {e}')
        time.sleep(max(0.2, rng.uniform(0.5 * interval, 1.5 * interval)))


def main():
    conf = load_conf(os.path.join(HERE, 'benign.conf'))
    host = conf.get('target_ip', '203.0.113.20')
    port = int(conf.get('web_port', '80'))
    interval = float(conf.get('interval', 1.0))
    workers = max(1, int(conf.get('workers', 2)))
    log_file = conf.get('log_file', '/var/log/benign_client.log')
    logger = Logger(log_file)

    seq_lock = threading.Lock()
    seq = [0]

    def next_id():
        with seq_lock:
            seq[0] += 1
            return seq[0]

    logger.log(f'BENIGN START host={host}:{port} interval={interval}s workers={workers}')
    threads = []
    for wid in range(workers):
        t = threading.Thread(
            target=worker_loop,
            args=(wid, host, port, interval, next_id, logger),
            daemon=True,
        )
        t.start()
        threads.append(t)
        time.sleep(0.3)

    for t in threads:
        t.join()


if __name__ == '__main__':
    main()
