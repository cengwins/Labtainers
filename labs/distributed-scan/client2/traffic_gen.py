#!/usr/bin/env python3
"""Benign traffic generator.

user    (client1): browses the web server and opens the ssh and db services
                   at random intervals.
monitor (client2): checks every service port on every host at a fixed
                   period; touches many hosts and closed ports, so it looks
                   scan-like but is benign (the hard negative).
"""
import argparse
import random
import socket
import time
import urllib.request

SERVICES = [('192.168.10.10', 80), ('192.168.10.11', 22), ('192.168.10.12', 5432)]


def check(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=2):
            return True
    except OSError:
        return False


def log(msg):
    print('%s %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg), flush=True)


def user():
    while True:
        ip, port = random.choice(SERVICES)
        if port == 80:
            try:
                urllib.request.urlopen('http://%s/' % ip, timeout=2).read()
                log('GET http://%s/ ok' % ip)
            except OSError as e:
                log('GET http://%s/ failed: %s' % (ip, e))
        else:
            log('%s:%d %s' % (ip, port, 'ok' if check(ip, port) else 'failed'))
        time.sleep(random.uniform(2, 10))


def monitor(period):
    while True:
        for ip, _ in SERVICES:
            for _, port in SERVICES:
                log('%s:%d %s' % (ip, port, 'up' if check(ip, port) else 'down'))
        time.sleep(period)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('mode', choices=['user', 'monitor'])
    ap.add_argument('--period', type=float, default=MONITOR_PERIOD)
    args = ap.parse_args()
    user() if args.mode == 'user' else monitor(args.period)
