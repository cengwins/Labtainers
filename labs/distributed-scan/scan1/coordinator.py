#!/usr/bin/env python3
"""Scan coordinator: splits the target space (hosts x ports) across scan
workers and collects their results into ~/scans/run-<time>.jsonl.

Concentrated scan:  ./coordinator.py --workers 203.0.113.11 --delay 0.1
Distributed scan:   ./coordinator.py --strategy port --delay 6
"""
import argparse
import json
import os
import random
import socket
import threading
import time

WORKERS = ['203.0.113.11', '203.0.113.12', '203.0.113.13']
HOSTS = ['192.168.10.10', '192.168.10.11', '192.168.10.12']
# Labtainers fills in the extra ports and the default delay per student
PORTS = sorted(set([21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993,
                    995, 1433, 1521, 1723, 2049, 3306, 3389, 5432, 5900, 6379, 8000,
                    8080, 8443, 9200, 11211, 27017] +
                   [WEB_EXTRA_PORT, SSH_EXTRA_PORT, DB_EXTRA_PORT]))


def split(hosts, ports, n, strategy):
    """Return one ordered target list per worker."""
    if strategy == 'host':
        return [[(h, p) for h in hosts[w::n] for p in ports] for w in range(n)]
    if strategy == 'port':
        # port-major order so each worker's probes rotate over the hosts
        return [[(h, p) for p in ports[w::n] for h in hosts] for w in range(n)]
    targets = [(h, p) for h in hosts for p in ports]
    random.shuffle(targets)
    return [targets[w::n] for w in range(n)]


def run_worker(worker, targets, delay, out, lock):
    with socket.create_connection((worker, 9000)) as s:
        s.sendall((json.dumps({'targets': targets, 'delay': delay}) + '\n').encode())
        for line in s.makefile():
            res = json.loads(line)
            res['worker'] = worker
            with lock:
                out.write(json.dumps(res) + '\n')
                out.flush()


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--workers', default=','.join(WORKERS))
    ap.add_argument('--hosts', default=','.join(HOSTS))
    ap.add_argument('--ports', default=','.join(map(str, PORTS)))
    ap.add_argument('--strategy', choices=['port', 'host', 'random'], default='port')
    ap.add_argument('--delay', type=float, default=SCAN_DELAY,
                    help='seconds between probes of one worker')
    args = ap.parse_args()

    workers = args.workers.split(',')
    hosts = args.hosts.split(',')
    ports = [int(p) for p in args.ports.split(',')]
    slices = split(hosts, ports, len(workers), args.strategy)

    os.makedirs(os.path.expanduser('~/scans'), exist_ok=True)
    path = os.path.expanduser(time.strftime('~/scans/run-%Y%m%d-%H%M%S.jsonl'))
    lock = threading.Lock()
    with open(path, 'w') as out:
        out.write(json.dumps({'run': {'start': time.time(), 'workers': workers,
                                      'n': len(workers), 'strategy': args.strategy,
                                      'delay': args.delay}}) + '\n')
        threads = [threading.Thread(target=run_worker,
                                    args=(w, t, args.delay, out, lock))
                   for w, t in zip(workers, slices)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    found = []
    with open(path) as f:
        next(f)
        for line in f:
            r = json.loads(line)
            if r['open']:
                found.append('%s:%d' % (r['ip'], r['port']))
    print('results in %s' % path)
    print('open: %s' % ' '.join(sorted(found)))


if __name__ == '__main__':
    main()
