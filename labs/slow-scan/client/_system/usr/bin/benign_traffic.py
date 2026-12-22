#!/usr/bin/env python3
"""Generate repeatable, ordinary client traffic for the slow-scan lab."""

import argparse
from contextlib import nullcontext
from datetime import datetime
import heapq
import os
import random
import socket
import subprocess
import sys
import time
from typing import NamedTuple
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener


VICTIM = '172.20.0.30'
CLUSTER_PORTS = tuple(range(7001, 7017))
RETIRED_PORT = 7999
EXAMPLE_TEST_PORTS = (8081, 9090)
PAGES = ('/', '/catalog.html', '/status.html', '/help.html')
ACTIVITIES = ('web', 'ssh', 'health', 'cluster', 'outage')
HTTP = build_opener(ProxyHandler({}))


class Action(NamedTuple):
    at: float
    activity: str
    port: int
    path: str = ''


def periodic(activity, rng, initial, interval, targets):
    at = rng.uniform(*initial)
    while True:
        for port, path in targets:
            yield Action(at, activity, port, path)
            at += rng.uniform(*interval)


def health_checks(rng, ports):
    at = rng.uniform(4, 9)
    while True:
        for port in ports:
            yield Action(at, 'health', port)
        at += rng.uniform(55, 65)


def outage_retries(rng):
    start = rng.uniform(180, 300)
    while True:
        at = start
        while at < start + 120:
            yield Action(at, 'outage', RETIRED_PORT)
            at += rng.uniform(8, 12)
        start += rng.uniform(720, 960)


def schedule(seed, test_ports=EXAMPLE_TEST_PORTS, activities=ACTIVITIES, startup_delay=30):
    """Yield actions in elapsed-time order. Each activity has its own seeded clock."""
    rng = random.Random(seed)
    web, ssh, health, cluster, outage = [random.Random(rng.getrandbits(64)) for _ in ACTIVITIES]
    streams = (
        periodic('web', web, (0, 2), (4, 8), [(80, path) for path in PAGES]),
        periodic('ssh', ssh, (10, 25), (80, 125), [(22, '')]),
        health_checks(health, (22, 80, *test_ports)),
        periodic('cluster', cluster, (0, 6), (30, 36), [(port, '') for port in CLUSTER_PORTS]),
        outage_retries(outage),
    )
    for action in heapq.merge(*(stream for activity, stream in zip(ACTIVITIES, streams)
                                if activity in activities), key=lambda action: action.at):
        yield action._replace(at=action.at + startup_delay)


def perform(action, host, ssh_user):
    try:
        if action.activity == 'web':
            with HTTP.open('http://%s:%d%s' % (host, action.port, action.path), timeout=2) as response:
                response.read()
        elif action.activity == 'ssh':
            status = subprocess.run(
                ['sshpass', '-e', 'ssh', '-o', 'StrictHostKeyChecking=no',
                 '-o', 'UserKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=2',
                 '-o', 'PreferredAuthentications=password', '-o', 'NumberOfPasswordPrompts=1',
                 '-p', str(action.port), '-l', ssh_user, host, 'true'],
                env=dict(os.environ, SSHPASS=ssh_user), timeout=5,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if status.returncode:
                return 'FAIL'
        else:
            with socket.create_connection((host, action.port), timeout=2) as sock:
                if action.activity == 'cluster':
                    with sock.makefile('rb') as response:
                        if not response.readline(128).startswith(b'220 '):
                            return 'FAIL'
    except (socket.timeout, TimeoutError, subprocess.TimeoutExpired):
        return 'TIMEOUT'
    except URLError as error:
        return 'TIMEOUT' if isinstance(error.reason, (socket.timeout, TimeoutError)) else 'FAIL'
    except OSError:
        return 'FAIL'
    return 'OK'


def log_fields(action):
    fields = 'activity=%s dst=%s port=%d' % (action.activity, VICTIM, action.port)
    if action.path:
        fields += ' path=' + action.path
    return fields


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=519)
    parser.add_argument('--duration', type=int, help='Run length in seconds, including startup delay')
    parser.add_argument('--startup-delay', type=int, default=30)
    parser.add_argument('--test-ports', type=int, nargs=2, help='The two personal test-service ports')
    parser.add_argument('--ssh-user', default='ubuntu')
    parser.add_argument('--disable', choices=ACTIVITIES, action='append', default=[])
    parser.add_argument('--dry-run', action='store_true', help='Print the schedule without sending traffic')
    parser.add_argument('--log', help='Append action results to this file (default: stdout)')
    args = parser.parse_args(argv)
    if args.startup_delay < 0 or (args.duration is not None and args.duration <= 0):
        parser.error('duration must be positive and startup delay must be nonnegative')
    if args.test_ports is None and not args.dry_run:
        parser.error('--test-ports is required for live traffic')
    test_ports = args.test_ports or EXAMPLE_TEST_PORTS
    if any(not 1 <= port <= 65535 for port in test_ports):
        parser.error('test ports must be between 1 and 65535')
    activities = [name for name in ACTIVITIES if name not in args.disable]
    actions = schedule(args.seed, test_ports, activities, args.startup_delay)
    duration = args.duration if args.duration is not None else (900 if args.dry_run else float('inf'))
    if args.dry_run:
        for action in actions:
            if action.at >= duration:
                break
            print('at=%.2f %s' % (action.at, log_fields(action)))
        return

    start = time.monotonic()
    with open(args.log, 'a', buffering=1) if args.log else nullcontext(sys.stdout) as log:
        for action in actions:
            if action.at >= duration:
                break
            time.sleep(max(0, start + action.at - time.monotonic()))
            if time.monotonic() >= start + duration:
                break
            timestamp = datetime.now().isoformat(timespec='seconds')
            result = perform(action, VICTIM, args.ssh_user)
            print('%s %s result=%s' % (timestamp, log_fields(action), result), file=log, flush=True)
    if args.duration is not None:
        time.sleep(max(0, start + duration - time.monotonic()))


if __name__ == '__main__':
    main()
