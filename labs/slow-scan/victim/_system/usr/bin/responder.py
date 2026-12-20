#!/usr/bin/env python3
"""Turn detector alerts into temporary TCP blocks on the victim."""

import argparse
from ipaddress import IPv4Address, IPv4Network
import signal
import subprocess
import time

from detector import Follower, fmt_ts


CHAIN = 'SLOWSCAN_DEFENSE'
INPUT_RULE = ('-p', 'tcp', '-j', CHAIN)
LAB = IPv4Network('172.20.0.0/24')
VICTIM = IPv4Address('172.20.0.30')
PROTECTED = {VICTIM, IPv4Address('172.20.0.100'), LAB.network_address, LAB.broadcast_address}
LOG_DIR = '/var/log/slowscan'


def iptables(*args):
    result = subprocess.run(['iptables', '-w', '5', *args], check=True, text=True,
                            stdout=subprocess.PIPE, timeout=10)
    return result.stdout


class Firewall:
    def __init__(self, run=iptables):
        self.run = run

    def start(self):
        self.run('-N', CHAIN)
        self.run('-I', 'INPUT', '1', *INPUT_RULE)

    def clear(self):
        rules = self.run('-S').splitlines()
        if '-N ' + CHAIN not in rules:
            return []
        jump = ' '.join(('-A', 'INPUT', *INPUT_RULE))
        for _ in range(rules.count(jump)):
            self.run('-D', 'INPUT', *INPUT_RULE)
        prefix = '-A ' + CHAIN + ' -s '
        sources = [rule[len(prefix):].split()[0].split('/')[0] for rule in rules
                   if rule.startswith(prefix) and rule.endswith(' -j DROP')]
        self.run('-F', CHAIN)
        self.run('-X', CHAIN)
        return sources

    def block(self, source):
        self.run('-A', CHAIN, '-s', source, '-j', 'DROP')

    def unblock(self, source):
        self.run('-D', CHAIN, '-s', source, '-j', 'DROP')


def alert_source(line):
    parts = line.split()
    if len(parts) < 2 or parts[1] != 'ALERT':
        return None
    fields = dict(part.split('=', 1) for part in parts[2:] if '=' in part)
    try:
        source = IPv4Address(fields['src'])
        destination = IPv4Address(fields['dst'])
    except (KeyError, ValueError):
        return None
    if destination == VICTIM and source in LAB and source not in PROTECTED:
        return str(source)
    return None


class Responder:
    def __init__(self, firewall, log, block_seconds):
        self.firewall = firewall
        self.log = log
        self.block_seconds = block_seconds
        self.deadlines = {}

    def record(self, action, source, reason):
        print('%s %s src=%s reason=%s' % (fmt_ts(time.time()), action, source, reason),
              file=self.log, flush=True)

    def clear(self, reason):
        for source in self.firewall.clear():
            self.record('UNBLOCK', source, reason)
        self.deadlines.clear()

    def expire(self, now):
        for source, deadline in list(self.deadlines.items()):
            if deadline <= now:
                self.firewall.unblock(source)
                del self.deadlines[source]
                self.record('UNBLOCK', source, 'expired')

    def on_alert(self, line, now):
        source = alert_source(line)
        if source and source not in self.deadlines:
            self.firewall.block(source)
            self.deadlines[source] = now + self.block_seconds
            self.record('BLOCK', source, line)


def follow(source_log, responder):
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    responder.clear('startup')
    try:
        responder.firewall.start()
        follower = Follower(source_log)
        while not stopping:
            responder.expire(time.monotonic())
            for line in follower.lines():
                if stopping:
                    break
                responder.on_alert(line, time.monotonic())
            time.sleep(0.25)
    finally:
        responder.clear('shutdown')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-log', default=LOG_DIR + '/proposed.log')
    parser.add_argument('--log', default=LOG_DIR + '/response.log')
    parser.add_argument('--block-seconds', type=int, default=600)
    parser.add_argument('--cleanup', action='store_true', help='Remove the responder firewall rules and exit')
    args = parser.parse_args(argv)
    if args.block_seconds <= 0:
        parser.error('block duration must be positive')
    with open(args.log, 'a', buffering=1) as log:
        responder = Responder(Firewall(), log, args.block_seconds)
        if args.cleanup:
            responder.clear('cleanup')
        else:
            follow(args.source_log, responder)


if __name__ == '__main__':
    main()
