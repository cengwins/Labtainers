#!/usr/bin/env python3
"""
slow-scan TRW detector: judges a source by how its connections end, not by how
fast they come.

detector.py needs enough ports in its window and, in proposed mode, enough
failures among the attempts. A scan stays below that by being slow, or by mixing
in successful connections (scan.py --evade). This detector has no window. It
runs a sequential test on every source, Threshold Random Walk (TRW) [1]: a score
starts at 0, and the source's first connection to each port moves it.

  failed      + log(P(failure | scan) / P(failure | benign)) = log(0.8 / 0.2) = +1.39
  successful  + log(P(success | scan) / P(success | benign)) = log(0.2 / 0.8) = -1.39

  score >= log(0.99 / 0.01) = +4.60    scan: ALERT, then ignore the source for --cooldown seconds
  score <= log(0.01 / 0.99) = -4.60    benign: start again at 0

The probabilities are the paper's. With them, a source is reported as soon as it
has failed on four more ports than it has succeeded on, however long that takes.
Further connections to the same port do not count: a client that retries a
stopped service gets one failure, and each cover port of scan.py --evade makes up
for one. An attacker who rotates through N open ports is therefore reported at
the (N + 4)th closed port, and not at all if the scan ends before that.

Differences from the paper, which looks for sources that try many hosts: every
new (host, port) pair counts, and no decision is final.

A client that meets four dead services in a row looks like a scan. Memory grows
with the number of (source, host, port) combinations, because nothing expires.

    trw_detector.py (--follow /var/log/slowscan/conn.log | --replay recorded_conn.log)
                    [--out FILE] [--heartbeat S] [--cooldown S] [probabilities, see --help]

Output, in the format of detector.py:
    2026-11-20T10:15:00 HEARTBEAT mode=trw benign_success=0.8 scan_success=0.2 false_alarms=0.01 detection=0.99 events=42
    2026-11-20T10:17:05 ALERT mode=trw src=172.20.0.10 dst=172.20.0.30 ports=40 attempts=46 fail=0.48 first_seen=2026-11-20T10:09:35 delay=450

  ports, attempts, fail and first_seen cover the current test: everything since
  the score last started at 0

[1] J. Jung, V. Paxson, A. W. Berger and H. Balakrishnan, "Fast Portscan
    Detection Using Sequential Hypothesis Testing", IEEE Symposium on Security
    and Privacy, 2004.
"""
import argparse
from math import log
import sys
sys.dont_write_bytecode = True  # no __pycache__ next to lab scripts: it would end up in the image
import time

import detector  # noqa: E402

ROUNDING = 1e-9  # sums of logarithms are not exact


class Walk:
    """The score of one source, and what its current test has seen."""

    def __init__(self):
        self.contacted = set()  # (host, port) pairs whose first connection has moved the score
        self.alerted = None     # time of the alert
        self.restart()

    def restart(self):
        self.score = 0.0
        self.ports = self.attempts = self.failed = 0
        self.first_seen = float('inf')


class State:
    def __init__(self, benign_success=0.8, scan_success=0.2, false_alarms=0.01, detection=0.99, cooldown=600):
        if not 0 < scan_success < benign_success < 1:
            raise ValueError('0 < scan-success < benign-success < 1 required')
        if not 0 < false_alarms < detection < 1:
            raise ValueError('0 < false-alarms < detection < 1 required')
        if not cooldown >= 0:
            raise ValueError('cooldown >= 0 required')
        self.failure_step = log((1 - scan_success) / (1 - benign_success))  # positive
        self.success_step = log(scan_success / benign_success)              # negative
        self.scan_limit = log(detection / false_alarms)                     # positive
        self.benign_limit = log((1 - detection) / (1 - false_alarms))       # negative
        self.cooldown = cooldown
        self.settings = 'mode=trw benign_success=%g scan_success=%g false_alarms=%g detection=%g' % (
            benign_success, scan_success, false_alarms, detection)
        self.reset()

    def reset(self):
        self.now = float('-inf')  # latest event time seen: the detector's clock
        self.walks = {}           # source -> Walk
        self.events = 0


def update(state, event):
    """Feed one conn.log event; return an Alert or None. No I/O and no wall clock."""
    state.events += 1
    state.now = max(state.now, event.t)
    walk = state.walks.setdefault(event.src, Walk())
    if walk.alerted is not None:
        if state.now - walk.alerted < state.cooldown:
            return None
        walk = state.walks[event.src] = Walk()

    walk.attempts += 1
    walk.failed += event.failed
    walk.first_seen = min(walk.first_seen, event.t)  # monitor writes TIMEOUTs up to 3 s late
    service = event.dst, event.dport
    if service in walk.contacted:
        return None
    walk.contacted.add(service)
    walk.ports += 1
    walk.score += state.failure_step if event.failed else state.success_step

    if walk.score >= state.scan_limit - ROUNDING:
        walk.alerted = state.now
        return detector.Alert(state.now, 'trw', event.src, event.dst, walk.ports, walk.attempts, walk.failed,
                              walk.first_seen)
    if walk.score <= state.benign_limit + ROUNDING:
        walk.restart()
    return None


def process(state, lines):
    """Yield the alerts for conn.log lines."""
    for line in lines:
        if line.split()[1:] == ['RESET']:  # written by slowscan-reset
            state.reset()
            continue
        event = detector.parse_line(line)
        alert = update(state, event) if event else None
        if alert:
            yield alert


def follow(state, path, out, heartbeat, poll=0.5):
    """Report on the lines added to a live log from now on."""
    follower = detector.Follower(path)
    print('trw_detector.py: following %s' % path, file=sys.stderr, flush=True)
    next_heartbeat = time.time()
    while True:
        for alert in process(state, follower.lines()):
            print(alert.line(), file=out, flush=True)
        if heartbeat > 0 and time.time() >= next_heartbeat:
            print('%s HEARTBEAT %s events=%d' % (time.strftime(detector.TS_FORMAT), state.settings, state.events),
                  file=out, flush=True)
            next_heartbeat = time.time() + heartbeat
        time.sleep(poll)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--follow', metavar='FILE', help='watch a live conn.log (starts at its end)')
    source.add_argument('--replay', metavar='FILE', help='read a recorded conn.log from the start and exit')
    parser.add_argument('--out', default='-', metavar='FILE', help="output file (appended), '-' for stdout (default)")
    parser.add_argument('--heartbeat', type=float, default=0, metavar='S',
                        help='--follow: seconds between HEARTBEAT lines, 0 = off (default)')
    parser.add_argument('--cooldown', type=float, default=600, metavar='S',
                        help='seconds before the same source is tested again after an alert (default: %(default)s)')
    parser.add_argument('--benign-success', type=float, default=0.8, metavar='P',
                        help="probability that a benign source's connection succeeds (default: %(default)s)")
    parser.add_argument('--scan-success', type=float, default=0.2, metavar='P',
                        help="probability that a scanner's connection succeeds (default: %(default)s)")
    parser.add_argument('--false-alarms', type=float, default=0.01, metavar='P',
                        help='accepted probability of reporting a benign source (default: %(default)s)')
    parser.add_argument('--detection', type=float, default=0.99, metavar='P',
                        help='wanted probability of reporting a scanner (default: %(default)s)')
    args = parser.parse_args(argv)
    try:
        state = State(args.benign_success, args.scan_success, args.false_alarms, args.detection, args.cooldown)
    except ValueError as error:
        parser.error(str(error))
    try:
        out = sys.stdout if args.out == '-' else open(args.out, 'a', encoding='utf-8')
        if args.follow:
            follow(state, args.follow, out, args.heartbeat)
        else:
            with open(args.replay, encoding='utf-8', errors='replace') as recorded:
                for alert in process(state, recorded):
                    print(alert.line(), file=out, flush=True)
    except OSError as error:
        sys.exit('trw_detector.py: %s' % error)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
