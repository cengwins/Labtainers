#!/usr/bin/env python3
"""TCP connect scanner with controllable timing.

Each probe is one ordinary connect() to one port. The answer gives its state:

  open      the target completed the handshake (SYN, SYN-ACK, ACK)
  closed    the target refused the connection (SYN, RST)
  filtered  nothing came back before the timeout, e.g. a firewall drops us
"""

import argparse
from collections import Counter
from datetime import datetime
import ipaddress
from itertools import cycle
import random
import socket
import sys
import time


LAB_SUBNET = ipaddress.ip_network('172.20.0.0/24')
DOCKER_GATEWAY = ipaddress.ip_address('172.20.0.100')  # the Labtainers host, not a lab machine
STATES = ('open', 'closed', 'filtered')


def parse_ports(text):
    """'20-22,80' -> [20, 21, 22, 80]: order is kept, repeated ports are dropped."""
    ports = []
    for item in text.split(','):
        first, dash, last = item.partition('-')
        try:
            low, high = int(first), int(last if dash else first)
        except ValueError:
            raise argparse.ArgumentTypeError('%r is not a port or a port range' % item)
        if not 1 <= low <= high <= 65535:
            raise argparse.ArgumentTypeError('%r is not within 1-65535 in ascending order' % item)
        ports.extend(range(low, high + 1))
    return list(dict.fromkeys(ports))


def lab_address(host, allow_outside_lab=False):
    """Resolve the target once, and reject everything that is not a lab machine."""
    try:
        address = ipaddress.ip_address(socket.gethostbyname(host))
    except OSError as error:
        raise ValueError('cannot resolve %s: %s' % (host, error))
    if not allow_outside_lab and (address not in LAB_SUBNET or address == DOCKER_GATEWAY):
        raise ValueError('%s is not a machine in the lab network %s; scan only systems you are '
                         'authorized to test' % (address, LAB_SUBNET))
    return str(address)


def probe(address, port, timeout):
    try:
        socket.create_connection((address, port), timeout=timeout).close()
    except ConnectionRefusedError:
        return 'closed'
    except (socket.timeout, TimeoutError):  # ours, or the kernel's if it gives up first
        return 'filtered'
    return 'open'


def probe_sequence(ports, cover_ports=()):
    """Yield (port, is_cover). Evasion puts one successful connection before every probe.

    At most about half of the attempts in any window then fail, which stays
    below the 70 % the proposed detector looks for. The cover ports take turns,
    because the TRW detector counts only the first connection to each port.
    """
    covers = cycle(cover_ports)
    for port in ports:
        if cover_ports:
            yield next(covers), True
        yield port, False


def scan(address, sequence, delay, jitter, timeout, rng):
    """Run the probes, yielding (start time, port, is_cover, state) for each.

    The delay is measured from one probe's start to the next, so waiting for a
    silent port does not slow the scan down further.
    """
    next_start = time.monotonic()
    for port, is_cover in sequence:
        time.sleep(max(0, next_start - time.monotonic()))
        next_start = time.monotonic() + delay * (1 + rng.uniform(-jitter, jitter))
        started = datetime.now()
        yield started, port, is_cover, probe(address, port, timeout)


def report(when, text):
    print('%s %s' % (when.isoformat(timespec='seconds'), text), flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='example: scan.py 172.20.0.30 --ports 20-25,80 --delay 0.5 --jitter 0.2')
    parser.add_argument('target', help='address of the lab machine to scan')
    parser.add_argument('--ports', type=parse_ports, required=True, help='ports and ranges, e.g. 20-25,80')
    parser.add_argument('--delay', type=float, default=1.0,
                        help='seconds from one probe to the next (default: %(default)s)')
    parser.add_argument('--jitter', type=float, default=0.0,
                        help='vary each delay randomly by up to this fraction, 0 to 1 (default: %(default)s)')
    parser.add_argument('--random-order', action='store_true', help='shuffle the ports')
    parser.add_argument('--seed', type=int, help='repeat the same random order and jitter')
    parser.add_argument('--timeout', type=float, default=1.0,
                        help='seconds to wait for an answer (default: %(default)s)')
    parser.add_argument('--evade', type=parse_ports, default=[], metavar='OPEN_PORTS',
                        help='before every probe, connect to the next of these known-open ports, to hide '
                             'the failures, e.g. 80,7001-7016')
    parser.add_argument('--allow-outside-lab', action='store_true',
                        help='permit a target outside the lab network (only with authorization)')
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        parser.print_help()
        return 0
    args = parser.parse_args(argv)
    if not 0 <= args.delay < float('inf') or not 0 < args.timeout < float('inf'):
        parser.error('--delay must not be negative and --timeout must be positive')
    if not 0 <= args.jitter <= 1:
        parser.error('--jitter must be between 0 and 1')
    try:
        address = lab_address(args.target, args.allow_outside_lab)
    except ValueError as error:
        parser.error(str(error))

    seed = random.randrange(2 ** 32) if args.seed is None else args.seed
    rng = random.Random(seed)
    ports = args.ports
    if args.random_order:
        rng.shuffle(ports)

    report(datetime.now(), 'START target=%s ports=%d delay=%g jitter=%g order=%s seed=%d timeout=%g evade=%s' % (
        address, len(ports), args.delay, args.jitter, 'random' if args.random_order else 'listed',
        seed, args.timeout, ','.join(map(str, args.evade)) or 'off'))
    results = {}
    cover_probes = 0
    status = 'complete'
    try:
        for started, port, is_cover, state in scan(address, probe_sequence(ports, args.evade),
                                                   args.delay, args.jitter, args.timeout, rng):
            report(started, 'port %d %s%s' % (port, state, ' cover' if is_cover else ''))
            if is_cover:
                cover_probes += 1
            else:
                results[port] = state
    except KeyboardInterrupt:
        status = 'interrupted'
        print(flush=True)  # the terminal's ^C must not share a line with END
    except OSError as error:  # a local problem, such as no route to the target
        status = 'error'
        print('scan.py: cannot probe %s: %s' % (address, error), file=sys.stderr)

    counts = Counter(results.values())
    report(datetime.now(), 'END status=%s probed=%d %s cover=%d' % (
        status, len(results), ' '.join('%s=%d' % (state, counts[state]) for state in STATES), cover_probes))
    print('open ports: %s' % (', '.join(str(port) for port in sorted(results) if results[port] == 'open') or 'none'))
    return {'complete': 0, 'interrupted': 130, 'error': 1}[status]


if __name__ == '__main__':
    sys.exit(main())
