#!/usr/bin/env python3
"""Aggregator: receives sensor events over MGMT_LAN (UDP JSON), stores them
in /var/log/aggregator/events.jsonl, correlates them across hosts and sources,
and writes alerts in JSONL format to /var/log/aggregator/alerts.jsonl.
"""
import argparse
import json
import os
import socket
from collections import defaultdict, deque

LOG_DIR = '/var/log/aggregator'
LISTEN = ('0.0.0.0', 5140)

WINDOW = 180.0
ALERT_COOLDOWN = 60.0

# Single-source cross-host / slow scan thresholds
SINGLE_MIN_CLOSED_TARGETS = 8
SINGLE_MIN_PORTS = 5
SINGLE_MIN_UNOPENED_PORTS = 2
MIN_CLOSED_RATIO = 0.80

# Multi-source coordinated distributed scan thresholds
GROUP_MIN_SOURCES = 2
CAND_MIN_CLOSED_TARGETS = 4
CAND_MIN_UNOPENED_PORTS = 2
CAND_MIN_NOVELTY = 0.50
CAND_MIN_SPAN = 1.0
GROUP_MAX_OVERLAP = 0.15
GROUP_TIME_SLACK = 10.0
GROUP_MIN_CLOSED_TARGETS = 12
GROUP_MIN_PORTS = 6


class CentralDetector:
    """Correlates inbound SYN events across all host sensors and sources."""

    def __init__(self, window=WINDOW, alert_cooldown=ALERT_COOLDOWN):
        self.window = window
        self.alert_cooldown = alert_cooldown
        self.events = defaultdict(deque)  # src -> deque[(ts, dst, dport, open)]
        self.known_open_ports = set()
        self.alerted = {}  # src -> last alert ts

    def _evict(self, now):
        cutoff = now - self.window
        for src in list(self.events):
            q = self.events[src]
            while q and q[0][0] < cutoff:
                q.popleft()
            if not q:
                del self.events[src]

    def _source_stats(self, src):
        q = self.events.get(src)
        if not q:
            return None
        targets = set()
        closed_targets = set()
        hosts = set()
        ports = set()
        closed_events = 0
        first_ts = q[0][0]
        last_ts = q[0][0]
        for t, dst, dport, is_open in q:
            if t < first_ts:
                first_ts = t
            if t > last_ts:
                last_ts = t
            targets.add((dst, dport))
            hosts.add(dst)
            ports.add(dport)
            if not is_open:
                closed_events += 1
                closed_targets.add((dst, dport))
        return {
            'src': src,
            'closed_events': closed_events,
            'targets': targets,
            'closed_targets': closed_targets,
            'hosts': hosts,
            'ports': ports,
            'unopened_ports': ports - self.known_open_ports,
            'closed_ratio': len(closed_targets) / len(targets) if targets else 0.0,
            'novelty': len(closed_targets) / closed_events if closed_events else 0.0,
            'first_ts': first_ts,
            'last_ts': last_ts,
        }

    def _is_candidate(self, st):
        return (
            len(st['closed_targets']) >= CAND_MIN_CLOSED_TARGETS
            and st['closed_ratio'] >= MIN_CLOSED_RATIO
            and len(st['unopened_ports']) >= CAND_MIN_UNOPENED_PORTS
            and st['novelty'] >= CAND_MIN_NOVELTY
            and (st['last_ts'] - st['first_ts']) >= CAND_MIN_SPAN
        )

    def _is_single_scanner(self, st):
        return (
            len(st['closed_targets']) >= SINGLE_MIN_CLOSED_TARGETS
            and len(st['ports']) >= SINGLE_MIN_PORTS
            and len(st['unopened_ports']) >= SINGLE_MIN_UNOPENED_PORTS
            and st['closed_ratio'] >= MIN_CLOSED_RATIO
        )

    @staticmethod
    def _overlap(a, b):
        ta, tb = a['closed_targets'], b['closed_targets']
        denom = min(len(ta), len(tb))
        return len(ta & tb) / denom if denom else 1.0

    def _correlated(self, a, b):
        if self._overlap(a, b) > GROUP_MAX_OVERLAP:
            return False
        if min(a['last_ts'], b['last_ts']) < max(a['first_ts'], b['first_ts']) - GROUP_TIME_SLACK:
            return False
        return bool(a['hosts'] & b['hosts']) or bool(a['ports'] & b['ports'])

    def _can_alert(self, src, last_ts, now):
        prev = self.alerted.get(src)
        if prev is None:
            return True
        return last_ts > prev and (now - prev) >= self.alert_cooldown

    def _find_group(self, seed_src, candidates):
        group = [seed_src]
        visited = {seed_src}
        queue = deque([seed_src])
        while queue:
            u = queue.popleft()
            for v in candidates:
                if v not in visited and self._correlated(candidates[u], candidates[v]):
                    visited.add(v)
                    group.append(v)
                    queue.append(v)
        return sorted(group)

    def update(self, ev):
        """Ingest one sensor event and return a list of alert dicts."""
        ts = float(ev['ts'])
        src = ev['src']
        dst = ev['dst']
        dport = int(ev['dport'])
        is_open = bool(ev['open'])

        if is_open:
            self.known_open_ports.add(dport)
        self.events[src].append((ts, dst, dport, is_open))
        self._evict(ts)

        st = self._source_stats(src)
        if not st:
            return []

        alerts = []

        # Rule 2: coordinated multi-source distributed scan
        if self._is_candidate(st):
            candidates = {src: st}
            for other in self.events:
                if other == src:
                    continue
                ost = self._source_stats(other)
                if ost and self._is_candidate(ost):
                    candidates[other] = ost

            group = self._find_group(src, candidates)
            if len(group) >= GROUP_MIN_SOURCES:
                pair_overlaps = [
                    self._overlap(candidates[group[i]], candidates[group[j]])
                    for i in range(len(group))
                    for j in range(i + 1, len(group))
                ]
                mean_overlap = sum(pair_overlaps) / len(pair_overlaps)
                union_closed = set().union(*(candidates[s]['closed_targets'] for s in group))
                union_ports = set().union(*(candidates[s]['ports'] for s in group))
                union_hosts = set().union(*(candidates[s]['hosts'] for s in group))

                if (
                    mean_overlap <= GROUP_MAX_OVERLAP
                    and len(union_closed) >= GROUP_MIN_CLOSED_TARGETS
                    and len(union_ports) >= GROUP_MIN_PORTS
                ):
                    reason = (
                        'distributed scan (group of %d sources: %d closed targets, '
                        '%d ports across %d hosts, overlap %.2f)'
                        % (len(group), len(union_closed), len(union_ports),
                           len(union_hosts), mean_overlap)
                    )
                    for member in group:
                        if self._can_alert(member, candidates[member]['last_ts'], ts):
                            self.alerted[member] = ts
                            alerts.append({'ts': ts, 'src': member, 'reason': reason})
                    return alerts

        # Rule 1: single-source cross-host or slow scan
        if self._is_single_scanner(st) and self._can_alert(src, st['last_ts'], ts):
            self.alerted[src] = ts
            reason = (
                'single-source scan (%d closed targets, %d ports across %d hosts, '
                'closed ratio %.2f)'
                % (len(st['closed_targets']), len(st['ports']),
                   len(st['hosts']), st['closed_ratio'])
            )
            alerts.append({'ts': ts, 'src': src, 'reason': reason})

        return alerts


def run_daemon(log_dir=LOG_DIR, listen=LISTEN):
    os.makedirs(log_dir, exist_ok=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(listen)
    detector = CentralDetector()
    events_path = os.path.join(log_dir, 'events.jsonl')
    alerts_path = os.path.join(log_dir, 'alerts.jsonl')
    with open(events_path, 'a', buffering=1) as ev_out, \
         open(alerts_path, 'a', buffering=1) as al_out:
        while True:
            data, _ = sock.recvfrom(4096)
            try:
                ev = json.loads(data)
            except ValueError:
                continue
            ev_out.write(json.dumps(ev) + '\n')
            for alert in detector.update(ev):
                al_out.write(json.dumps(alert) + '\n')


def run_replay(events_path, alerts_out=None):
    detector = CentralDetector()
    out = open(alerts_out, 'w', buffering=1) if alerts_out else None
    try:
        with open(events_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                ev = json.loads(line)
                for alert in detector.update(ev):
                    rendered = json.dumps(alert)
                    if out:
                        out.write(rendered + '\n')
                    else:
                        print(rendered)
    finally:
        if out:
            out.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--replay', metavar='EVENTS_JSONL',
                    help='replay an events.jsonl file offline instead of listening on UDP')
    ap.add_argument('--alerts-out', metavar='PATH',
                    help='write replay alerts to PATH instead of stdout')
    ap.add_argument('--log-dir', default=LOG_DIR)
    args = ap.parse_args()
    if args.replay:
        run_replay(args.replay, args.alerts_out)
    else:
        run_daemon(log_dir=args.log_dir)


if __name__ == '__main__':
    main()
