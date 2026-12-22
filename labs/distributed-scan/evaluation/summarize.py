#!/usr/bin/env python3
"""Collect the metrics.json of every run in a run_matrix.sh output directory
into results.csv, and print the rows as a Typst table body.

Usage: evaluation/summarize.py <outdir>
"""
import csv
import json
import os
import sys

out = sys.argv[1]
rows = []
for run in sorted(os.listdir(out)):
    path = os.path.join(out, run, 'metrics.json')
    if not os.path.isfile(path):
        continue
    with open(path) as f:
        m = json.load(f)
    n, strategy, monitor = run.split('-')[:3]
    row = {'run': run, 'n': n[1:], 'strategy': strategy,
           'monitor': 'on' if monitor == 'c2' else 'off',
           'mitigation': 'live' if run.endswith('-mit') else 'projected',
           'mgmt_events': m['mgmt_lan']['total_events'],
           'mgmt_bytes': m['mgmt_lan']['total_bytes'],
           'mgmt_events_per_s': m['mgmt_lan']['events_per_s'],
           'mgmt_bytes_per_s': m['mgmt_lan']['bytes_per_s']}
    for det in ('local', 'central'):
        d = m[det]
        for key in ('tp', 'fp', 'tn', 'fn', 'precision', 'recall', 'f1', 'fpr',
                    'mean_delay_s', 'max_delay_s', 'probes_blocked', 'total_attack_probes',
                    'probes_blocked_pct'):
            row['%s_%s' % (det, key)] = d.get(key)
        if 'leaked_after_block' in d:
            row['%s_leaked_after_block' % det] = d['leaked_after_block']
    rows.append(row)

rows.sort(key=lambda r: (r['n'] != '3', r['mitigation'] == 'live',
                         ['port', 'host', 'random'].index(r['strategy']), r['monitor'] == 'off'))
fields = []
for r in rows:
    fields += [k for k in r if k not in fields]
with open(os.path.join(out, 'results.csv'), 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=fields)
    w.writeheader()
    w.writerows(rows)


def num(v, fmt='%.2f'):
    return '--' if v is None else fmt % v


for r in rows:
    cells = ['%s, %s, %s%s' % (r['n'], r['strategy'], r['monitor'],
                               ', live block' if r['mitigation'] == 'live' else '')]
    for det in ('local', 'central'):
        cells += ['/'.join('%d' % r['%s_%s' % (det, k)] for k in ('tp', 'fp', 'tn', 'fn')),
                  '/'.join(num(r['%s_%s' % (det, k)]) for k in ('precision', 'recall', 'f1')),
                  num(r['%s_mean_delay_s' % det], '%.0f'),
                  # with live blocking only the central share is measured
                  '--' if r['mitigation'] == 'live' and det == 'local'
                  else num(r['%s_probes_blocked_pct' % det], '%.0f')]
    cells.append('%.2f (%.0f)' % (r['mgmt_events_per_s'], r['mgmt_bytes_per_s']))
    print('    ' + ', '.join('[%s]' % c for c in cells) + ',')
