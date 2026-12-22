#!/usr/bin/env python3
"""Developer-only controlled NA classification experiment on a running Labtainers lab.

Requires no new container images. Creates three independent switch-side PCAPs:
attacker ingress, server ingress, and victim egress. Does not replace gradelab.
"""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from uuid import uuid4

LAB = 'ndp-spoof-defense'
SWITCH = f'{LAB}.switch.student'
SERVER = f'{LAB}.server.student'
ATTACKER = f'{LAB}.attacker.student'
VICTIM = f'{LAB}.client1.student'


def docker(*args, input=None, check=True, binary=False):
    cp = subprocess.run(['docker', *args], input=input,
                        capture_output=True, text=not binary)
    if check and cp.returncode:
        err = cp.stderr.decode(errors='replace') if binary else cp.stderr
        raise RuntimeError(f'docker {" ".join(args)}: {err.strip()}')
    return cp


def role_interface_map():
    policy = json.loads(docker('exec', SWITCH, 'cat', '/etc/ndp-guard/policy.json').stdout)
    if len(policy.get('bindings', [])) != 1 or policy.get('retired_targets'):
        raise RuntimeError('This controlled experiment requires one active protected target and no retired targets')
    target = str(ipaddress.IPv6Address(policy['bindings'][0]['target_ipv6']))
    trusted_ip = str(ipaddress.IPv4Address(policy['bindings'][0]['switch_port_ipv4']))
    configs = json.loads(docker('exec', SWITCH, 'ip', '-j', '-4', 'addr', 'show').stdout)
    mapping = {}
    for item in configs:
        ifname = item['ifname'].split('@')[0]
        for address in item.get('addr_info', []):
            if address.get('family') == 'inet':
                mapping[address['local']] = ifname
    ips = {'attacker': '10.240.14.2', 'server': trusted_ip, 'victim': '10.240.11.2'}
    if any(ip not in mapping for ip in ips.values()):
        raise RuntimeError(f'Missing switch access interfaces: {ips}; available {mapping}')
    return target, {role: mapping[ip] for role, ip in ips.items()}


def container_mac(container):
    value = docker('exec', container, 'cat', '/sys/class/net/eth0/address').stdout.strip().lower()
    if not re.fullmatch(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}', value):
        raise ValueError('Malformed interface MAC')
    return value


def container_ipv6(container):
    output = json.loads(docker('exec', container, 'ip', '-j', '-6', 'addr', 'show', 'dev', 'eth0').stdout)
    for interface in output:
        for address in interface.get('addr_info', []):
            if address.get('family') == 'inet6' and address.get('scope') == 'global':
                return str(ipaddress.IPv6Address(address['local']))
    raise RuntimeError(f'No global IPv6 address for {container}')


def run_trial(directory, trial, count, target, interfaces, macs, victim_ip, interval):
    local = directory / f'trial-{trial:02d}'
    local.mkdir(parents=True, exist_ok=False)
    remote = f'/tmp/ndp-classification-{uuid4().hex}'
    captures = {role: (remote + f'/{role}.pcap', remote + f'/{role}.pid') for role in interfaces}
    docker('exec', '-u', '0', SWITCH, 'mkdir', '-p', remote)
    try:
        docker('exec', '-u', '0', SWITCH, 'python3', '/usr/local/sbin/ndp_guard.py', 'enforce')
        for role, iface in interfaces.items():
            if not re.fullmatch(r'[a-zA-Z0-9_.-]+', iface):
                raise RuntimeError(f'Invalid switch interface name: {iface!r}')
            pcap, pidfile = captures[role]
            script = (f'nohup tcpdump -i {iface} -s 0 -U -w {pcap} '
                      f"'icmp6 and ip6[40] == 136' > {remote}/{role}.log 2>&1 < /dev/null & "
                      f'echo $! > {pidfile}')
            docker('exec', '-u', '0', SWITCH, 'sh', '-c', script)
        time.sleep(1)
        for role, (_, pidfile) in captures.items():
            cp = docker('exec', '-u', '0', SWITCH, 'sh', '-c',
                        f'kill -0 "$(cat {pidfile})"', check=False)
            if cp.returncode:
                raise RuntimeError(f'{role}: tcpdump did not start')

        attack = docker('exec', '-u', '0', ATTACKER, 'python3', '/usr/local/bin/forge_na.py',
                        '--target', target, '--victim', victim_ip,
                        '--count', str(count), '--interval', str(interval))
        (local / 'attack.log').write_text(attack.stdout, encoding='utf-8')

        sender_source = (Path(__file__).parent / 'server_na_sender.py').read_text(encoding='utf-8')
        legit = docker('exec', '-i', '-u', '0', SERVER, 'python3', '-',
                       '--target', target, '--victim', victim_ip,
                       '--server-mac', macs['server'], '--victim-mac', macs['victim'],
                       '--count', str(count), '--interval', str(interval), input=sender_source)
        (local / 'legitimate.log').write_text(legit.stdout, encoding='utf-8')
        time.sleep(0.8)
    finally:
        for role, (_, pidfile) in captures.items():
            docker('exec', '-u', '0', SWITCH, 'sh', '-c',
                   f'if test -f {pidfile}; then kill -INT "$(cat {pidfile})" 2>/dev/null || true; fi',
                   check=False)
        time.sleep(1)
        for role, (pcap, _) in captures.items():
            cp = docker('exec', SWITCH, 'cat', pcap, check=False, binary=True)
            if cp.returncode == 0 and cp.stdout:
                (local / f'{role}.pcap').write_bytes(cp.stdout)
        (local / 'firewall.txt').write_text(
            docker('exec', '-u', '0', SWITCH, 'nft', 'list', 'chain', 'bridge', 'ndp_guard', 'forward').stdout,
            encoding='utf-8')
        docker('exec', '-u', '0', SWITCH, 'rm', '-rf', remote, check=False)
    manifest = {'target_ipv6': target, 'victim_ipv6': victim_ip,
                'attacker_mac': macs['attacker'], 'server_mac': macs['server'],
                'victim_mac': macs['victim'], 'intended_packets_per_class': count,
                'mode': 'enforce', 'interfaces': interfaces}
    (local / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    return local


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--trials', type=int, default=5)
    ap.add_argument('--count', type=int, default=100)
    ap.add_argument('--interval', type=float, default=0.02)
    ap.add_argument('--out', type=Path)
    args = ap.parse_args()
    if not 1 <= args.trials <= 20 or not 1 <= args.count <= 1000 or not .005 <= args.interval <= 5:
        ap.error('trials must be 1..20, count 1..1000, interval 0.005..5 seconds')
    for container in (SWITCH, SERVER, ATTACKER, VICTIM):
        if docker('inspect', '-f', '{{.State.Running}}', container).stdout.strip() != 'true':
            ap.error(f'{container} is not running; start the lab first')
    if docker('exec', SWITCH, 'test', '-f', '/run/ndp-scenario-tcpdump.pid', check=False).returncode == 0:
        ap.error('A student scenario is active. Stop it before developer classification runs.')
    if docker('exec', SERVER, 'test', '-f', '/run/ndp-mac-original', check=False).returncode == 0:
        ap.error('A temporary MAC change is active. Restore it before classification.')

    target, interfaces = role_interface_map()
    victim_ip = container_ipv6(VICTIM)
    server_ip = container_ipv6(SERVER)
    if target != server_ip:
        ap.error(f'Protected identity {target} does not match server address {server_ip}')
    macs = {r: container_mac(c) for r, c in [('attacker', ATTACKER), ('server', SERVER), ('victim', VICTIM)]}
    output = args.out or (Path.home() / 'ndp-classification' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    output.mkdir(parents=True, exist_ok=False)
    print(f'Classification results directory: {output}', flush=True)
    print(f'Protected target {target}; trusted switch port {interfaces["server"]}', flush=True)
    for trial in range(1, args.trials + 1):
        print(f'===== classification trial {trial}/{args.trials} =====', flush=True)
        path = run_trial(output, trial, args.count, target, interfaces, macs, victim_ip, args.interval)
        print(f'Saved: {path}', flush=True)
    import evaluate
    summary = evaluate.classification_results(output, evaluate.instructor_report.grader_module())
    (output / 'classification-summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    totals = summary['aggregate']
    print(f"Verified {args.trials} trials: TP={totals['TP']} FP={totals['FP']} TN={totals['TN']} FN={totals['FN']}", flush=True)
    formatted = lambda key: f"{totals[key]:.4f}" if totals[key] is not None else 'N/A'
    print(f"Precision={formatted('precision')}, recall={formatted('recall')}, F1={formatted('f1')}", flush=True)
    print('Combined archive evaluation: python3 analysis/evaluate.py --classification-dir ' + str(output), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, json.JSONDecodeError) as error:
        print('CLASSIFICATION ERROR: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
