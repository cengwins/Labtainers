#!/usr/bin/env python3
"""Block service: lets the aggregator push block rules into the router's
BLOCKLIST chain over MGMT_LAN (172.20.0.1:5141, TCP).

Requests, one line each:  BLOCK <ipv4>  |  RESET
Replies, one line each:   OK  |  ERR <message>
Every change is logged to /var/log/router/blocks.log.
"""
import ipaddress
import os
import socketserver
import subprocess
import threading
import time

LISTEN = ('172.20.0.1', 5141)
AGGREGATOR = '172.20.0.10'
WAN = ipaddress.ip_network('203.0.113.0/24')
ROUTER_WAN = ipaddress.ip_address('203.0.113.1')
LOG = '/var/log/router/blocks.log'

lock = threading.Lock()


def log(entry):
    with open(LOG, 'a') as f:
        f.write('%s %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), entry))


def iptables(*args):
    # argument list, never a shell
    return subprocess.run(['iptables', *args], capture_output=True, text=True)


def block(arg):
    try:
        ip = ipaddress.IPv4Address(arg)
    except ValueError:
        return 'ERR not an IPv4 address: %s' % arg
    if ip not in WAN or ip == ROUTER_WAN:
        return 'ERR %s is not a blockable WAN source' % ip
    rule = ['BLOCKLIST', '-s', str(ip), '-j', 'DROP']
    if iptables('-C', *rule).returncode == 0:
        return 'OK'  # already blocked, nothing changes
    res = iptables('-A', *rule)
    if res.returncode != 0:
        return 'ERR iptables: %s' % res.stderr.strip()
    log('BLOCK %s' % ip)
    return 'OK'


def reset():
    res = iptables('-F', 'BLOCKLIST')
    if res.returncode != 0:
        return 'ERR iptables: %s' % res.stderr.strip()
    log('RESET')
    return 'OK'


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        # scanners route through the router and can reach this port too
        if self.client_address[0] != AGGREGATOR:
            return
        for raw in self.rfile:
            words = raw.decode(errors='replace').split()
            with lock:
                if len(words) == 2 and words[0] == 'BLOCK':
                    reply = block(words[1])
                elif words == ['RESET']:
                    reply = reset()
                else:
                    reply = 'ERR expected BLOCK <ipv4> or RESET'
            self.wfile.write((reply + '\n').encode())


os.makedirs(os.path.dirname(LOG), exist_ok=True)
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.daemon_threads = True
with socketserver.ThreadingTCPServer(LISTEN, Handler) as srv:
    srv.serve_forever()
