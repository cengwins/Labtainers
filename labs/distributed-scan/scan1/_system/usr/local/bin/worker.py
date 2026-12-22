#!/usr/bin/env python3
"""Scan worker: waits for a job from the coordinator, probes its slice with
TCP connect(), and streams one JSON result line per probe back."""
import json
import socket
import socketserver
import time

LISTEN = ('0.0.0.0', 9000)


def probe(ip, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0


class Job(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline()
        if not line.strip():
            return  # plain connect, e.g. someone scanning this worker
        job = json.loads(line)
        for ip, port in job['targets']:
            res = {'ts': time.time(), 'ip': ip, 'port': port,
                   'open': probe(ip, port, job.get('timeout', 1.0))}
            self.wfile.write((json.dumps(res) + '\n').encode())
            time.sleep(job['delay'])


if __name__ == '__main__':
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(LISTEN, Job) as srv:
        srv.serve_forever()
