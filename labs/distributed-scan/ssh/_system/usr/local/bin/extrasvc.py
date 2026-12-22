#!/usr/bin/env python3
"""Extra TCP service on a per-student port, read from /usr/local/etc/extra_port.
Like dbsvc.py, it accepts connections and answers a banner."""
import socketserver
import sys

PORT_FILE = '/usr/local/etc/extra_port'

try:
    with open(PORT_FILE) as f:
        port = int(f.read().strip())
except (OSError, ValueError):
    # Labtainers has not substituted the port yet; systemd restarts us
    sys.exit('%s holds no port number yet' % PORT_FILE)


class Banner(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b'service ready\n')


socketserver.ThreadingTCPServer.allow_reuse_address = True
with socketserver.ThreadingTCPServer(('0.0.0.0', port), Banner) as srv:
    srv.serve_forever()
