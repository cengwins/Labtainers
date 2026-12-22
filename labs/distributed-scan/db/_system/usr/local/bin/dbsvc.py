#!/usr/bin/env python3
"""Stand-in database service: accepts TCP connections and answers a banner."""
import socketserver


class Banner(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b'DB ready\n')


socketserver.ThreadingTCPServer.allow_reuse_address = True
with socketserver.ThreadingTCPServer(('0.0.0.0', 5432), Banner) as srv:
    srv.serve_forever()
