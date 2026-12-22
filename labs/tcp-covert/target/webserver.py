#!/usr/bin/env python3
import http.server
import os
import socketserver
import time
import urllib.parse

PORT = 80
LOG = '/var/log/target_web.log'
INDEX_PAGE = (
    b'<html><body><h1>Target web service</h1>'
    b'<p>Ordinary content for the benign client.</p></body></html>'
)
STATUS_BODY = b'{"status":"ok","service":"target-web","version":"1.1"}\n'
BUNDLE_BODY = (b'/* app bundle */\n' + b'function tick(x){return (x*31+7)%997;}\n' * 380)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'keep-alive')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == '/api/status':
            self._send(200, 'application/json', STATUS_BODY)
        elif parsed.path == '/assets/bundle.js':
            self._send(200, 'application/javascript', BUNDLE_BODY)
        elif parsed.path == '/download':
            qs = urllib.parse.parse_qs(parsed.query)
            kb_raw = qs.get('kb', ['32'])[0]
            kb = int(kb_raw) if kb_raw.isdigit() else 32
            kb = max(1, min(kb, 256))
            chunk = b'0123456789abcdef' * 64
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Length', str(kb * len(chunk)))
            self.send_header('Connection', 'keep-alive')
            self.end_headers()
            for _ in range(kb):
                self.wfile.write(chunk)
        else:
            self._send(200, 'text/html', INDEX_PAGE)

    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        remaining = max(0, min(length, 512 * 1024))
        received = 0
        while remaining > 0:
            data = self.rfile.read(min(remaining, 8192))
            if not data:
                break
            received += len(data)
            remaining -= len(data)
        body = f'{{"received":{received}}}\n'.encode('utf-8')
        self._send(200, 'application/json', body)

    def log_message(self, fmt, *args):
        try:
            with open(LOG, 'a') as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {self.client_address[0]} {fmt % args}\n")
        except Exception:
            pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == '__main__':
    Server(('0.0.0.0', PORT), Handler).serve_forever()
