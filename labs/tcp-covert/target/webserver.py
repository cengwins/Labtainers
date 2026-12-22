#!/usr/bin/env python3
import http.server
import socketserver
import time

PORT = 80
LOG = '/var/log/target_web.log'
PAGE = (b'<html><body><h1>Target web service</h1>'
        b'<p>Ordinary content for the benign client.</p></body></html>')


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, fmt, *args):
        try:
            with open(LOG, 'a') as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {self.client_address[0]} {fmt % args}\n")
        except Exception:
            pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True


if __name__ == '__main__':
    Server(('0.0.0.0', PORT), Handler).serve_forever()

