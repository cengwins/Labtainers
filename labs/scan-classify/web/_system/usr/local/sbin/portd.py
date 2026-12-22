#!/usr/bin/env python3
"""
portd.py - tiny multi-port service emulator for the scan-classify servers.

Reads /etc/scanlab/ports.conf, one service per line:
    <port> <kind> [banner text...]
kind "http" answers HTTP GET requests with a small page; any other kind
sends the banner text and closes the connection.  This gives every server a
realistic set of open ports without installing real daemons.
"""
import socket
import socketserver
import threading
import time

CONF = "/etc/scanlab/ports.conf"
HOSTNAME = socket.gethostname()


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        kind, banner = self.server.kind, self.server.banner
        self.request.settimeout(3)
        try:
            if kind == "http":
                data = self.request.recv(2048).decode(errors="replace")
                path = data.split(" ")[1] if data.count(" ") >= 2 else "/"
                body = ("<html><head><title>%s</title></head><body><h1>%s</h1>"
                        "<p>You requested %s</p></body></html>\n" % (HOSTNAME, HOSTNAME, path))
                self.request.sendall(("HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n"
                                      "Content-Length: %d\r\n\r\n%s" % (len(body), body)).encode())
            else:
                self.request.sendall((banner + "\r\n").encode())
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(port, kind, banner):
    while True:
        try:
            srv = Server(("0.0.0.0", port), Handler)
            srv.kind, srv.banner = kind, banner
            srv.serve_forever()
        except OSError:
            time.sleep(2)


def main():
    services = []
    with open(CONF) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 2)
            port, kind = int(parts[0]), parts[1]
            banner = parts[2] if len(parts) > 2 else kind
            services.append((port, kind, banner))
    for port, kind, banner in services:
        threading.Thread(target=serve, args=(port, kind, banner), daemon=True).start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
