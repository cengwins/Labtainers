#!/usr/bin/env python3
"""
Minimal C2 server. Listens for TLS connections on port 443 and appends one
line to /var/log/c2/c2.log for every check-in, recording the time, the source
address and the SNI the client requested.

Teaching artifact for the tls-fingerprint-c2 lab.
"""

import datetime
import os
import socket
import ssl
import sys
import threading

LOG_DIR = "/var/log/c2"
LOG_PATH = os.path.join(LOG_DIR, "c2.log")
CERT = "/etc/c2/c2.pem"
KEY = "/etc/c2/c2.key"
log_lock = threading.Lock()


def sni_callback(sock, name, context):
    sock.requested_sni = name


def write_log(line):
    with log_lock:
        with open(LOG_PATH, "a") as f:
            f.write(line + "\n")


def handle(conn, addr):
    sni = getattr(conn, "requested_sni", None) or "-"
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    write_log("%s CHECKIN src=%s sni=%s" % (stamp, addr[0], sni))
    try:
        conn.recv(1024)
        body = b"OK"
        conn.send(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
    except OSError:
        pass
    finally:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()


def main():
    os.makedirs(LOG_DIR, exist_ok=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT, KEY)
    context.sni_callback = sni_callback

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", 443))
    listener.listen(32)
    print("c2 server listening on 443, logging to %s" % LOG_PATH, flush=True)

    while True:
        try:
            raw, addr = listener.accept()
        except OSError:
            continue
        try:
            conn = context.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
            write_log("%s HANDSHAKE_FAIL src=%s err=%s" % (stamp, addr[0], exc))
            raw.close()
            continue
        worker = threading.Thread(target=handle, args=(conn, addr))
        worker.daemon = True
        worker.start()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
