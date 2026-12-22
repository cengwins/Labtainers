#!/usr/bin/env python3
"""
C2 implant simulator. Sends periodic TLS check-ins to the C2 server on port
443 and runs in one of three evasion modes:

  naive    default TLS stack, a fixed custom cipher list, constant interval
  shuffle  cipher order randomised on every connection (breaks JA3)
  mimic    uses the same requests/urllib3 stack as the benign clients, so its
           fingerprint is identical to legitimate traffic and only the timing
           gives it away

This is a teaching artifact. It only ever contacts the lab C2 host.
"""

import argparse
import random
import socket
import ssl
import sys
import time

NAIVE_CIPHERS = [
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "AES256-GCM-SHA384",
    "AES128-SHA",
]


def read_config(path):
    values = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    except OSError:
        pass
    return values


def tls13_only(context):
    try:
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
    except (ValueError, AttributeError):
        pass


def connect_naive(host, port, sni, ciphers, tls13):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if not tls13:
        try:
            context.maximum_version = ssl.TLSVersion.TLSv1_2
        except (ValueError, AttributeError):
            pass
        context.set_ciphers(":".join(ciphers))
    raw = socket.create_connection((host, port), timeout=10)
    conn = context.wrap_socket(raw, server_hostname=sni)
    return conn


def connect_shuffle(host, port, sni, ciphers):
    order = list(ciphers)
    random.shuffle(order)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    except (ValueError, AttributeError):
        pass
    context.set_ciphers(":".join(order))
    raw = socket.create_connection((host, port), timeout=10)
    conn = context.wrap_socket(raw, server_hostname=sni)
    return conn


def checkin_requests(host, port, sni):
    import requests
    import urllib3
    urllib3.disable_warnings()
    session = requests.Session()
    url = "https://%s:%d/checkin" % (host, port)
    headers = {"Host": sni}
    response = session.get(url, headers=headers, verify=False, timeout=10)
    return response.status_code


def one_checkin(args, ciphers):
    if args.mode == "mimic":
        status = checkin_requests(args.host, args.port, args.sni)
        return "requests status=%s" % status
    if args.mode == "shuffle":
        conn = connect_shuffle(args.host, args.port, args.sni, ciphers)
    else:
        conn = connect_naive(args.host, args.port, args.sni, ciphers, args.tls13)
    try:
        conn.send(b"GET /checkin HTTP/1.1\r\nHost: %s\r\n\r\n" % args.sni.encode())
        conn.recv(256)
        cipher = conn.cipher()[0]
    finally:
        conn.close()
    return "cipher=%s" % cipher


def main():
    config = read_config("/home/ubuntu/beacon.conf")
    parser = argparse.ArgumentParser(description="C2 implant beacon (lab use only)")
    parser.add_argument("--mode", choices=["naive", "shuffle", "mimic"], default="naive")
    parser.add_argument("--host", default=config.get("C2_HOST", "cdn-update.lab"))
    parser.add_argument("--port", type=int, default=int(config.get("C2_PORT", "443")))
    parser.add_argument("--sni", default=config.get("C2_SNI", "cdn-update.lab"))
    parser.add_argument("--interval", type=float, default=float(config.get("INTERVAL", "5")))
    parser.add_argument("--jitter", type=float, default=0.0, help="random +/- fraction of the interval (0..1)")
    parser.add_argument("--count", type=int, default=0, help="number of check-ins, 0 means run forever")
    parser.add_argument("--tls13", action="store_true", help="naive mode: do not pin TLS 1.2")
    args = parser.parse_args()

    sent = 0
    print("beacon mode=%s host=%s:%d sni=%s interval=%.1f jitter=%.2f" % (
        args.mode, args.host, args.port, args.sni, args.interval, args.jitter), flush=True)
    while True:
        try:
            detail = one_checkin(args, NAIVE_CIPHERS)
            sent += 1
            print("[%d] checkin ok %s" % (sent, detail), flush=True)
        except Exception as exc:
            print("checkin failed: %s" % exc, flush=True)
        if args.count and sent >= args.count:
            break
        delay = args.interval
        if args.jitter > 0:
            delay += random.uniform(-args.jitter, args.jitter) * args.interval
        time.sleep(max(0.1, delay))


if __name__ == "__main__":
    main()
