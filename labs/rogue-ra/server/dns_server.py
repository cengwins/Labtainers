#!/usr/bin/env python3
"""
Minimal IPv6 DNS server for the rogue-ra lab.

It answers AAAA queries for one configured name (which resolves to the lab
server's global IPv6 address) and A queries for the same name (which resolve
to the server's IPv4 address).  Every other query gets NXDOMAIN.  The server
is deliberately small and uses only the Python standard library so the lab
does not need an extra package.

The server is started by server/_system/etc/rc.local and logs each query to
~/.local/result/dns_queries.log.
"""

import argparse
import ipaddress
import os
import socket
import struct
import sys
import time

TYPE_A = 1
TYPE_AAAA = 28
CLASS_IN = 1
TTL = 60
NXDOMAIN = 3


def parse_question(data):
    """Return (qname, qtype, qclass, end_offset) for the first question."""
    if len(data) < 12:
        raise ValueError("short DNS message")
    offset = 12
    labels = []
    while True:
        if offset >= len(data):
            raise ValueError("truncated qname")
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0:
            raise ValueError("compressed question names are not supported")
        if offset + length > len(data):
            raise ValueError("truncated label")
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
    if offset + 4 > len(data):
        raise ValueError("truncated question")
    qtype, qclass = struct.unpack("!HH", data[offset:offset + 4])
    return ".".join(labels).lower(), qtype, qclass, offset + 4


def make_answer(name, qtype, qclass, qend, query, addr, ipv4):
    """Build a DNS response with one answer record."""
    header = struct.pack(
        "!HHHHHH",
        struct.unpack("!H", query[:2])[0],  # transaction id
        0x8180,                              # standard response, RD+RA
        1, 1 if (qtype in (TYPE_A, TYPE_AAAA) and qclass == CLASS_IN) else 0,
        0, 0,
    )
    question = query[12:qend]
    if qtype == TYPE_AAAA and qclass == CLASS_IN:
        rdata = ipaddress.IPv6Address(addr).packed
    elif qtype == TYPE_A and qclass == CLASS_IN:
        rdata = ipaddress.IPv4Address(ipv4).packed
    else:
        return header + question
    answer = (
        b"\xc0\x0c"                       # name pointer to the question
        + struct.pack("!HHIH", qtype, CLASS_IN, TTL, len(rdata))
        + rdata
    )
    return header + question + answer


def make_nxdomain(query):
    header = struct.pack(
        "!HHHHHH",
        struct.unpack("!H", query[:2])[0],
        0x8183,  # standard response, NXDOMAIN
        1, 0, 0, 0,
    )
    try:
        _, _, _, qend = parse_question(query)
    except ValueError:
        return header + query[12:]
    return header + query[12:qend]


def log(path, client, qname, qtype, result):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a") as fh:
            stamp = time.strftime("%Y-%m-%dT%H:%M:%S")
            fh.write("%s client=%s qname=%s qtype=%d result=%s\n"
                     % (stamp, client[0], qname, qtype, result))
    except OSError:
        pass


def main():
    parser = argparse.ArgumentParser(description="Minimal lab DNS server")
    parser.add_argument("--name", default="server.rogue-ra.test")
    parser.add_argument("--addr", required=True, help="IPv6 address to return")
    parser.add_argument("--ipv4", default="172.25.20.10")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--log", default="/home/ubuntu/.local/result/dns_queries.log")
    args = parser.parse_args()

    name = args.name.rstrip(".").lower()
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("::", args.port))
    print("[dns] listening on [::]:%d for %s -> %s"
          % (args.port, name, args.addr), flush=True)

    while True:
        data, client = sock.recvfrom(4096)
        try:
            qname, qtype, qclass, qend = parse_question(data)
        except ValueError:
            continue

        if qname == name:
            reply = make_answer(name, qtype, qclass, qend, data, args.addr, args.ipv4)
            result = "answer"
        else:
            reply = make_nxdomain(data)
            result = "nxdomain"
        try:
            sock.sendto(reply, client)
        except OSError:
            pass
        log(args.log, client, qname, qtype, result)


if __name__ == "__main__":
    main()
