#!/usr/bin/env python3
"""
Minimal packet capture for the evaluation script: writes every TCP/443 frame
seen on one interface to a classic pcap file. Standard library only, so it
runs natively on the lab host inside the gateway's network namespace:

    sudo nsenter -t <gateway pid> -n python3 capture.py eth0 out.pcap [port]

Stops cleanly on SIGINT or SIGTERM.
"""

import signal
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
running = True


def stop(signum, frame):
    global running
    running = False


def is_tls_port(frame, port):
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return False
    ihl = (frame[14] & 0x0f) * 4
    if frame[23] != 6 or len(frame) < 14 + ihl + 4:
        return False
    sport, dport = struct.unpack("!HH", frame[14 + ihl:14 + ihl + 4])
    return sport == port or dport == port


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit("usage: capture.py <interface> <output.pcap> [port]")
    iface, path = sys.argv[1], sys.argv[2]
    port = int(sys.argv[3]) if len(sys.argv) == 4 else 443
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    sock.settimeout(0.5)
    count = 0
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        out.flush()
        while running:
            try:
                frame = sock.recv(65535)
            except socket.timeout:
                continue
            except InterruptedError:
                continue
            if not is_tls_port(frame, port):
                continue
            now = time.time()
            sec = int(now)
            usec = int((now - sec) * 1e6)
            out.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            out.write(frame)
            out.flush()
            count += 1
    print("captured %d packets" % count, file=sys.stderr)


if __name__ == "__main__":
    main()
