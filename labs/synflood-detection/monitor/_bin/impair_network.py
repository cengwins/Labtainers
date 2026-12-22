#!/usr/bin/python3
"""Seeded lab-only IPv4 delay/loss relay for kernels without sch_netem."""
import argparse
import heapq
import json
from pathlib import Path
import random
import select
import signal
import socket
import struct
import subprocess
import time

from lab_config import load_config

PEERS = ("10.77.1.10", "10.77.1.20", "10.77.2.10")


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def rewrite(frame, source_mac, destination_mac):
    """Route one IPv4 frame: decrement TTL, refresh IP checksum and Ethernet."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    data = bytearray(frame)
    ihl = (data[14] & 15) * 4
    if ihl < 20 or len(data) < 14 + ihl or data[22] <= 1:
        return None
    data[22] -= 1
    data[24:26] = b"\0\0"
    data[24:26] = struct.pack("!H", checksum(bytes(data[14:14 + ihl])))
    # Virtual interfaces can expose CHECKSUM_PARTIAL packets to AF_PACKET.
    # Sending a new raw frame loses that metadata, so materialize transport sums.
    total = struct.unpack_from("!H", data, 16)[0]
    transport = 14 + ihl
    length = total - ihl
    protocol = data[23]
    if protocol in (6, 17):
        if struct.unpack_from("!H", data, 20)[0] & 0x3fff:
            return None
        field = transport + (16 if protocol == 6 else 6)
        if length < (20 if protocol == 6 else 8) or len(data) < 14 + total:
            return None
        data[field:field + 2] = b"\0\0"
        pseudo = bytes(data[26:34]) + struct.pack("!BBH", 0, protocol, length)
        value = checksum(pseudo + bytes(data[transport:14 + total]))
        data[field:field + 2] = struct.pack("!H", value or 0xffff)
    data[:6], data[6:12] = destination_mac, source_mac
    return bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration", type=float, default=135)
    parser.add_argument("--delay-ms", type=float, default=50)
    parser.add_argument("--loss", type=float, default=.01)
    parser.add_argument("--seed", type=int)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not (0 < args.duration <= 180 and 0 <= args.delay_ms <= 200
            and 0 <= args.loss <= .1):
        parser.error("Use duration <=180 s, delay <=200 ms, loss <=10%")
    args.output.mkdir(parents=True, exist_ok=False)
    rng = random.Random(args.seed if args.seed is not None else load_config()["workload_seed"])
    routes, macs, devices = {}, {}, {}
    for peer in PEERS:
        route = json.loads(subprocess.check_output(["ip", "-j", "route", "get", peer]))[0]
        routes[peer] = route["dev"]
        subprocess.run(["ping", "-n", "-c", "1", "-W", "1", peer],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        neighbors = json.loads(subprocess.check_output(["ip", "-j", "neigh", "show", peer]))
        if not neighbors or "lladdr" not in neighbors[0]:
            raise RuntimeError("Could not resolve local lab neighbor " + peer)
        macs[peer] = bytes.fromhex(neighbors[0]["lladdr"].replace(":", ""))
    for interface in set(routes.values()):
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        sock.bind((interface, 0))
        sock.setblocking(False)
        source_mac = bytes.fromhex(Path("/sys/class/net", interface, "address").read_text().strip().replace(":", ""))
        devices[interface] = (sock, source_mac)
    previous = subprocess.check_output(["sysctl", "-n", "net.ipv4.ip_forward"], text=True).strip()
    stopped = False
    def stop(signum, frame):
        nonlocal stopped
        stopped = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    pending = []
    seen = dropped = sent = serial = 0
    delay_sum = delay_max = 0.
    started = time.monotonic()
    error = None
    try:
        subprocess.run(["sysctl", "-qw", "net.ipv4.ip_forward=0"], check=True)
        (args.output / "ready").write_text("ready\n")
        while not stopped and time.monotonic() - started < args.duration:
            ready, _, _ = select.select([v[0] for v in devices.values()], [], [], .005)
            for sock in ready:
                for _ in range(2000):
                    try:
                        frame, address = sock.recvfrom(262144)
                    except BlockingIOError:
                        break
                    if address[2] == 4 or len(frame) < 34 or frame[12:14] != b"\x08\x00":
                        continue
                    src, dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
                    if src not in PEERS or dst not in PEERS or routes[src] == routes[dst]:
                        continue
                    seen += 1
                    if rng.random() < args.loss:
                        dropped += 1
                        continue
                    out, source_mac = devices[routes[dst]]
                    packet = rewrite(frame, source_mac, macs[dst])
                    if packet is None:
                        continue
                    serial += 1
                    now = time.monotonic()
                    heapq.heappush(pending, (now + args.delay_ms / 1000, serial, now, out, packet))
                    if len(pending) > 10000:
                        raise RuntimeError("Impairment queue capacity exceeded")
            now = time.monotonic()
            while pending and pending[0][0] <= now:
                _, _, received, out, packet = heapq.heappop(pending)
                out.send(packet)
                measured = (time.monotonic() - received) * 1000
                delay_sum += measured
                delay_max = max(delay_max, measured)
                sent += 1
    except Exception as exc:
        error = str(exc)
        raise
    finally:
        subprocess.run(["sysctl", "-qw", "net.ipv4.ip_forward=" + previous], check=True)
        for sock, _ in devices.values():
            sock.close()
        (args.output / "impairment.json").write_text(json.dumps({
            "backend": "seeded userspace lab-only IPv4 relay",
            "configured_delay_ms_per_direction": args.delay_ms,
            "configured_loss_per_direction": args.loss,
            "seed": args.seed, "received": seen, "dropped": dropped, "forwarded": sent,
            "mean_forward_delay_ms": delay_sum / sent if sent else None,
            "max_forward_delay_ms": delay_max, "queued_on_stop": len(pending),
            "ip_forward_restored": previous, "error": error}, indent=2) + "\n")


if __name__ == "__main__":
    main()

