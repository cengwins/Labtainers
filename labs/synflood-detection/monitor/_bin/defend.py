#!/usr/bin/python3
"""Run the student's rule on live per-source outcomes and block its chosen source once."""
import argparse
import heapq
import importlib.util
import json
import math
from pathlib import Path
import select
import socket
import struct
import subprocess
import time

from lab_config import load_config
from syn_detector import Detector, decode_ethernet

SERVER = "10.77.2.10"
KNOWN_SOURCES = ("10.77.1.10", "10.77.1.20")
LATENESS = .25


def load_rule(path):
    spec = importlib.util.spec_from_file_location("student_rule", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def observations_for(detectors, second):
    """Collect the final outcomes of one start second for every active source."""
    result = {}
    for source, detector in detectors.items():
        row = detector.cohorts.get(second)
        if row and row["N"]:
            result[source] = {"started": row["N"], "completed": row["C"], "reset": row["X"]}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--duration", type=float, default=40)
    parser.add_argument("--rule", type=Path, default=Path("/home/ubuntu/student_rule.py"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.duration <= 180:
        parser.error("Duration must be 1..180 seconds")
    port = load_config()["port"]
    rule = load_rule(args.rule)
    listener = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    listener.setsockopt(socket.SOL_SOCKET, 35, 1)  # Linux SO_TIMESTAMPNS
    listener.bind((args.interface, 0))
    listener.setblocking(False)
    detectors, queue, serial, blocked = {}, [], 0, None
    end = time.monotonic() + args.duration
    watermark = time.time() - LATENESS
    second = math.floor(watermark)
    with args.output.open("w", buffering=1) as log:
        def record(event, **values):
            log.write(json.dumps({"time": time.time(), "event": event, **values}) + "\n")
        record("ready")
        while time.monotonic() < end:
            select.select([listener], [], [], .05)
            while True:
                try:
                    frame, ancillary, _, _ = listener.recvmsg(65535, 256)
                except BlockingIOError:
                    break
                packet_time = next((s + n / 1e9 for level, kind, data in ancillary
                                    if level == socket.SOL_SOCKET and kind == 35
                                    for s, n in [struct.unpack("qq", data[:16])]), time.time())
                packet = decode_ethernet(packet_time, frame)
                if packet is None or packet_time < watermark:
                    continue
                if packet.dst == SERVER and packet.dport == port:
                    source = packet.src
                elif packet.src == SERVER and packet.sport == port:
                    source = packet.dst
                else:
                    continue
                serial += 1
                heapq.heappush(queue, (packet_time, serial, source, packet))
            watermark = max(watermark, time.time() - LATENESS)
            while queue and queue[0][0] <= watermark:
                _, _, source, packet = heapq.heappop(queue)
                detectors.setdefault(source, Detector(port=port)).feed(packet)
            while blocked is None and watermark >= second + 1 + 2:
                seen = observations_for(detectors, second)
                second += 1
                if not seen:
                    continue
                try:
                    choice = rule.choose_source(seen)
                except Exception as error:  # Student code: report it and keep running.
                    record("rule_error", error=type(error).__name__ + ": " + str(error))
                    continue
                record("decision", second=second - 1, observations=seen, choice=choice)
                if choice is None:
                    continue
                if choice not in KNOWN_SOURCES:
                    record("rule_error", error="Unknown source: " + repr(choice))
                    continue
                subprocess.run(["/usr/bin/python3", str(Path(__file__).with_name("mitigate_syn.py")),
                                "apply", "--source", choice], check=True, capture_output=True, timeout=10)
                blocked = choice
                record("blocked", source=choice)
        record("finished", blocked=blocked)
    listener.close()


if __name__ == "__main__":
    main()
