#!/usr/bin/python3
"""Bounded live monitor: ordered packet evidence, live decisions and PCAP replay."""
import argparse
import heapq
import json
import math
from pathlib import Path
import resource
import select
import signal
import socket
import struct
import time

from lab_config import load_config
from syn_detector import Detector, InvalidCapture, decode_ethernet


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--duration", type=float, default=20)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--no-live", action="store_true", help="Matched capture-only overhead control")
    parser.add_argument("--rate-threshold", type=float, default=20)
    parser.add_argument("--baseline-rate-threshold", type=float)
    parser.add_argument("--unresolved-threshold", type=float, default=.8)
    parser.add_argument("--horizon", type=float, default=2)
    args = parser.parse_args()
    if not 1 <= args.duration <= 180:
        parser.error("Capture duration must be 1..180 seconds")
    config = load_config()
    args.output.mkdir(parents=True, exist_ok=False)
    detector = Detector(port=config["port"], horizon=args.horizon,
                        rate_threshold=args.rate_threshold,
                        unresolved_threshold=args.unresolved_threshold,
                        baseline_rate_threshold=args.baseline_rate_threshold)
    listener = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    listener.setsockopt(socket.SOL_SOCKET, 35, 1)  # Linux SO_TIMESTAMPNS
    listener.bind((args.interface, 0))
    listener.setblocking(False)
    queue, emitted = [], set()
    lateness = .25
    captured = 0
    started = time.time()
    stopped = False
    error = None
    last_timestamp = -math.inf
    watermark = started - lateness

    def stop(signum, frame):
        nonlocal stopped
        stopped = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    with (args.output / "traffic.pcap").open("wb") as pcap, (
            args.output / "live-events.jsonl").open("w", buffering=1) as events:
        pcap.write(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 262144, 1))
        pcap.flush()

        def process(until):
            nonlocal captured, watermark, last_timestamp
            if until < watermark:
                raise InvalidCapture("Wall-clock moved backwards")
            while queue and queue[0][0] <= until:
                stamp, _, frame, packet = heapq.heappop(queue)
                if stamp < last_timestamp or stamp < watermark:
                    raise InvalidCapture("Capture exceeded the allowed 250 ms reordering lag")
                last_timestamp = stamp
                seconds = math.floor(stamp)
                micros = round((stamp - seconds) * 1e6)
                if micros == 1000000:
                    seconds, micros = seconds + 1, 0
                pcap.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)) + frame)
                captured += 1
                if not args.no_live:
                    detector.feed(packet)
            if not args.no_live:
                result = detector.finish(until)
                for row in result["cohorts"]:
                    for rule, ready in (("rate", row["rate_alert"] is not None),
                                        ("handshake", row["handshake_alert"] is not None)):
                        key = (row["start"], rule)
                        if ready and key not in emitted:
                            emitted.add(key)
                            record = {"rule": rule, "cohort": row["start"],
                                      "alert": row[rule + "_alert"], "N": row["N"],
                                      "C": row["C"], "X": row["X"],
                                      "unresolved_fraction": row["unresolved_fraction"],
                                      "available_at": row[rule + "_decision_time"],
                                      "emitted_at": time.time()}
                            events.write(json.dumps(record) + "\n")
            watermark = until

        # Empty observations are valid while waiting for the first SYN.
        detector.last_time = watermark
        (args.output / "ready").write_text(str(started))
        serial = 0
        try:
            while not stopped and time.time() - started < args.duration:
                select.select([listener], [], [], .05)
                for _ in range(2000):
                    try:
                        frame, anc, _, _ = listener.recvmsg(262144, 128)
                    except BlockingIOError:
                        break
                    stamp = None
                    for level, kind, data in anc:
                        if level == socket.SOL_SOCKET and kind == 35:
                            seconds, nanos = struct.unpack("@ll", data[:16])
                            stamp = seconds + nanos / 1e9
                    if stamp is None:
                        raise InvalidCapture("Kernel packet timestamp missing")
                    # PCAP uses microseconds: feed/replay use the same rounded value.
                    stamp = round(stamp, 6)
                    packet = decode_ethernet(stamp, frame)
                    if packet is None or not (
                            packet.dst == "10.77.2.10" and packet.dport == config["port"]
                            or packet.src == "10.77.2.10" and packet.sport == config["port"]):
                        continue
                    serial += 1
                    heapq.heappush(queue, (stamp, serial, frame, packet))
                    if len(queue) > 10000:
                        raise InvalidCapture("Live reorder buffer capacity exceeded")
                process(time.time() - lateness)
            ended = time.time()
            # All received matching packets are included; flush analytical horizon.
            process(ended)
            if stopped:
                raise InvalidCapture("Capture interrupted before its configured end")
        except (InvalidCapture, ValueError, OSError) as exc:
            ended = time.time()
            error = str(exc)
        finally:
            raw = listener.getsockopt(263, 6, 12)  # SOL_PACKET, PACKET_STATISTICS
            received, dropped = struct.unpack("II", raw[:8])
            listener.close()
    quality = {"capture_complete": error is None, "kernel_drops": dropped,
               "captured_packets": captured, "packet_socket_received": received,
               "source": "Linux AF_PACKET/PACKET_STATISTICS",
               "started": started, "ended": ended, "error": error}
    dump(args.output / "capture-stats.json", quality)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    dump(args.output / "observer-resources.json", {
        "mode": "capture-only" if args.no_live else "live-detection",
        "wall_seconds": ended - started, "cpu_seconds": usage.ru_utime + usage.ru_stime,
        "max_rss_kib": usage.ru_maxrss, "captured_packets": captured})
    if error is None and not args.no_live:
        result = detector.finish(ended)
        result.update({"mode": "live", "capture_quality": quality,
                       "decision_times": "live emission timestamps in live-events.jsonl"})
        dump(args.output / "live-detector.json", result)
    print(json.dumps(quality))
    return 0 if error is None and dropped == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())

