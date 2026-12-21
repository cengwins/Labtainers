#!/usr/bin/python3
"""Replay captured TCP headers using rate-only and handshake-aware rules.

Observation model: routed IPv4 TCP, no NAT, spoofing, TCP Fast Open or
simultaneous open. See docs/traffic-and-detection.txt for interpretation.
"""
import sys
from pathlib import Path as _ConfigPath
sys.path.insert(0, str(_ConfigPath(__file__).resolve().parents[2] / "bin"))
from lab_config import load_config

import argparse
from dataclasses import dataclass, field
import heapq
import json
import math
from pathlib import Path
import socket
import struct

FIN, SYN, RST, ACK = 1, 2, 4, 16
MASK32 = 0xffffffff


class InvalidCapture(ValueError):
    """Evidence cannot support a valid detector decision."""


@dataclass
class Packet:
    time: float
    src: str
    dst: str
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    payload: int = 0


def decode_ethernet(timestamp, frame):
    """Return a TCP packet, None for other protocols; reject damaged headers."""
    if len(frame) < 14:
        raise InvalidCapture("Truncated Ethernet header")
    protocol = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    while protocol in (0x8100, 0x88a8):
        if len(frame) < offset + 4:
            raise InvalidCapture("Truncated VLAN header")
        protocol = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4
    if protocol != 0x0800:
        return None
    ip = frame[offset:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        raise InvalidCapture("Invalid IPv4 header")
    ihl = (ip[0] & 15) * 4
    total = struct.unpack_from("!H", ip, 2)[0]
    if ihl < 20 or total < ihl or len(ip) < total:
        raise InvalidCapture("Truncated or invalid IPv4 packet")
    if ip[9] != 6:
        return None
    if struct.unpack_from("!H", ip, 6)[0] & 0x3fff:
        raise InvalidCapture("Fragmented TCP is outside this prototype's model")
    tcp = ip[ihl:total]
    if len(tcp) < 20:
        raise InvalidCapture("Truncated TCP header")
    hlen = (tcp[12] >> 4) * 4
    if hlen < 20 or len(tcp) < hlen:
        raise InvalidCapture("Invalid TCP header length")
    sport, dport, seq, ack = struct.unpack_from("!HHII", tcp)
    return Packet(timestamp, socket.inet_ntoa(ip[12:16]),
                  socket.inet_ntoa(ip[16:20]), sport, dport, seq, ack,
                  tcp[13], len(tcp) - hlen)


def read_pcap(path):
    """Read classic Ethernet PCAP, microsecond or nanosecond resolution."""
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e6),
               b"\xa1\xb2\xc3\xd4": (">", 1e6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e9),
               b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    with Path(path).open("rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in formats:
            raise InvalidCapture("Expected a complete classic-PCAP header")
        endian, scale = formats[header[:4]]
        major, minor, _, _, snaplen, link = struct.unpack(endian + "HHIIII", header[4:])
        if (major, minor) != (2, 4) or link != 1:
            raise InvalidCapture("Expected PCAP 2.4 with Ethernet link type 1")
        previous = -math.inf
        while True:
            header = stream.read(16)
            if not header:
                return
            if len(header) != 16:
                raise InvalidCapture("Truncated PCAP record header")
            sec, fraction, captured, original = struct.unpack(endian + "IIII", header)
            if captured != original or captured > snaplen or captured > 2**20:
                raise InvalidCapture("Truncated packet or unreasonable record length")
            if fraction >= scale:
                raise InvalidCapture("Invalid PCAP fractional timestamp")
            frame = stream.read(captured)
            if len(frame) != captured:
                raise InvalidCapture("Truncated PCAP record data")
            timestamp = sec + fraction / scale
            if timestamp < previous:
                raise InvalidCapture("Non-monotonic capture timestamps")
            previous = timestamp
            packet = decode_ethernet(timestamp, frame)
            if packet is not None:
                yield packet


@dataclass
class Attempt:
    started: float
    cohort: int
    server_sequences: set = field(default_factory=set)
    outcome: object = None


class Detector:
    def __init__(self, server="10.77.2.10", port=8080, horizon=2.0,
                 rate_threshold=20, unresolved_threshold=0.8, max_attempts=100000,
                 baseline_rate_threshold=None):
        if (not math.isfinite(horizon) or not 0 < horizon <= 10
                or not math.isfinite(rate_threshold) or rate_threshold <= 0
                or not math.isfinite(unresolved_threshold)
                or not 0 <= unresolved_threshold <= 1
                or not 1 <= max_attempts <= 1000000):
            raise ValueError("Invalid detector bounds")
        self.server, self.port, self.horizon = server, port, horizon
        self.rate_threshold = rate_threshold
        self.baseline_rate_threshold = rate_threshold if baseline_rate_threshold is None else baseline_rate_threshold
        self.unresolved_threshold = unresolved_threshold
        self.max_attempts = max_attempts
        self.seen, self.pending, self.flows = set(), {}, {}
        self.deadlines, self.cohorts = [], {}
        self.last_time = -math.inf
        self.duplicates = self.invalid_resets = self.peak_pending = 0
        self.tcp_packets = 0

    def advance(self, now):
        if not math.isfinite(now) or now < self.last_time:
            raise InvalidCapture("Invalid or out-of-order observation time")
        self.last_time = now
        while self.deadlines and self.deadlines[0][0] < now:
            _, key = heapq.heappop(self.deadlines)
            self.pending.pop(key)
            flow = key[:4]
            self.flows[flow].remove(key)
            if not self.flows[flow]:
                del self.flows[flow]

    def feed(self, packet):
        self.advance(packet.time)
        forward = packet.dst == self.server and packet.dport == self.port
        reverse = packet.src == self.server and packet.sport == self.port
        if not (forward or reverse):
            return
        self.tcp_packets += 1
        flow = ((packet.src, packet.sport, packet.dst, packet.dport) if forward
                else (packet.dst, packet.dport, packet.src, packet.sport))
        if forward and packet.flags & SYN and not packet.flags & (ACK | RST | FIN):
            if packet.payload:
                raise InvalidCapture("TCP Fast Open/SYN data is outside the model")
            key = flow + (packet.seq,)
            if key in self.seen:
                self.duplicates += 1
                return
            if len(self.seen) >= self.max_attempts:
                raise InvalidCapture("Attempt-state capacity exceeded")
            cohort = math.floor(packet.time)
            if len(self.cohorts) >= 3600 and cohort not in self.cohorts:
                raise InvalidCapture("Cohort capacity exceeded")
            stats = self.cohorts.setdefault(cohort, {"N": 0, "C": 0, "X": 0,
                                                      "synack": 0})
            stats["N"] += 1
            self.seen.add(key)
            self.pending[key] = Attempt(packet.time, cohort)
            self.flows.setdefault(flow, set()).add(key)
            heapq.heappush(self.deadlines, (packet.time + self.horizon, key))
            self.peak_pending = max(self.peak_pending, len(self.pending))
            return
        for key in tuple(self.flows.get(flow, ())):
            attempt = self.pending[key]
            client_next = (key[4] + 1) & MASK32
            server_next = {(seq + 1) & MASK32 for seq in attempt.server_sequences}
            stats = self.cohorts[attempt.cohort]
            if reverse and packet.flags & (SYN | ACK) == (SYN | ACK) and not packet.flags & RST:
                if packet.ack == client_next:
                    if not attempt.server_sequences:
                        stats["synack"] += 1
                    if packet.seq not in attempt.server_sequences:
                        if len(attempt.server_sequences) >= 8:
                            raise InvalidCapture("Too many SYN-ACK sequences for one attempt")
                        attempt.server_sequences.add(packet.seq)
                continue
            if attempt.outcome is not None:
                continue
            if packet.flags & RST:
                valid = ((forward and packet.seq == client_next)
                         or (reverse and not server_next and packet.flags & ACK
                             and packet.ack == client_next)
                         or (reverse and packet.seq in server_next))
                if valid:
                    attempt.outcome = "X"
                    stats["X"] += 1
                else:
                    self.invalid_resets += 1
            elif (forward and packet.flags & ACK and not packet.flags & SYN
                  and packet.seq == client_next and packet.ack in server_next):
                # ACK can carry HTTP data: payload length does not invalidate it.
                attempt.outcome = "C"
                stats["C"] += 1

    def finish(self, end_time=None):
        end_time = self.last_time if end_time is None else end_time
        if not math.isfinite(end_time):
            raise InvalidCapture("No timestamped TCP observations")
        self.advance(end_time)
        rows = []
        if self.cohorts:
            if end_time - min(self.cohorts) > 3600:
                raise InvalidCapture("Observation span exceeds one hour")
            for start in range(min(self.cohorts), math.floor(end_time) + 1):
                stats = self.cohorts.get(start, {"N": 0, "C": 0, "X": 0, "synack": 0})
                n = stats["N"]
                rate_ready = end_time >= start + 1
                ready = end_time >= start + 1 + self.horizon
                unresolved = None if not ready or not n else (n - stats["C"] - stats["X"]) / n
                rate_alert = bool(n and n >= self.baseline_rate_threshold) if rate_ready else None
                aware_alert = (bool(n >= self.rate_threshold and unresolved >= self.unresolved_threshold)
                               if ready and n else (False if ready else None))
                rows.append({"start": start, **stats, "mature": ready,
                             "unresolved_fraction": unresolved,
                             "rate_alert": rate_alert,
                             "handshake_alert": aware_alert,
                             "rate_decision_time": start + 1 if rate_ready else None,
                             "handshake_decision_time": start + 1 + self.horizon if ready else None})
        return {
            "status": "valid", "mode": "offline-pcap-replay",
            "server": self.server, "port": self.port, "horizon_seconds": self.horizon,
            "rate_threshold": self.rate_threshold,
            "baseline_rate_threshold": self.baseline_rate_threshold,
            "unresolved_threshold": self.unresolved_threshold,
            "decision_times": "event-time availability, not measured live latency",
            "attempts": len(self.seen), "tcp_packets": self.tcp_packets,
            "duplicate_syns": self.duplicates, "invalid_resets": self.invalid_resets,
            "peak_pending": self.peak_pending, "observation_end": end_time,
            "cohorts": rows,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--server", default="10.77.2.10")
    parser.add_argument("--port", type=int)
    parser.add_argument("--horizon", type=float, default=2)
    parser.add_argument("--rate-threshold", type=float, default=20)
    parser.add_argument("--baseline-rate-threshold", type=float)
    parser.add_argument("--unresolved-threshold", type=float, default=0.8)
    parser.add_argument("--max-attempts", type=int, default=100000)
    parser.add_argument("--end-time", type=float)
    parser.add_argument("--capture-stats", type=Path, required=True,
                        help="JSON containing tcpdump's kernel drop count")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        quality = json.loads(args.capture_stats.read_text())
        if quality.get("kernel_drops") != 0 or quality.get("capture_complete") is not True:
            raise InvalidCapture("Missing, incomplete or lossy capture evidence")
        port = args.port if args.port is not None else load_config()["port"]
        detector = Detector(args.server, port, args.horizon,
                            args.rate_threshold, args.unresolved_threshold,
                            args.max_attempts, args.baseline_rate_threshold)
        for packet in read_pcap(args.pcap):
            detector.feed(packet)
        result = detector.finish(args.end_time)
        result["capture_quality"] = quality
    except (InvalidCapture, ValueError, OSError) as error:
        result = {"status": "invalid", "reason": str(error)}
    output = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(output)
    else:
        print(output, end="")
    return 0 if result["status"] == "valid" else 2


if __name__ == "__main__":
    raise SystemExit(main())

