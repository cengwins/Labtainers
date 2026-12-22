#!/usr/bin/env python3
# Covert receiver: reconstructs a message from ICMP packet lengths.
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pktlen_common import (
    Codebook, FrameParser, open_capture_socket, parse_eth_ip_icmp,
    ICMP_ECHO_REQUEST, bits_per_symbol,
)

HERE = os.path.dirname(os.path.abspath(__file__))


def load_config():
    with open(os.path.join(HERE, "config.json")) as f:
        return json.load(f)


class StreamState:
    __slots__ = ("bits", "parser")

    def __init__(self):
        self.bits = ""
        self.parser = FrameParser()


def main():
    cfg = load_config()
    ap = argparse.ArgumentParser(description="pktlen-covert receiver: decode a secret from ICMP packet lengths")
    ap.add_argument("--timeout", type=float, default=cfg["timeout_sec"])
    ap.add_argument("--exponent", type=int, default=cfg["codebook_exponent"],
                     help="must match the sender's --exponent")
    ap.add_argument("--base-len", type=int, default=cfg["base_len"])
    ap.add_argument("--step", type=int, default=cfg["step"])
    ap.add_argument("--iface", default=cfg["listen_iface"])
    args = ap.parse_args()

    if os.geteuid() != 0:
        print("decode.py needs a raw socket: run with sudo.", file=sys.stderr)
        sys.exit(1)

    codebook_size = 2 ** args.exponent
    cb = Codebook(codebook_size, args.base_len, args.step)
    b = bits_per_symbol(codebook_size)
    tolerance = args.step // 2

    print(f"[decode] listening on {args.iface} for up to {args.timeout}s "
          f"(codebook: {codebook_size} symbols, {b} bits/packet)", flush=True)

    cap = open_capture_socket(args.iface, timeout=1.0)
    streams = {}
    deadline = time.time() + args.timeout
    n_seen = 0
    result = None

    while time.time() < deadline:
        try:
            frame, _ = cap.recvfrom(65535)
        except OSError:
            continue
        pkt = parse_eth_ip_icmp(frame)
        if pkt is None or pkt.icmp_type != ICMP_ECHO_REQUEST:
            continue
        n_seen += 1

        sym = cb.decode(pkt.payload_len, tolerance=tolerance)
        if sym is None:
            continue  # length doesn't match this codebook; not (recognizably) a channel packet

        st = streams.setdefault(pkt.ident, StreamState())
        st.bits += f"{sym:0{b}b}"
        while len(st.bits) >= 8:
            byte_str, st.bits = st.bits[:8], st.bits[8:]
            st.parser.feed_byte(int(byte_str, 2))
            frame_bytes = st.parser.pop_frame()
            if frame_bytes is not None:
                try:
                    result = frame_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    result = frame_bytes.hex()
                break
        if result is not None:
            break

    cap.close()
    print(f"[decode] examined {n_seen} ICMP echo requests across {len(streams)} stream(s)", flush=True)
    print(f"DECODED: {result if result is not None else 'NONE'}")


if __name__ == "__main__":
    main()
