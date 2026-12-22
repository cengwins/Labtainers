#!/usr/bin/env python3
# Benign cover traffic: continuous ICMP Echo Requests, Gaussian-mixture lengths.
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pktlen_common import build_icmp_echo, random_payload, open_icmp_send_socket

HERE = os.path.dirname(os.path.abspath(__file__))


def load_config():
    with open(os.path.join(HERE, "config.json")) as f:
        return json.load(f)


def sample_length(profile) -> int:
    if random.random() < profile["mix_prob"]:
        L = random.gauss(profile["mean1"], profile["sd1"])
    else:
        L = random.gauss(profile["mean2"], profile["sd2"])
    return max(profile["lo"], min(profile["hi"], int(round(L))))


def main():
    cfg = load_config()
    profile = cfg["length_profile"]
    sock = open_icmp_send_socket()
    ident = os.getpid() & 0xFFFF
    seq = 0
    print(f"[benign] generating cover traffic to {cfg['receiver_ip']} "
          f"(interval {cfg['interval_min_sec']}-{cfg['interval_max_sec']}s)", flush=True)
    try:
        while True:
            L = sample_length(profile)
            payload = random_payload(L)
            pkt = build_icmp_echo(ident, seq, payload)
            try:
                sock.sendto(pkt, (cfg["receiver_ip"], 0))
            except OSError as e:
                print(f"[benign] send error: {e}", flush=True)
            seq = (seq + 1) & 0xFFFF
            time.sleep(random.uniform(cfg["interval_min_sec"], cfg["interval_max_sec"]))
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()


if __name__ == "__main__":
    main()
