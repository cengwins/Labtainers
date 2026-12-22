#!/usr/bin/env python3
# Monitor's router + IDS: captures, scores, and relays packets via NAT.
import json
import os
import random
import sys
import time
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pktlen_common import (
    parse_eth_ip_icmp, open_capture_socket, open_icmp_send_socket,
    build_icmp_echo, random_payload, histogram, anomaly_score,
    ICMP_ECHO_REQUEST,
)

HERE = os.path.dirname(os.path.abspath(__file__))
ALERTS_LOG = os.path.join(HERE, "alerts.log")
STATS_LOG = os.path.join(HERE, "flow_stats.log")
DEFENSE_FLAG = os.path.join(HERE, ".local", "defense_enabled")


def load_config():
    with open(os.path.join(HERE, "config.json")) as f:
        return json.load(f)


def defense_is_enabled():
    try:
        with open(DEFENSE_FLAG) as f:
            return f.read().strip() == "1"
    except FileNotFoundError:
        return False


class FlowState:
    __slots__ = ("lengths", "nat_id", "nat_seq", "flagged", "last_alert", "last_score")

    def __init__(self, window):
        self.lengths = deque(maxlen=window)
        self.nat_id = None
        self.nat_seq = 0
        self.flagged = False
        self.last_alert = 0.0
        self.last_score = 0.0


def pad_length(cfg):
    if cfg["pad_mode"] == 0:
        return cfg["pad_fixed_len"]
    return random.randint(cfg["pad_random_min"], cfg["pad_random_max"])


def main():
    # Learn a baseline, then score and NAT-relay every captured packet.
    cfg = load_config()
    os.makedirs(os.path.dirname(DEFENSE_FLAG), exist_ok=True)
    threshold = cfg["detect_threshold"] / 100.0

    cap = open_capture_socket(cfg["iface_a"])
    out_sock = open_icmp_send_socket()

    baseline_samples = []
    baseline_hist = None
    learning = True
    learn_start = time.time()
    next_nat_id = cfg["nat_id_base"]
    flows = {}

    print(f"[detector] learning phase: up to {cfg['learning_packets']} packets "
          f"or {cfg['learning_seconds']}s, threshold={threshold:.2f}, "
          f"pad_mode={'fixed' if cfg['pad_mode'] == 0 else 'random'}", flush=True)

    alert_log = open(ALERTS_LOG, "a", buffering=1)
    stats_log = open(STATS_LOG, "a", buffering=1)

    last_defense_state = None

    while True:
        try:
            frame, _ = cap.recvfrom(65535)
        except OSError:
            continue
        pkt = parse_eth_ip_icmp(frame)
        if pkt is None:
            continue
        if pkt.icmp_type != ICMP_ECHO_REQUEST or pkt.dst_ip != cfg["receiver_ip"]:
            continue

        now = time.time()

        if learning:
            baseline_samples.append(pkt.payload_len)
            if (len(baseline_samples) >= cfg["learning_packets"]
                    or now - learn_start >= cfg["learning_seconds"]):
                baseline_hist = histogram(baseline_samples, cfg["bin_width"],
                                           cfg["hist_lo"], cfg["hist_hi"])
                learning = False
                print(f"[detector] learning complete: {len(baseline_samples)} samples "
                      f"-> baseline histogram frozen; entering detection mode", flush=True)

        flow = flows.setdefault(pkt.src_ip, FlowState(cfg["window"]))
        flow.lengths.append(pkt.payload_len)

        if not learning and len(flow.lengths) >= cfg["min_window_for_score"]:
            score = anomaly_score(list(flow.lengths), baseline_hist,
                                   cfg["bin_width"], cfg["hist_lo"], cfg["hist_hi"])
            flow.last_score = score
            was_flagged = flow.flagged
            flow.flagged = score > threshold
            if flow.flagged and now - flow.last_alert >= cfg["alert_min_interval_sec"]:
                alert_log.write(f"ALERT src={pkt.src_ip} score={score:.3f} "
                                 f"threshold={threshold:.2f} ts={now:.3f}\n")
                flow.last_alert = now
            if flow.flagged != was_flagged:
                stats_log.write(f"{now:.3f} src={pkt.src_ip} flagged={flow.flagged} "
                                 f"score={score:.3f}\n")

        defense_on = defense_is_enabled()
        if defense_on != last_defense_state:
            stats_log.write(f"{now:.3f} defense_enabled={defense_on}\n")
            last_defense_state = defense_on

        if flow.nat_id is None:
            flow.nat_id = next_nat_id
            next_nat_id += 1

        if defense_on and flow.flagged:
            relay_len = pad_length(cfg)
        else:
            relay_len = pkt.payload_len

        flow.nat_seq = (flow.nat_seq + 1) & 0xFFFF
        relay_pkt = build_icmp_echo(flow.nat_id, flow.nat_seq, random_payload(relay_len))
        try:
            out_sock.sendto(relay_pkt, (cfg["receiver_ip"], 0))
        except OSError as e:
            stats_log.write(f"{now:.3f} relay_error={e}\n")


if __name__ == "__main__":
    main()
